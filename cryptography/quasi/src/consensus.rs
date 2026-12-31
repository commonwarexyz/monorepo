//! Deterministic QUASI and Salted Sugar-QUASI consensus votes authenticated by Merkle roots
//! registered for one epoch.
//!
//! A full tree divides `E::SLOTS` one-time keys among `E::NUM_ROOTS` subtrees. Setting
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
//!     K(s0) K(s1) ... K(s_{B-1})       B = SLOTS / NUM_ROOTS one-time keys
//! ```
//!
//! The application selects the hash family. If several families share an identity key, give each
//! a distinct namespace for registrations and votes.
//!
//! # Soundness
//!
//! Construction of [SlotSigner], [Generic], [AlignedEpochSuperTree] and
//! [AlignedLightClientVerifier] enforces `V::supports_committee_for_slots(n, E::SLOTS)` under
//! `N3f1` (`f = (n - 1) / 3`). All votes in a certificate must share one protocol-assigned slot.
//! Sign individual votes with [SlotSigner].
//!
//! Deterministic QUASI variants (`Quasi<H, Qd>`) are sound only when every honest signer of a
//! slot signs the same pre-validated statement (such as Simplex `Finalize`/`Nullify`). Use
//! Salted Sugar-QUASI (`Sugar<H, P>`) or WOTS+C when honest signers can sign conflicting
//! proposals in the same slot.
//!
//! Standalone callers of [Generic] or `QuorumVerifier` must check `vote.slot == expected_slot`
//! before treating individual votes as valid for a subject, and must bind the slot or view
//! inside `Subject::message()` (required for Salted Sugar-QUASI's per-view stretching bound).
//!
//! Individual shares are non-attributable on their own (`Generic::is_attributable() == false`).
//! Unforgeability holds at the quorum level.
//!
//! # Recovery
//!
//! Use one durable partition per signing tree. Persist signed votes before releasing them and
//! retransmit the original bytes on retry. Retain every vote whose slot the protocol can still
//! request and call [SlotSigner::mark_spent] for those slots before signing again.
//!
//! # Light Clients
//!
//! [AlignedEpochSuperTree] arranges registered subtree roots in single-chunk aligned chunk-major
//! order using full 32-byte `V::Digest` nodes for every leaf and internal node above `R_{i,r}`,
//! preserving 128-bit collision resistance everywhere across validators. Every vote in a proved
//! or verified light certificate shares the same slot (and therefore the same chunk):
//!
//! ```text
//!   subject -> statement_digest (32 B) -> prepared subject (RS codeword or stretched digest)
//!   payload + label + VoteSignature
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
//!                        |  single-leaf path of log2(NUM_ROOTS) siblings
//!                        v
//!                 chunk tree root    (full V::Digest)
//!                        |  bind variant parameters, tree dimensions and participant count
//!                        v
//!                 epoch super-root   (full V::Digest)
//! ```

use crate::{
    LABEL_LEN, Label, QuorumVariant, SEED_LEN,
    engine::{MAX_PARAM_BYTES, private::ConsensusEngine as _},
    rs::DIGEST_LEN,
    scheme::Variant,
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
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write,
    varint::{MAX_U64_VARINT_SIZE, UInt},
};
use commonware_cryptography::{
    Hasher, PublicKey as IdentityPublicKey, Signer as IdentitySigner,
    certificate::{
        AssemblyError, Attestation, Attester, Namespace, Signers, Subject, Verification,
    },
};
use commonware_cryptography_wots_c::{
    chains::MAX_N,
    merkle::{
        self, ChunkMajorCore, EpochKeyEngine, EpochTreeCore, SlotSignerCore, SuperTreeDomains,
        slots_per_root,
    },
};
pub use commonware_cryptography_wots_c::{
    consensus::EpochConfig,
    merkle::{AlignedEpochCommitment, ChunkSignerProof as AlignedSignerProof},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults, N3f1, Participant,
    iter::NonEmpty,
    ordered::{BiMap, Map, Set},
};
use core::{
    fmt::{self, Debug},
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
    participants: NonZeroU32,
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
    let digest = V::Hasher::hash(&[
        V::Engine::DOMAINS.vote,
        &params[..params_len],
        &participants.get().to_le_bytes(),
        &prefix[..prefix_len],
        namespace,
        msg,
    ]);
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(digest.as_ref());
    out
}

#[inline(always)]
fn check_committee_size<V: QuorumVariant, E: EpochConfig>(
    participants: usize,
) -> Option<NonZeroU32> {
    let n = NonZeroU32::new(u32::try_from(participants).ok()?)?;
    let slots = NonZeroUsize::new(E::SLOTS).expect("SLOTS is non-zero");
    V::supports_committee_for_slots(n, slots).then_some(n)
}

#[inline(always)]
const fn super_domains<V: QuorumVariant>() -> SuperTreeDomains {
    SuperTreeDomains {
        signer_meta: V::Engine::DOMAINS.lc_signer_meta,
        chunk_leaf: V::Engine::DOMAINS.lc_chunk_leaf,
        empty_chunk_leaf: V::Engine::DOMAINS.lc_empty_chunk_leaf,
        chunk_node: V::Engine::DOMAINS.lc_chunk_node,
        super_node: V::Engine::DOMAINS.lc_super_node,
        super_root: V::Engine::DOMAINS.lc_super_root,
    }
}

struct QuorumKeyEngine<V: QuorumVariant>(PhantomData<V>);

impl<V: QuorumVariant> EpochKeyEngine for QuorumKeyEngine<V> {
    type Key = V::Key;
    type Sig = V::Sig;
    type Payload = [u8; DIGEST_LEN];

    const NODE_LEN: usize = V::Engine::NODE_LEN;
    const DOMAIN_NODE: &'static [u8] = V::Engine::DOMAINS.node;
    const DOMAIN_EMPTY_ROOT: &'static [u8] = V::Engine::DOMAINS.empty_root;

    fn hash_n(parts: &[&[u8]]) -> [u8; MAX_N] {
        V::Engine::hash_n(parts, V::Engine::NODE_LEN)
    }

    fn decode_key(raw: &[u8]) -> Self::Key {
        V::Engine::decode_key(raw)
    }

    fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<Self::Key> {
        V::Engine::public_keys_batch(seed, label, start_counter, count)
    }

    fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &Self::Payload,
    ) -> Self::Sig {
        V::Engine::sign_stateless_payload(seed, label, counter, payload)
    }

    fn recover_key(
        label: Label,
        counter: u64,
        payload: &Self::Payload,
        signature: &Self::Sig,
    ) -> Option<Self::Key> {
        Some(V::Engine::recover_key_single(
            label, counter, payload, signature,
        ))
    }
}

#[inline]
fn compute_merkle_root_from_path<V: QuorumVariant, E: EpochConfig>(
    label: &Label,
    slot: u32,
    leaf: &[u8],
    path: &[V::Key],
) -> Option<(usize, [u8; MAX_N])> {
    merkle::compute_merkle_root_from_path::<QuorumKeyEngine<V>, E>(label, slot, leaf, path)
}

#[inline]
fn verify_merkle_path<V: QuorumVariant, E: EpochConfig>(
    roots: &EpochRoots<V, E>,
    slot: u32,
    leaf: &[u8],
    path: &[V::Key],
) -> bool {
    merkle::verify_merkle_path::<QuorumKeyEngine<V>, E>(
        &roots.label,
        &roots.roots,
        slot,
        leaf,
        path,
    )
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
    const SIZE: usize = LABEL_LEN + E::NUM_ROOTS * V::Key::SIZE;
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
    ///
    /// Verification binds only the identity signature, not proof of possession of the underlying
    /// one-time keys. Registration collectors should reject duplicate root sets before committee
    /// construction.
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
    core: EpochTreeCore<QuorumKeyEngine<V>, E>,
}

impl<V: QuorumVariant, E: EpochConfig> EpochTree<V, E> {
    /// Builds all subtrees sequentially.
    pub fn build(seed: [u8; SEED_LEN], label: Label) -> Self {
        Self::build_parallel(seed, label, &commonware_parallel::Sequential)
    }

    /// Builds all subtrees in parallel using strategy.
    pub fn build_parallel(seed: [u8; SEED_LEN], label: Label, strategy: &impl Strategy) -> Self {
        let active_roots = NonZeroUsize::new(E::NUM_ROOTS).expect("NUM_ROOTS is a power of two");
        Self::build_prefix(seed, label, active_roots, strategy)
    }

    /// Builds `active_roots` subtrees and fills unused entries with distinct empty commitments.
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
        Self {
            core: EpochTreeCore::build_prefix(seed, label, active_roots, strategy),
        }
    }

    /// Restores a full tree from its seed and registered roots.
    pub fn from_roots(seed: [u8; SEED_LEN], roots: EpochRoots<V, E>) -> Option<Self> {
        let active_roots = NonZeroUsize::new(E::NUM_ROOTS).expect("NUM_ROOTS is a power of two");
        Self::from_roots_prefix(seed, roots, active_roots)
    }

    /// Restores a tree with signing limited to the first `active_roots` subtrees.
    pub fn from_roots_prefix(
        seed: [u8; SEED_LEN],
        roots: EpochRoots<V, E>,
        active_roots: NonZeroUsize,
    ) -> Option<Self> {
        Some(Self {
            core: EpochTreeCore::from_roots_prefix(seed, roots.label, roots.roots, active_roots)?,
        })
    }

    /// Returns the public [EpochRoots] committed to by this tree.
    pub fn roots(&self) -> EpochRoots<V, E> {
        EpochRoots {
            label: self.core.label(),
            roots: self.core.roots().to_vec(),
            _epoch: PhantomData,
        }
    }

    /// Returns the number of active subtrees backed by real keys.
    pub const fn active_roots(&self) -> NonZeroUsize {
        self.core.active_roots()
    }

    /// Returns the maximum number of signing slots available in this tree.
    pub const fn max_slots(&self) -> usize {
        self.core.max_slots()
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

/// A signer bitmap followed by one [VoteSignature] per set bit. Always carries at least one
/// signer.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Certificate<V: QuorumVariant, E: EpochConfig> {
    signers: Signers,
    signatures: Vec<VoteSignature<V, E>>,
}

impl<V: QuorumVariant, E: EpochConfig> Certificate<V, E> {
    /// Pairs one vote signature per set bit in `signers` in ascending participant order.
    ///
    /// Returns `None` if `signers` is empty or `signatures.len() != signers.count()`.
    pub fn new(signers: Signers, signatures: Vec<VoteSignature<V, E>>) -> Option<Self> {
        let count = signers.count();
        (count != 0 && signatures.len() == count).then_some(Self {
            signers,
            signatures,
        })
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
        let signatures = commonware_codec::util::read_fixed_vec(buf, signers.count(), &())?;
        Self::new(signers, signatures).ok_or(CodecError::Invalid(
            "quasi::consensus::Certificate",
            "empty signers",
        ))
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

/// Signs once per protocol-assigned slot, in any order. Share one signer per tree.
/// Recover every slot that the protocol can still request before resuming signing.
#[derive(Debug)]
pub struct SlotSigner<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> {
    participants: NonZeroU32,
    core: SlotSignerCore<QuorumKeyEngine<V>, E>,
    namespace: N,
    _identity: PhantomData<P>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> SlotSigner<P, V, E, N> {
    /// Opens a tree at its registered participant index.
    ///
    /// Returns `None` if the committee size fails `V::supports_committee_for_slots` or `tree`'s
    /// roots are not registered in `participants`.
    pub fn new(
        namespace: &[u8],
        participants: &BiMap<P, EpochRoots<V, E>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        let participants_nz = check_committee_size::<V, E>(participants.len())?;
        let identity = participants.get_key(&tree.roots())?.clone();
        let index = participants.position(&identity)?;
        let core = SlotSignerCore::new(Participant::from_usize(index), tree.core);
        Some(Self {
            participants: participants_nz,
            core,
            namespace: N::derive(namespace),
            _identity: PhantomData,
        })
    }

    fn from_index(
        namespace: N,
        participants: NonZeroU32,
        index: Participant,
        tree: EpochTree<V, E>,
    ) -> Self {
        let core = SlotSignerCore::new(index, tree.core);
        Self {
            participants,
            core,
            namespace,
            _identity: PhantomData,
        }
    }

    /// Index of the registered signing tree.
    pub const fn index(&self) -> Participant {
        self.core.index()
    }

    /// Maximum number of active signing slots in this tree.
    pub const fn max_slots(&self) -> u32 {
        self.core.max_slots()
    }

    /// Number of registered participants bound by this signer.
    pub const fn participants(&self) -> NonZeroU32 {
        self.participants
    }

    /// Returns whether `slot` is within range and already spent.
    pub fn is_spent(&self, slot: u32) -> bool {
        self.core.is_spent(slot)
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
        let payload = self.vote_payload(subject);
        let (signature, path) = self.core.sign(slot, &payload)?;
        Some(VoteSignature {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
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
        let payload = self.vote_payload(subject);
        let (signature, path) = self.core.sign_exclusive(slot, exclude, &payload)?;
        Some(VoteSignature {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
    }

    fn vote_payload(&self, subject: impl Subject<Namespace = N>) -> [u8; DIGEST_LEN] {
        let digest = statement_digest::<V, E>(
            self.participants,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        V::Engine::single_vote_payload(&digest, self.participants, self.core.index().get())
    }
}

/// Rejects duplicate registered roots while allowing multiple unregistered (`None`) entries.
fn has_unique_roots<V: QuorumVariant, E: EpochConfig>(roots: &[Option<EpochRoots<V, E>>]) -> bool {
    let mut seen = BTreeSet::new();
    for entry in roots.iter().flatten() {
        if !seen.insert(entry) {
            return false;
        }
    }
    true
}

/// Slot-assigned `N3f1` quorum verifier and assembler for identity keys `P`, variant `V`,
/// epoch tree `E` and subject namespace `N`.
#[derive(Clone)]
pub struct Generic<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> {
    committee_size: NonZeroU32,
    participants: Arc<Set<P>>,
    roots: Arc<Vec<Option<EpochRoots<V, E>>>>,
    namespace: N,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> fmt::Debug
    for Generic<P, V, E, N>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generic")
            .field("committee_size", &self.committee_size)
            .field("participants", &self.participants)
            .finish_non_exhaustive()
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> Generic<P, V, E, N> {
    /// Creates a verifier and certificate assembler for `participants`.
    ///
    /// Returns `None` if the committee size fails `V::supports_committee_for_slots`.
    pub fn verifier(namespace: &[u8], participants: BiMap<P, EpochRoots<V, E>>) -> Option<Self> {
        let committee_size = check_committee_size::<V, E>(participants.len())?;
        let keys = participants.keys().clone();
        let roots: Vec<Option<EpochRoots<V, E>>> =
            participants.values().iter().cloned().map(Some).collect();
        Some(Self {
            committee_size,
            participants: Arc::new(keys),
            roots: Arc::new(roots),
            namespace: N::derive(namespace),
        })
    }

    /// Creates a verifier when zero or more participants registered epoch roots.
    ///
    /// Returns `None` if the committee size fails `V::supports_committee_for_slots` or two
    /// participants share identical registered roots. Collectors should reject duplicate root sets
    /// as registrations arrive.
    pub fn verifier_optional(
        namespace: &[u8],
        participants: Map<P, Option<EpochRoots<V, E>>>,
    ) -> Option<Self> {
        let committee_size = check_committee_size::<V, E>(participants.len())?;
        let keys = participants.keys().clone();
        let roots: Vec<Option<EpochRoots<V, E>>> = participants.values().to_vec();
        if !has_unique_roots(&roots) {
            return None;
        }
        Some(Self {
            committee_size,
            participants: Arc::new(keys),
            roots: Arc::new(roots),
            namespace: N::derive(namespace),
        })
    }

    /// Returns the ordered set of participant identity keys.
    pub fn participants(&self) -> &Set<P> {
        &self.participants
    }

    /// Returns whether `signer` registered epoch roots in this committee.
    pub fn has_roots(&self, signer: Participant) -> bool {
        self.roots_of(signer).is_some()
    }

    /// Opens a [SlotSigner] matching `tree` under this committee's namespace and registered roots.
    pub fn slot_signer(&self, tree: EpochTree<V, E>) -> Option<SlotSigner<P, V, E, N>> {
        let target = tree.roots();
        let index = self
            .roots
            .iter()
            .position(|entry| entry.as_ref() == Some(&target))?;
        Some(SlotSigner::from_index(
            self.namespace.clone(),
            self.committee_size,
            Participant::from_usize(index),
            tree,
        ))
    }

    #[inline]
    fn roots_of(&self, signer: Participant) -> Option<&EpochRoots<V, E>> {
        let idx: usize = signer.into();
        self.roots.get(idx)?.as_ref()
    }

    /// Verifies a single attestation share against its signer's registered roots.
    ///
    /// Individual shares are non-attributable. Unforgeability holds across a verified quorum.
    pub fn verify_attestation<S>(
        &self,
        subject: impl Subject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: Attester<Signature = VoteSignature<V, E>>,
    {
        let Some(roots) = self.roots_of(attestation.signer) else {
            return false;
        };
        let Some(vote) = attestation.signature.get() else {
            return false;
        };
        if (vote.slot as usize) >= E::SLOTS {
            return false;
        }
        let digest = statement_digest::<V, E>(
            self.committee_size,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        let payload =
            V::Engine::single_vote_payload(&digest, self.committee_size, attestation.signer.get());
        let pk = V::Engine::recover_key_single(
            roots.label,
            u64::from(vote.slot),
            &payload,
            &vote.signature,
        );
        verify_merkle_path(roots, vote.slot, pk.as_ref(), vote.path.as_ref())
    }

    /// Checks attestations in one pooled SIMD batch, preparing the subject once only when at
    /// least one attestation passes cheap membership, decode and slot checks.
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

        // Filter candidates before running subject preparation.
        let mut candidates = Vec::with_capacity(items.len());
        for (i, att) in items.iter().enumerate() {
            let Some(roots) = self.roots_of(att.signer) else {
                continue;
            };
            let Some(vote) = att.signature.get() else {
                continue;
            };
            if (vote.slot as usize) >= E::SLOTS {
                continue;
            }
            candidates.push((i, att.signer.get(), roots, vote));
        }

        let mut ok_flags = vec![false; items.len()];
        if !candidates.is_empty() {
            let digest = statement_digest::<V, E>(
                self.committee_size,
                subject.namespace(&self.namespace),
                &subject.message(),
            );
            let prepared = V::Engine::prepare_subject(&digest, self.committee_size);

            let mut batch_inputs = Vec::with_capacity(candidates.len());
            for &(_, signer, roots, vote) in &candidates {
                let payload = V::Engine::vote_payload(&prepared, signer);
                batch_inputs.push((roots, payload, vote));
            }

            let batch_ok = map_vote_batches::<V, _, _>(&batch_inputs, verify_votes_chunk, strategy);
            for ((item_idx, _, _, _), ok) in candidates.into_iter().zip(batch_ok) {
                ok_flags[item_idx] = ok;
            }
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

    /// Assembles a candidate certificate from an `N3f1` quorum of unique registered signers.
    pub fn assemble<S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate<V, E>, AssemblyError>
    where
        S: Attester<Signature = VoteSignature<V, E>>,
        I: Iterator<Item = Attestation<S>>,
    {
        self.assemble_with::<N3f1, S, I>(attestations)
    }

    /// Assembles a candidate certificate meeting fault threshold `F` from unique registered
    /// signers.
    pub fn assemble_with<F, S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate<V, E>, AssemblyError>
    where
        F: Faults,
        S: Attester<Signature = VoteSignature<V, E>>,
        I: Iterator<Item = Attestation<S>>,
    {
        let mut entries: Vec<(Participant, VoteSignature<V, E>)> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut common_slot: Option<u32> = None;

        for att in attestations {
            if self.roots_of(att.signer).is_none() {
                return Err(AssemblyError::UnknownSigner(att.signer));
            }
            if !seen.insert(att.signer) {
                return Err(AssemblyError::DuplicateSigner(att.signer));
            }
            let Some(vote) = att.signature.get().cloned() else {
                return Err(AssemblyError::MalformedSignature(att.signer));
            };
            if (vote.slot as usize) >= E::SLOTS {
                return Err(AssemblyError::MalformedSignature(att.signer));
            }
            match common_slot {
                Some(slot) if slot != vote.slot => return Err(AssemblyError::RecoveryFailed),
                None => common_slot = Some(vote.slot),
                _ => {}
            }
            entries.push((att.signer, vote));
        }

        let quorum = F::quorum(self.committee_size) as usize;
        if entries.len() < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum as u32,
                entries.len() as u32,
            ));
        }

        entries.sort_by_key(|(signer, _)| *signer);
        let signers = Signers::new(self.committee_size.get(), entries.iter().map(|(s, _)| *s))?;
        let signatures = entries.into_iter().map(|(_, v)| v).collect();

        Ok(Certificate {
            signers,
            signatures,
        })
    }

    /// Verifies pending votes and combines them with verified votes to form a certificate.
    pub fn optimistic_assemble<'a, S, R, I, J>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Certificate<V, E>, Verification<S>>
    where
        S: Attester<Signature = VoteSignature<V, E>>,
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
        self.assemble::<S, _>(all).map_err(|_| result)
    }

    /// Verifies an `N3f1` quorum of distinct registered signers sharing one slot.
    pub fn verify_certificate(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V, E>,
        strategy: &impl Strategy,
    ) -> bool {
        self.verify_certificate_with::<N3f1>(subject, certificate, strategy)
    }

    /// Verifies a certificate meeting fault threshold `F` of distinct registered signers sharing
    /// one slot.
    pub fn verify_certificate_with<F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V, E>,
        strategy: &impl Strategy,
    ) -> bool {
        if !self.check_certificate_structure::<F>(certificate) {
            return false;
        }
        let digest = statement_digest::<V, E>(
            self.committee_size,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        let prepared = V::Engine::prepare_subject(&digest, self.committee_size);
        let mut batch_inputs = Vec::with_capacity(certificate.signatures.len());
        self.push_certificate_votes(&prepared, certificate, &mut batch_inputs);
        map_vote_batches::<V, _, _>(&batch_inputs, verify_votes_chunk, strategy)
            .into_iter()
            .all(|ok| ok)
    }

    /// Verifies all pooled votes once across certificates under `N3f1` and returns one verdict per
    /// certificate in input order.
    pub fn verify_certificates<'a, S, I>(
        &self,
        certificates: I,
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        S: Subject<Namespace = N>,
        I: IntoIterator<Item = (S, &'a Certificate<V, E>)>,
    {
        self.verify_certificates_with::<N3f1, S, I>(certificates, strategy)
    }

    /// Verifies all pooled votes once across certificates under fault threshold `F` and returns
    /// one verdict per certificate in input order.
    pub fn verify_certificates_with<'a, F, S, I>(
        &self,
        certificates: I,
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        F: Faults,
        S: Subject<Namespace = N>,
        I: IntoIterator<Item = (S, &'a Certificate<V, E>)>,
    {
        let n = self.committee_size;
        let mut digest_index: BTreeMap<[u8; DIGEST_LEN], usize> = BTreeMap::new();
        let mut unique_digests: Vec<[u8; DIGEST_LEN]> = Vec::new();
        let mut staged: Vec<Option<(usize, &'a Certificate<V, E>)>> = Vec::new();

        for (subject, certificate) in certificates {
            if !self.check_certificate_structure::<F>(certificate) {
                staged.push(None);
                continue;
            }
            let digest =
                statement_digest::<V, E>(n, subject.namespace(&self.namespace), &subject.message());
            let idx = *digest_index.entry(digest).or_insert_with(|| {
                let next = unique_digests.len();
                unique_digests.push(digest);
                next
            });
            staged.push(Some((idx, certificate)));
        }

        // Prepare each distinct statement digest once, in parallel across cores.
        let prepared_subjects = strategy.map_collect_vec(&unique_digests, |digest| {
            V::Engine::prepare_subject(digest, n)
        });

        let mut items = Vec::new();
        let spans: Vec<Option<Range<usize>>> = staged
            .into_iter()
            .map(|entry| {
                let (idx, certificate) = entry?;
                let start = items.len();
                self.push_certificate_votes(&prepared_subjects[idx], certificate, &mut items);
                Some(start..items.len())
            })
            .collect();

        let valid = map_vote_batches::<V, _, _>(&items, verify_votes_chunk, strategy);
        spans
            .into_iter()
            .map(|span| span.is_some_and(|range| valid[range].iter().all(|&ok| ok)))
            .collect()
    }

    fn check_certificate_structure<F: Faults>(&self, certificate: &Certificate<V, E>) -> bool {
        if certificate.signers.len() != self.participants.len() {
            return false;
        }
        let quorum = F::quorum(self.committee_size) as usize;
        if certificate.signatures.len() < quorum {
            return false;
        }

        let mut common_slot: Option<u32> = None;
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            if self.roots_of(signer).is_none() {
                return false;
            }
            if (vote.slot as usize) >= E::SLOTS {
                return false;
            }
            match common_slot {
                Some(slot) if slot != vote.slot => return false,
                None => common_slot = Some(vote.slot),
                _ => {}
            }
        }
        true
    }

    fn push_certificate_votes<'a>(
        &'a self,
        prepared: &<V::Engine as crate::engine::private::ConsensusEngine>::PreparedSubject,
        certificate: &'a Certificate<V, E>,
        out: &mut Vec<VoteCheckItem<'a, V, E>>,
    ) {
        out.reserve(certificate.signatures.len());
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            let roots = self
                .roots_of(signer)
                .expect("validated participant index must have registered roots");
            let payload = V::Engine::vote_payload(prepared, signer.get());
            out.push((roots, payload, vote));
        }
    }

    /// Votes share one pooled SIMD batch of hash-chain evaluations.
    pub const fn is_batchable() -> bool {
        true
    }

    /// Individual shares are non-attributable. Unforgeability holds only at quorum.
    pub const fn is_attributable() -> bool {
        false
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

    /// Builds an [AlignedEpochSuperTree] committing all participants for light-client proofs.
    /// Unregistered positions hash to empty chunk leaves.
    pub fn aligned_epoch_super_tree(
        &self,
        strategy: &impl Strategy,
    ) -> Option<AlignedEpochSuperTree<P, V, E>> {
        AlignedEpochSuperTree::build_slice(&self.participants, &self.roots, strategy)
    }
}

fn map_vote_batches<V: QuorumVariant, T: Sync, R: Clone + Send>(
    items: &[T],
    process: impl Fn(&[T]) -> Vec<R> + Sync,
    strategy: &impl Strategy,
) -> Vec<R> {
    let work = V::Engine::VERIFY_WORK_PER_VOTE;
    strategy.run_batches(items.len(), V::Engine::MIN_VERIFY_BATCH, work, |batches| {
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

/// Identifies the signing validators and carries the shared single-chunk Merkle multiproof for a
/// [Certificate]. Every node in the upper chunk-major trees uses the variant's full digest.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct AlignedCertificateProof<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    /// Per-signer identities and labels in ascending participant order matching
    /// `certificate.signers`.
    pub signers: Vec<AlignedSignerProof<P>>,
    /// Participant multiproof for the single active chunk followed by the upper chunk-tree path.
    pub proof: Vec<V::Digest>,
    /// Fixes the epoch layout (`E::NUM_ROOTS`) used to bound decoding.
    _epoch: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Write
    for AlignedCertificateProof<P, V, E>
{
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        self.proof.write(buf);
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> EncodeSize
    for AlignedCertificateProof<P, V, E>
{
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.proof.encode_size()
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> AlignedCertificateProof<P, V, E> {
    /// Constructs an [AlignedCertificateProof] from ordered signer metadata and canonical
    /// multiproof siblings.
    pub const fn new(signers: Vec<AlignedSignerProof<P>>, proof: Vec<V::Digest>) -> Self {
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
        let (signers, proof) = merkle::read_aligned_proof::<P, V::Digest, E>(
            buf,
            max_participants,
            expected_signers,
            "quasi::consensus::AlignedLightCertificate",
        )?;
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
        let (signers, proof) = merkle::arbitrary_aligned_proof::<P, V::Digest, E>(u, count)?;
        Ok(Self::new(signers, proof))
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Read
    for AlignedCertificateProof<P, V, E>
{
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        Self::read_cfg_inner(buf, *max_participants, None)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> arbitrary::Arbitrary<'a>
    for AlignedCertificateProof<P, V, E>
where
    P: arbitrary::Arbitrary<'a>,
    V::Digest: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let count = u.int_in_range(1usize..=8usize)?;
        Self::arbitrary_with_signers(u, count)
    }
}

/// Consensus [Certificate] bundled with its upper [AlignedCertificateProof] for light-client
/// verification against an [AlignedEpochCommitment].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct AlignedLightCertificate<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    /// Unmodified consensus certificate.
    pub certificate: Certificate<V, E>,
    /// Upper Merkle proof opening each signer's recovered subtree root to the epoch super-root.
    pub proof: AlignedCertificateProof<P, V, E>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Write
    for AlignedLightCertificate<P, V, E>
{
    fn write(&self, buf: &mut impl BufMut) {
        self.certificate.write(buf);
        self.proof.write(buf);
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> EncodeSize
    for AlignedLightCertificate<P, V, E>
{
    fn encode_size(&self) -> usize {
        self.certificate.encode_size() + self.proof.encode_size()
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Read
    for AlignedLightCertificate<P, V, E>
{
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        let certificate = Certificate::<V, E>::read_cfg(buf, max_participants)?;
        let proof = AlignedCertificateProof::<P, V, E>::read_cfg_inner(
            buf,
            *max_participants,
            Some(certificate.signatures.len()),
        )?;
        Ok(Self { certificate, proof })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> arbitrary::Arbitrary<'a>
    for AlignedLightCertificate<P, V, E>
where
    P: arbitrary::Arbitrary<'a>,
    V::Digest: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let certificate = Certificate::<V, E>::arbitrary(u)?;
        let proof =
            AlignedCertificateProof::arbitrary_with_signers(u, certificate.signatures.len())?;
        Ok(Self { certificate, proof })
    }
}

/// A full node's chunk-major commitment to the committee. Retains the upper chunk tree,
/// precomputed signer metadata digests and packed transposed subtree roots so active chunk trees
/// can be rebuilt on demand during proof generation without keeping all chunk trees in memory.
#[derive(Clone, Debug)]
pub struct AlignedEpochSuperTree<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    core: ChunkMajorCore<P, V::Hasher>,
    _phantom: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> AlignedEpochSuperTree<P, V, E> {
    /// Builds a chunk-major commitment to the ordered committee.
    pub fn build(
        participants: &BiMap<P, EpochRoots<V, E>>,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let _ = check_committee_size::<V, E>(participants.len())?;
        let mut identities = Vec::with_capacity(participants.len());
        let mut labels = Vec::with_capacity(participants.len());
        let mut roots = Vec::with_capacity(participants.len());
        for (id, r) in participants.keys().iter().zip(participants.values()) {
            identities.push(id.clone());
            labels.push(r.label);
            roots.push(r.roots());
        }
        let mut params = [0u8; MAX_PARAM_BYTES];
        let param_len = V::Engine::write_parameters::<E>(&mut params);
        let core = ChunkMajorCore::build(
            identities,
            labels,
            &roots,
            E::NUM_ROOTS,
            V::Engine::NODE_LEN,
            &params[..param_len],
            super_domains::<V>(),
            strategy,
        )?;
        Some(Self {
            core,
            _phantom: PhantomData,
        })
    }

    /// Builds a chunk-major commitment when zero or more participants registered roots.
    /// Unregistered positions hash to empty chunk leaves.
    pub fn build_optional(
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
        if participants.len() != roots.len() {
            return None;
        }
        let _ = check_committee_size::<V, E>(participants.len())?;
        let identities: Vec<P> = participants.iter().cloned().collect();
        let registrations: Vec<Option<(Label, &[V::Key])>> = roots
            .iter()
            .map(|entry| entry.as_ref().map(|r| (r.label, r.roots())))
            .collect();
        let mut params = [0u8; MAX_PARAM_BYTES];
        let param_len = V::Engine::write_parameters::<E>(&mut params);
        let core = ChunkMajorCore::build_optional(
            identities,
            &registrations,
            E::NUM_ROOTS,
            V::Engine::NODE_LEN,
            &params[..param_len],
            super_domains::<V>(),
            strategy,
        )?;
        Some(Self {
            core,
            _phantom: PhantomData,
        })
    }

    /// Returns the commitment to authenticate at the epoch boundary.
    pub const fn commitment(&self) -> AlignedEpochCommitment<V::Digest> {
        self.core.commitment()
    }

    /// Constructs an [AlignedCertificateProof] for a same-slot [Certificate] without verifying
    /// signatures or quorum.
    pub fn prove(
        &self,
        certificate: &Certificate<V, E>,
    ) -> Option<AlignedCertificateProof<P, V, E>> {
        if certificate.signers.len() != self.core.commitment().participants.get() as usize {
            return None;
        }
        let count = certificate.signatures.len();

        let per_root = slots_per_root::<E>();
        let mut common_slot: Option<u32> = None;
        let mut signer_chunks = Vec::with_capacity(count);
        for (signer, vote) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
        {
            if (vote.slot as usize) >= E::SLOTS {
                return None;
            }
            match common_slot {
                Some(slot) if slot != vote.slot => return None,
                None => common_slot = Some(vote.slot),
                _ => {}
            }
            signer_chunks.push((signer.get(), (vote.slot as usize) / per_root));
        }

        let (signers, proof) = self.core.prove(&signer_chunks)?;
        Some(AlignedCertificateProof::new(signers, proof))
    }

    /// Wraps `certificate` with its upper [AlignedCertificateProof] as a self-contained
    /// [AlignedLightCertificate].
    pub fn prove_certificate(
        &self,
        certificate: Certificate<V, E>,
    ) -> Option<AlignedLightCertificate<P, V, E>> {
        let proof = self.prove(&certificate)?;
        Some(AlignedLightCertificate { certificate, proof })
    }
}

/// Verifies aligned light certificates against a trusted [AlignedEpochCommitment] and protocol
/// namespace under `N3f1`.
#[derive(Clone)]
pub struct AlignedLightClientVerifier<
    P: IdentityPublicKey,
    V: QuorumVariant,
    E: EpochConfig,
    N: Namespace,
> {
    namespace: N,
    commitment: AlignedEpochCommitment<V::Digest>,
    _phantom: PhantomData<(P, V, E)>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> fmt::Debug
    for AlignedLightClientVerifier<P, V, E, N>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlignedLightClientVerifier")
            .field("commitment", &self.commitment)
            .finish_non_exhaustive()
    }
}

type LightVoteCheckItem<'a, P, V, E> = (
    u32,
    &'a AlignedSignerProof<P>,
    [u8; DIGEST_LEN],
    &'a VoteSignature<V, E>,
);

fn recover_chunk_leaves_chunk<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig>(
    chunk: &[LightVoteCheckItem<'_, P, V, E>],
) -> Vec<Option<(u32, u32, V::Digest)>> {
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
            let signer_meta = merkle::hash_signer_meta::<P, V::Hasher>(
                V::Engine::DOMAINS.lc_signer_meta,
                idx,
                &signer_proof.identity,
                &signer_proof.label,
            );
            let leaf = merkle::hash_chunk_leaf::<V::Hasher>(
                V::Engine::DOMAINS.lc_chunk_leaf,
                chunk_idx,
                idx,
                &signer_meta,
                &r_r[..V::Engine::NODE_LEN],
            );
            Some((chunk_idx, idx, leaf))
        })
        .collect()
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace>
    AlignedLightClientVerifier<P, V, E, N>
{
    /// Opens the authenticated commitment for this epoch.
    ///
    /// Returns `None` if `commitment.participants` fails `V::supports_committee_for_slots`.
    pub fn new(namespace: &[u8], commitment: AlignedEpochCommitment<V::Digest>) -> Option<Self> {
        let slots = NonZeroUsize::new(E::SLOTS).expect("SLOTS is non-zero");
        if !V::supports_committee_for_slots(commitment.participants, slots) {
            return None;
        }
        Some(Self {
            namespace: N::derive(namespace),
            commitment,
            _phantom: PhantomData,
        })
    }

    /// Returns the trusted epoch commitment.
    pub const fn commitment(&self) -> AlignedEpochCommitment<V::Digest> {
        self.commitment
    }

    /// Bounded codec config for decoding [Certificate]s under this epoch.
    pub const fn certificate_codec_config(&self) -> usize {
        self.commitment.participants.get() as usize
    }

    /// Bounded codec config for decoding [AlignedCertificateProof]s under this epoch.
    pub const fn proof_codec_config(&self) -> usize {
        self.commitment.participants.get() as usize
    }

    /// Upper bound on the encoded size of an [AlignedCertificateProof].
    pub fn max_proof_size(participants: u32) -> usize {
        ChunkMajorCore::<P, V::Hasher>::max_proof_size::<E>(participants)
    }

    /// Upper bound on the encoded size of an [AlignedLightCertificate] for `participants`
    /// validators.
    pub fn max_light_certificate_size(participants: u32) -> usize {
        Generic::<P, V, E, N>::max_certificate_size(participants)
            .saturating_add(Self::max_proof_size(participants))
    }

    /// Verifies an unmodified consensus [Certificate] and its upper [AlignedCertificateProof]
    /// under `N3f1` against this verifier's [AlignedEpochCommitment].
    pub fn verify_certificate(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V, E>,
        proof: &AlignedCertificateProof<P, V, E>,
        strategy: &impl Strategy,
    ) -> bool {
        self.verify_certificate_with::<N3f1>(subject, certificate, proof, strategy)
    }

    /// Verifies an unmodified consensus [Certificate] and its upper [AlignedCertificateProof]
    /// under fault threshold `F` against this verifier's [AlignedEpochCommitment].
    pub fn verify_certificate_with<F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V, E>,
        proof: &AlignedCertificateProof<P, V, E>,
        strategy: &impl Strategy,
    ) -> bool {
        if !self.check_light_structure::<F>(certificate, proof) {
            return false;
        }
        let participants = self.commitment.participants;
        let digest = statement_digest::<V, E>(
            participants,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        let prepared = V::Engine::prepare_subject(&digest, participants);
        let mut items = Vec::with_capacity(certificate.signatures.len());
        self.push_light_votes(&prepared, certificate, proof, &mut items);
        let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves_chunk, strategy);
        self.verify_leaves(&recovered, &proof.proof)
    }

    /// Verifies the pooled votes once under `N3f1` and checks each certificate against its proof.
    pub fn verify_certificates<'a, S, I>(
        &self,
        certificates: I,
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        S: Subject<Namespace = N>,
        I: IntoIterator<
            Item = (
                S,
                &'a Certificate<V, E>,
                &'a AlignedCertificateProof<P, V, E>,
            ),
        >,
    {
        self.verify_certificates_with::<N3f1, S, I>(certificates, strategy)
    }

    /// Verifies the pooled votes once under fault threshold `F` and checks each certificate
    /// against its proof.
    pub fn verify_certificates_with<'a, F, S, I>(
        &self,
        certificates: I,
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        F: Faults,
        S: Subject<Namespace = N>,
        I: IntoIterator<
            Item = (
                S,
                &'a Certificate<V, E>,
                &'a AlignedCertificateProof<P, V, E>,
            ),
        >,
    {
        let participants = self.commitment.participants;
        let mut digest_index: BTreeMap<[u8; DIGEST_LEN], usize> = BTreeMap::new();
        let mut unique_digests: Vec<[u8; DIGEST_LEN]> = Vec::new();
        let mut staged: Vec<(
            Option<(
                usize,
                &'a Certificate<V, E>,
                &'a AlignedCertificateProof<P, V, E>,
            )>,
            &'a [V::Digest],
        )> = Vec::new();

        for (subject, certificate, proof) in certificates {
            if !self.check_light_structure::<F>(certificate, proof) {
                staged.push((None, &proof.proof));
                continue;
            }
            let digest = statement_digest::<V, E>(
                participants,
                subject.namespace(&self.namespace),
                &subject.message(),
            );
            let idx = *digest_index.entry(digest).or_insert_with(|| {
                let next = unique_digests.len();
                unique_digests.push(digest);
                next
            });
            staged.push((Some((idx, certificate, proof)), &proof.proof));
        }

        // Prepare each distinct statement digest once, in parallel across cores.
        let prepared_subjects = strategy.map_collect_vec(&unique_digests, |digest| {
            V::Engine::prepare_subject(digest, participants)
        });

        let mut items = Vec::new();
        let spans: Vec<(Option<Range<usize>>, &'a [V::Digest])> = staged
            .into_iter()
            .map(|(entry, proof_hashes)| {
                let span = entry.map(|(idx, certificate, proof)| {
                    let start = items.len();
                    self.push_light_votes(&prepared_subjects[idx], certificate, proof, &mut items);
                    start..items.len()
                });
                (span, proof_hashes)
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

    fn verify_leaves(&self, leaves: &[Option<(u32, u32, V::Digest)>], proof: &[V::Digest]) -> bool {
        let mut params = [0u8; MAX_PARAM_BYTES];
        let param_len = V::Engine::write_parameters::<E>(&mut params);
        ChunkMajorCore::<P, V::Hasher>::verify_leaves(
            self.commitment,
            E::NUM_ROOTS,
            &params[..param_len],
            super_domains::<V>(),
            leaves,
            proof,
        )
    }

    fn check_light_structure<F: Faults>(
        &self,
        certificate: &Certificate<V, E>,
        proof: &AlignedCertificateProof<P, V, E>,
    ) -> bool {
        let participants = self.commitment.participants.get();
        if certificate.signers.len() != participants as usize {
            return false;
        }
        let quorum = F::quorum(self.commitment.participants) as usize;
        let count = certificate.signatures.len();
        if count < quorum || proof.signers.len() != count {
            return false;
        }

        let mut common_slot: Option<u32> = None;
        for vote in &certificate.signatures {
            if (vote.slot as usize) >= E::SLOTS {
                return false;
            }
            match common_slot {
                Some(slot) if slot != vote.slot => return false,
                None => common_slot = Some(vote.slot),
                _ => {}
            }
        }
        true
    }

    fn push_light_votes<'a>(
        &self,
        prepared: &<V::Engine as crate::engine::private::ConsensusEngine>::PreparedSubject,
        certificate: &'a Certificate<V, E>,
        proof: &'a AlignedCertificateProof<P, V, E>,
        out: &mut Vec<LightVoteCheckItem<'a, P, V, E>>,
    ) {
        out.reserve(certificate.signatures.len());
        for ((signer, vote), signer_proof) in certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
            .zip(proof.signers.iter())
        {
            let payload = V::Engine::vote_payload(prepared, signer.get());
            out.push((signer.get(), signer_proof, payload, vote));
        }
    }
}

#[doc(hidden)]
pub mod __private {
    #[cfg(not(feature = "std"))]
    pub use alloc::vec::Vec;
    pub use commonware_cryptography;
    pub use commonware_parallel;
    pub use commonware_utils::{self, N3f1};
    pub use rand_core;
    #[cfg(feature = "std")]
    pub use std::vec::Vec;
}

/// Generates a read-only `N3f1` `QuorumVerifier` and `AlignedLightVerifier` for a
/// [QuorumVariant](crate::QuorumVariant) and protocol `Subject` / `Namespace`.
///
/// Sign assigned-slot votes directly with [SlotSigner](crate::consensus::SlotSigner). Callers
/// must enforce the protocol-assigned slot per subject and bind the slot or view in
/// `Subject::message()`. Deterministic QUASI variants require every honest signer of a slot to
/// sign the same statement.
#[macro_export]
macro_rules! impl_certificate_quasi {
    ($subject:ty, $namespace:ty) => {
        /// Protocol-specific `N3f1` quorum verifier and certificate assembler for a
        /// `QuorumVariant`.
        #[derive(Clone, Debug)]
        pub struct QuorumVerifier<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::Generic<P, V, E, $namespace>,
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > QuorumVerifier<P, V, E>
        {
            /// Creates a quorum verifier if `participants` satisfies
            /// `V::supports_committee_for_slots`.
            pub fn new(
                namespace: &[u8],
                participants: $crate::consensus::__private::commonware_utils::ordered::BiMap<
                    P,
                    $crate::consensus::EpochRoots<V, E>,
                >,
            ) -> ::core::option::Option<Self> {
                ::core::option::Option::Some(Self {
                    generic: $crate::consensus::Generic::verifier(namespace, participants)?,
                })
            }

            /// Creates a quorum verifier when zero or more participants registered epoch roots.
            pub fn new_optional(
                namespace: &[u8],
                participants: $crate::consensus::__private::commonware_utils::ordered::Map<
                    P,
                    ::core::option::Option<$crate::consensus::EpochRoots<V, E>>,
                >,
            ) -> ::core::option::Option<Self> {
                ::core::option::Option::Some(Self {
                    generic: $crate::consensus::Generic::verifier_optional(
                        namespace,
                        participants,
                    )?,
                })
            }

            /// Returns whether `signer` registered epoch roots in this committee.
            pub fn has_roots(
                &self,
                signer: $crate::consensus::__private::commonware_utils::Participant,
            ) -> bool {
                self.generic.has_roots(signer)
            }

            /// Opens a `SlotSigner` matching `tree` under this committee's namespace and
            /// registered roots.
            pub fn slot_signer(
                &self,
                tree: $crate::consensus::EpochTree<V, E>,
            ) -> ::core::option::Option<$crate::consensus::SlotSigner<P, V, E, $namespace>> {
                self.generic.slot_signer(tree)
            }

            /// Assembles a certificate meeting fault threshold `F` from unique registered signers
            /// sharing one slot.
            pub fn assemble_with<F, I>(
                &self,
                attestations: $crate::consensus::__private::commonware_utils::iter::NonEmpty<I>,
            ) -> ::core::result::Result<
                $crate::consensus::Certificate<V, E>,
                $crate::consensus::__private::commonware_cryptography::certificate::AssemblyError,
            >
            where
                F: $crate::consensus::__private::commonware_utils::Faults,
                I: ::core::iter::Iterator<
                    Item = $crate::consensus::__private::commonware_cryptography::certificate::Attestation<Self>,
                >,
            {
                self.generic.assemble_with::<F, Self, I>(attestations)
            }

            /// Verifies pooled certificates under fault threshold `F`.
            pub fn verify_certificates_with<'a, F, D>(
                &self,
                certificates: &[(
                    <Self as $crate::consensus::__private::commonware_cryptography::certificate::Verifier>::Subject<'a, D>,
                    &'a $crate::consensus::Certificate<V, E>,
                )],
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::Vec<bool>
            where
                F: $crate::consensus::__private::commonware_utils::Faults,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
            {
                self.generic
                    .verify_certificates_with::<F, _, _>(certificates.iter().cloned(), strategy)
            }

            /// Builds an `AlignedEpochSuperTree` committing all participants for light-client
            /// proofs. Unregistered positions hash to empty chunk leaves.
            pub fn aligned_epoch_super_tree(
                &self,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> ::core::option::Option<$crate::consensus::AlignedEpochSuperTree<P, V, E>> {
                self.generic.aligned_epoch_super_tree(strategy)
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::UnboundedCodec
            for QuorumVerifier<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Verifier
            for QuorumVerifier<P, V, E>
        {
            type Subject<'a, D: $crate::consensus::__private::commonware_cryptography::Digest> =
                $subject;
            type Faults = $crate::consensus::__private::N3f1;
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
                    .verify_certificate(subject, certificate, strategy)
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
                self.generic
                    .verify_certificates(certificates.iter().cloned(), strategy)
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
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Roster
            for QuorumVerifier<P, V, E>
        {
            type Name = P;

            fn me(
                &self,
            ) -> ::core::option::Option<
                $crate::consensus::__private::commonware_cryptography::certificate::Membership,
            > {
                ::core::option::Option::None
            }

            fn participants(
                &self,
            ) -> &$crate::consensus::__private::commonware_utils::ordered::Set<Self::Name> {
                self.generic.participants()
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Attester
            for QuorumVerifier<P, V, E>
        {
            type Signature = $crate::consensus::VoteSignature<V, E>;

            fn verify_attestation<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestation: &$crate::consensus::__private::commonware_cryptography::certificate::Attestation<Self>,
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
            ) -> $crate::consensus::__private::commonware_cryptography::certificate::Verification<Self>
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::consensus::__private::commonware_cryptography::certificate::Attestation<Self>,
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
                $crate::consensus::__private::commonware_cryptography::certificate::Verification<Self>,
            >
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::consensus::__private::commonware_cryptography::certificate::Attestation<Self>,
                >,
                I::IntoIter: ::core::iter::ExactSizeIterator,
                J: ::core::iter::IntoIterator<
                    Item = &'a $crate::consensus::__private::commonware_cryptography::certificate::Attestation<Self>,
                >,
            {
                self.generic.optimistic_assemble::<Self, _, _, _>(
                    rng, subject, pending, verified, strategy,
                )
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
                    Item = $crate::consensus::__private::commonware_cryptography::certificate::Attestation<Self>,
                >,
            {
                self.generic.assemble::<Self, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_batchable()
            }
        }

        /// Verifies aligned certificates against an authenticated `AlignedEpochCommitment`
        /// under `N3f1`.
        #[derive(Clone, Debug)]
        pub struct AlignedLightVerifier<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::AlignedLightClientVerifier<P, V, E, $namespace>,
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > AlignedLightVerifier<P, V, E>
        {
            /// Opens the authenticated commitment for this epoch if its committee size satisfies
            /// `V::supports_committee_for_slots`.
            pub fn new(
                namespace: &[u8],
                commitment: $crate::consensus::AlignedEpochCommitment<V::Digest>,
            ) -> ::core::option::Option<Self> {
                ::core::option::Option::Some(Self {
                    generic: $crate::consensus::AlignedLightClientVerifier::new(
                        namespace, commitment,
                    )?,
                })
            }

            /// Returns the trusted epoch commitment.
            pub const fn commitment(
                &self,
            ) -> $crate::consensus::AlignedEpochCommitment<V::Digest> {
                self.generic.commitment()
            }

            /// Returns the decoding limit for `AlignedCertificateProof`.
            pub const fn proof_codec_config(&self) -> usize {
                self.generic.proof_codec_config()
            }

            /// Bounds the encoded size of an `AlignedCertificateProof`.
            pub fn max_proof_size(participants: u32) -> usize {
                $crate::consensus::AlignedLightClientVerifier::<P, V, E, $namespace>::max_proof_size(
                    participants,
                )
            }

            /// Verifies an unmodified `Certificate` paired with a borrowed
            /// `AlignedCertificateProof` without cloning.
            pub fn verify_proof<D: $crate::consensus::__private::commonware_cryptography::Digest>(
                &self,
                subject: <Self as $crate::consensus::__private::commonware_cryptography::certificate::Verifier>::Subject<'_, D>,
                certificate: &$crate::consensus::Certificate<V, E>,
                proof: &$crate::consensus::AlignedCertificateProof<P, V, E>,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> bool {
                self.generic
                    .verify_certificate(subject, certificate, proof, strategy)
            }

            /// Verifies pooled aligned light certificates under fault threshold `F`.
            pub fn verify_certificates_with<'a, F, D>(
                &self,
                certificates: &[(
                    <Self as $crate::consensus::__private::commonware_cryptography::certificate::Verifier>::Subject<'a, D>,
                    &'a $crate::consensus::AlignedLightCertificate<P, V, E>,
                )],
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::Vec<bool>
            where
                F: $crate::consensus::__private::commonware_utils::Faults,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
            {
                self.generic.verify_certificates_with::<F, _, _>(
                    certificates
                        .iter()
                        .cloned()
                        .map(|(subject, cert)| (subject, &cert.certificate, &cert.proof)),
                    strategy,
                )
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::UnboundedCodec
            for AlignedLightVerifier<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                u32::MAX as usize
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::Verifier
            for AlignedLightVerifier<P, V, E>
        {
            type Subject<'a, D: $crate::consensus::__private::commonware_cryptography::Digest> =
                $subject;
            type Faults = $crate::consensus::__private::N3f1;
            type Certificate = $crate::consensus::AlignedLightCertificate<P, V, E>;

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
                self.generic.verify_certificate(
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
                self.generic.verify_certificates(
                    certificates
                        .iter()
                        .cloned()
                        .map(|(subject, cert)| (subject, &cert.certificate, &cert.proof)),
                    strategy,
                )
            }

            fn max_certificate_size(participants: u32) -> usize {
                $crate::consensus::AlignedLightClientVerifier::<P, V, E, $namespace>::max_light_certificate_size(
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
        QuasiBlake3Q1, QuasiBlake3Q2, QuasiBlake3Q6, QuasiBlake3Q8, QuasiBlake3Q16, QuasiSha3Q1,
        QuasiSha256Q1, TreeLayout, rs,
        sugar::{
            Signature as SugarSignature, SugarBlake3S2W1024, SugarBlake3S3W512UnstretchedCompact,
            SugarBlake3S3W1024, SugarSha3S3W512UnstretchedCompact,
            SugarSha256S3W512UnstretchedCompact,
        },
    };
    use bytes::Bytes;
    use commonware_codec::{Copying, Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Digest,
        certificate::{UnboundedCodec as _, Verifier as _},
        ed25519::{PrivateKey as EdPrivateKey, PublicKey as EdPublicKey},
        sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{N3f1, test_rng};
    use core::num::NonZeroU32;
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

    impl_certificate_quasi!(TestSubject<'a, D>, TestNs);

    struct Part;

    impl Faults for Part {
        fn quorum(_total: NonZeroU32) -> u32 {
            1
        }

        fn max_faults(_total: NonZeroU32) -> u32 {
            0
        }
    }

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
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            keys.push((pk, seed, label));
        }
        keys.sort_by(|a, b| a.0.cmp(&b.0));

        let trees: Vec<EpochTree<V, E>> = keys
            .iter()
            .map(|(_, seed, label)| {
                EpochTree::<V, E>::build_prefix(
                    *seed,
                    *label,
                    NonZeroUsize::new(active_roots).unwrap(),
                    strategy,
                )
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
        assert!(!QuorumVerifier::<EdPublicKey, V, E>::is_attributable());
        assert!(QuorumVerifier::<EdPublicKey, V, E>::is_batchable());

        let atts: Vec<Attestation<QuorumVerifier<EdPublicKey, V, E>>> = trees
            .into_iter()
            .take(quorum)
            .map(|t| {
                let mut signer = SlotSigner::new(ns, &participants, t).unwrap();
                let sig = signer.sign(0, subject).expect("slot available");
                Attestation {
                    signer: signer.index(),
                    signature: sig.into(),
                }
            })
            .collect();

        let verifier =
            QuorumVerifier::<EdPublicKey, V, E>::new(ns, participants).expect("sound committee");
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
        let super_tree = verifier
            .aligned_epoch_super_tree(&strategy)
            .expect("super tree");
        let light_cert = super_tree
            .prove_certificate(cert.clone())
            .expect("light cert");
        let encoded = light_cert.encode();
        let decoded = AlignedLightCertificate::<EdPublicKey, V, E>::decode_cfg(
            encoded.clone(),
            &verifier.certificate_codec_config(),
        )
        .expect("bounded decode");
        assert_eq!(decoded, light_cert);
        let decoded_unbounded = AlignedLightCertificate::<EdPublicKey, V, E>::decode_cfg(
            encoded.clone(),
            &QuorumVerifier::<EdPublicKey, V, E>::certificate_codec_config_unbounded(),
        )
        .expect("unbounded decode");
        assert_eq!(decoded_unbounded, light_cert);
        assert!(
            encoded.len()
                <= AlignedLightClientVerifier::<EdPublicKey, V, E, TestNs>::max_light_certificate_size(
                    n as u32
                )
        );

        let lv = AlignedLightVerifier::<EdPublicKey, V, E>::new(ns, super_tree.commitment())
            .expect("sound commitment");
        assert_eq!(lv.commitment(), super_tree.commitment());
        assert_eq!(lv.proof_codec_config(), n);
        assert!(
            light_cert.proof.encode().len()
                <= AlignedLightVerifier::<EdPublicKey, V, E>::max_proof_size(n as u32)
        );
        assert!(lv.verify_proof(
            subject,
            &light_cert.certificate,
            &light_cert.proof,
            &strategy
        ));
        assert!(lv.verify_certificate(&mut rng, subject, &light_cert, &strategy));
        assert!(!lv.verify_certificate(&mut rng, bad_subject, &light_cert, &strategy));
    }

    #[test]
    fn committee_soundness_enforced_at_construction() {
        let strategy = Sequential;
        let ns = b"soundness-check";

        // Q1 requires n >= 92 under N3f1. Reject n = 91 across every entry point.
        let (p91, t91) = build_committee::<QuasiBlake3Q1, SlotMajor64>(91, 2, 10, &strategy);
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::verifier(ns, p91.clone())
                .is_none()
        );
        assert!(
            SlotSigner::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::new(
                ns,
                &p91,
                t91.into_iter().next().unwrap(),
            )
            .is_none()
        );
        assert!(AlignedEpochSuperTree::build(&p91, &strategy).is_none());
        assert!(
            AlignedLightClientVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::new(
                ns,
                AlignedEpochCommitment {
                    participants: NonZeroU32::new(91).unwrap(),
                    root: <QuasiBlake3Q1 as QuorumVariant>::Digest::EMPTY,
                },
            )
            .is_none()
        );

        // Q2 requires n >= 44 under N3f1. Reject n = 43.
        let (p43, _) = build_committee::<QuasiBlake3Q2, SlotMajor64>(43, 2, 11, &strategy);
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q2, SlotMajor64, TestNs>::verifier(ns, p43).is_none()
        );

        // Q16 requires n >= 2 under N3f1. Reject n = 1.
        let (p1, _) = build_committee::<QuasiBlake3Q16, SlotMajor64>(1, 2, 12, &strategy);
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::verifier(ns, p1).is_none()
        );
    }

    #[test]
    fn slot_major_and_subtree_committees_across_regimes() {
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
        let strategy = Sequential;
        let n = 100usize;
        let f = N3f1::max_faults(NonZeroU32::new(n as u32).unwrap()) as usize;
        let quorum = N3f1::quorum(NonZeroU32::new(n as u32).unwrap()) as usize;
        let honest = quorum - f;

        let (participants, trees) =
            build_committee::<QuasiBlake3Q1, SlotMajor64>(n, 2, 200, &strategy);
        let ns = b"adversarial-quasi";
        let verifier = QuorumVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor64>::new(
            ns,
            participants.clone(),
        )
        .unwrap();

        let m1 = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x11; 32]),
        };
        let n_nz = NonZeroU32::new(n as u32).unwrap();
        let d_nz = NonZeroUsize::new(1).unwrap();
        let d1 = statement_digest::<QuasiBlake3Q1, SlotMajor64>(
            n_nz,
            m1.namespace(&TestNs::derive(ns)),
            &m1.message(),
        );
        let mut sym1_p0 = [0u8; 1];
        rs::encode_party(&d1, n_nz, 0, d_nz, &mut sym1_p0);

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
                n_nz,
                cand.namespace(&TestNs::derive(ns)),
                &cand.message(),
            );
            let mut sym2_p0 = [0u8; 1];
            rs::encode_party(&d2, n_nz, 0, d_nz, &mut sym2_p0);
            if sym2_p0 == sym1_p0 && d2 != d1 {
                m2 = cand;
                break;
            }
        }
        assert_ne!(m1.digest, m2.digest);

        let mut signers: Vec<_> = trees
            .into_iter()
            .map(|t| SlotSigner::new(ns, &participants, t).unwrap())
            .collect();

        // Honest signer 0 signs M1. Its individual share also verifies on colliding M2.
        let mut rng = test_rng();
        let honest_att0: Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q1, SlotMajor64>> =
            Attestation {
                signer: signers[0].index(),
                signature: signers[0].sign(0, m1).unwrap().into(),
            };
        assert!(verifier.verify_attestation(&mut rng, m1, &honest_att0, &Sequential));
        assert!(verifier.verify_attestation(&mut rng, m2, &honest_att0, &Sequential));

        // Assemble f+1 honest shares for M1 plus f Byzantine shares for M2.
        let mut forged_atts = Vec::with_capacity(quorum);
        forged_atts.push(honest_att0);
        for s in &mut signers[1..honest] {
            forged_atts.push(Attestation {
                signer: s.index(),
                signature: s.sign(0, m1).unwrap().into(),
            });
        }
        for s in &mut signers[honest..quorum] {
            forged_atts.push(Attestation {
                signer: s.index(),
                signature: s.sign(0, m2).unwrap().into(),
            });
        }
        let forged_cert = verifier
            .assemble(
                NonEmpty::try_new(forged_atts.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();

        assert!(!verifier.verify_certificate(&mut rng, m2, &forged_cert, &strategy));
        assert!(!verifier.verify_certificate(&mut rng, m1, &forged_cert, &strategy));

        let super_tree = verifier.aligned_epoch_super_tree(&strategy).unwrap();
        let lc_proof = super_tree.prove(&forged_cert).unwrap();
        let lc =
            AlignedLightClientVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::new(
                ns,
                super_tree.commitment(),
            )
            .unwrap();
        assert!(!lc.verify_certificate(m2, &forged_cert, &lc_proof, &strategy));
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

        let sig = signer.sign_exclusive(4, 5, subj).expect("pair unused");
        assert_eq!(sig.slot, 4);
        assert!(signer.is_spent(4));
        assert!(signer.is_spent(5));

        assert!(signer.sign_exclusive(5, 4, subj).is_none());
        assert!(signer.sign(5, subj).is_none());
        assert!(signer.sign(4, subj).is_none());

        let sig7 = signer.sign_exclusive(7, 6, subj).expect("pair 6/7 unused");
        assert_eq!(sig7.slot, 7);
        assert!(signer.sign_exclusive(6, 7, subj).is_none());
    }

    #[test]
    fn slot_major_100_validators_67_signers_4096_slots_sizes_and_tampering() {
        let strategy = Sequential;
        let n = 100usize;
        let quorum = 67usize;
        let (participants, trees) =
            build_committee::<QuasiBlake3Q1, SlotMajor4096>(n, 4, 400, &strategy);
        let ns = b"size-test";
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0xaa; 32]),
        };

        let atts: Vec<Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q1, SlotMajor4096>>> =
            trees
                .into_iter()
                .take(quorum)
                .map(|t| {
                    let mut signer = SlotSigner::new(ns, &participants, t).unwrap();
                    Attestation {
                        signer: signer.index(),
                        signature: signer.sign(0, subject).unwrap().into(),
                    }
                })
                .collect();
        let verifier = QuorumVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor4096>::new(
            ns,
            participants.clone(),
        )
        .unwrap();
        let cert = verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .unwrap();

        let super_tree = verifier.aligned_epoch_super_tree(&strategy).unwrap();
        let proof = super_tree.prove(&cert).unwrap();
        let light = AlignedLightCertificate {
            certificate: cert.clone(),
            proof: proof.clone(),
        };

        assert_eq!(VoteSignature::<QuasiBlake3Q1, SlotMajor4096>::SIZE, 36);
        assert_eq!(cert.encode().len(), 2_433);
        assert_eq!(proof.encode().len(), 3_762);
        assert_eq!(light.encode().len(), 6_195);
        let lc =
            AlignedLightClientVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor4096, TestNs>::new(
                ns,
                super_tree.commitment(),
            )
            .unwrap();
        assert!(lc.verify_certificate(subject, &light.certificate, &light.proof, &strategy));

        // Tamper with a proof sibling -> reject.
        let mut bad_proof = proof.clone();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(bad_proof.proof[0].as_ref());
        bytes[0] ^= 0x01;
        bad_proof.proof[0] = <QuasiBlake3Q1 as QuorumVariant>::Digest::from(bytes);
        assert!(!lc.verify_certificate(subject, &cert, &bad_proof, &strategy));

        // Trailing sibling -> reject.
        let mut trailing_proof = proof.clone();
        trailing_proof
            .proof
            .push(<QuasiBlake3Q1 as QuorumVariant>::Digest::EMPTY);
        assert!(!lc.verify_certificate(subject, &cert, &trailing_proof, &strategy));

        // Truncated proof -> reject.
        let mut truncated_proof = proof.clone();
        truncated_proof.proof.pop();
        assert!(!lc.verify_certificate(subject, &cert, &truncated_proof, &strategy));

        // Swapped signer label -> reject.
        let mut swapped_proof = proof;
        swapped_proof.signers[0].label[0] ^= 0xff;
        assert!(!lc.verify_certificate(subject, &cert, &swapped_proof, &strategy));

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
    fn mixed_slot_certificates_rejected_by_full_and_light_verifiers() {
        let strategy = Sequential;
        let ns = b"det-slot-enforce";
        let (p, trees) = build_committee::<QuasiBlake3Q16, SlotMajor64>(4, 64, 810, &strategy);

        let mut iter = trees.into_iter();
        let t0 = iter.next().unwrap();
        let t1 = iter.next().unwrap();
        let t2 = iter.next().unwrap();

        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x55; 32]),
        };
        let mut s0 =
            SlotSigner::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(ns, &p, t0)
                .unwrap();
        let mut s1 =
            SlotSigner::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(ns, &p, t1)
                .unwrap();
        let mut s2 =
            SlotSigner::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(ns, &p, t2)
                .unwrap();

        let verifier =
            QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(ns, p.clone()).unwrap();
        let mixed_atts: Vec<Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>>> = vec![
            Attestation {
                signer: s0.index(),
                signature: s0.sign(0, subject).unwrap().into(),
            },
            Attestation {
                signer: s1.index(),
                signature: s1.sign(1, subject).unwrap().into(),
            },
            Attestation {
                signer: s2.index(),
                signature: s2.sign(1, subject).unwrap().into(),
            },
        ];
        assert_eq!(
            verifier.assemble(
                NonEmpty::try_new(mixed_atts.clone().into_iter()).unwrap(),
                &Sequential,
            ),
            Err(AssemblyError::RecoveryFailed)
        );
        let mut rng = test_rng();
        let pending_err = verifier
            .optimistic_assemble(&mut rng, subject, mixed_atts.clone(), [], &strategy)
            .unwrap_err();
        assert_eq!(pending_err.verified.len(), 3);
        assert!(pending_err.invalid.is_empty());
        let split_err = verifier
            .optimistic_assemble(
                &mut rng,
                subject,
                mixed_atts[1..].to_vec(),
                &mixed_atts[..1],
                &strategy,
            )
            .unwrap_err();
        assert_eq!(split_err.verified.len(), 2);
        assert!(split_err.invalid.is_empty());

        let mut mixed_entries: Vec<_> = mixed_atts
            .into_iter()
            .map(|a| (a.signer, a.signature.get().unwrap().clone()))
            .collect();
        mixed_entries.sort_by_key(|(s, _)| *s);
        let mixed_cert = Certificate {
            signers: Signers::new(4, mixed_entries.iter().map(|(s, _)| *s)).unwrap(),
            signatures: mixed_entries.into_iter().map(|(_, v)| v).collect(),
        };
        assert!(!verifier.verify_certificate(&mut rng, subject, &mixed_cert, &strategy));

        let super_tree = verifier.aligned_epoch_super_tree(&strategy).unwrap();
        assert!(super_tree.prove(&mixed_cert).is_none());
        let lc =
            AlignedLightClientVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
                ns,
                super_tree.commitment(),
            )
            .unwrap();
        let fake_proof = AlignedCertificateProof::new(
            mixed_cert
                .signers
                .iter()
                .map(|s| AlignedSignerProof {
                    identity: p.get(usize::from(s)).unwrap().clone(),
                    label: p.value(usize::from(s)).unwrap().label,
                })
                .collect(),
            Vec::new(),
        );
        assert!(!lc.verify_certificate(subject, &mixed_cert, &fake_proof, &strategy));

        // Same-slot certificate passes both full and light verification.
        let aligned_atts: Vec<
            Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>>,
        > = vec![
            Attestation {
                signer: s0.index(),
                signature: s0.sign(2, subject).unwrap().into(),
            },
            Attestation {
                signer: s1.index(),
                signature: s1.sign(2, subject).unwrap().into(),
            },
            Attestation {
                signer: s2.index(),
                signature: s2.sign(2, subject).unwrap().into(),
            },
        ];
        let aligned_cert = verifier
            .assemble(
                NonEmpty::try_new(aligned_atts.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        assert!(verifier.verify_certificate(&mut rng, subject, &aligned_cert, &strategy));
        let aligned_proof = super_tree.prove(&aligned_cert).unwrap();
        assert!(lc.verify_certificate(subject, &aligned_cert, &aligned_proof, &strategy));
    }

    #[test]
    fn height_zero_from_roots_mismatch_fails_closed() {
        type Layout = TreeLayout<4, 0>;
        let strategy = Sequential;
        let ns = b"height-zero-mismatch";
        let (mut p, _) = build_committee::<QuasiBlake3Q16, Layout>(4, 4, 820, &strategy);

        let seed = [0x44u8; SEED_LEN];
        let label = [0x88u8; LABEL_LEN];
        let full = EpochTree::<QuasiBlake3Q16, Layout>::build(seed, label);
        let mut bad_roots = full.roots();
        let mut raw = bad_roots.roots[1].as_ref().to_vec();
        raw[0] ^= 0xff;
        bad_roots.roots[1] =
            <QuasiBlake3Q16 as QuorumVariant>::Key::decode(Copying(raw.as_slice())).unwrap();

        let id0 = p.keys()[0].clone();
        let mut pairs: Vec<_> = p
            .keys()
            .iter()
            .zip(p.values())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        pairs[0] = (id0, bad_roots.clone());
        p = BiMap::try_from(pairs).unwrap();

        let restored = EpochTree::<QuasiBlake3Q16, Layout>::from_roots(seed, bad_roots)
            .expect("slot 0 matches");
        let mut signer =
            SlotSigner::<EdPublicKey, QuasiBlake3Q16, Layout, TestNs>::new(ns, &p, restored)
                .unwrap();
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x11; 32]),
        };

        // Slot 0 matches its registered root and signs cleanly.
        assert!(signer.sign(0, subject).is_some());
        // Slot 1 detects the corrupted root, returns None and disables further signing.
        assert!(signer.sign(1, subject).is_none());
        assert!(signer.sign(2, subject).is_none());
    }

    #[test]
    fn full_power_of_two_committee_emits_zero_participant_siblings() {
        let strategy = Sequential;
        let ns = b"full-pow2";
        let (p, trees) = build_committee::<QuasiBlake3Q16, SlotMajor64>(4, 64, 830, &strategy);
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x99; 32]),
        };
        let verifier =
            QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(ns, p.clone()).unwrap();
        let atts: Vec<Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>>> =
            trees
                .into_iter()
                .map(|t| {
                    let mut s =
                        SlotSigner::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
                            ns, &p, t,
                        )
                        .unwrap();
                    Attestation {
                        signer: s.index(),
                        signature: s.sign(0, subject).unwrap().into(),
                    }
                })
                .collect();
        let cert = verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .unwrap();
        let super_tree = verifier.aligned_epoch_super_tree(&strategy).unwrap();
        let proof = super_tree.prove(&cert).unwrap();

        // All 4 participants in a 4-leaf chunk need 0 participant siblings + 6 upper chunk siblings.
        assert_eq!(proof.proof.len(), 6);
        let lc =
            AlignedLightClientVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
                ns,
                super_tree.commitment(),
            )
            .unwrap();
        assert!(lc.verify_certificate(subject, &cert, &proof, &strategy));
    }

    #[test]
    fn max_size_bounds_saturate_without_overflow() {
        let small = AlignedLightClientVerifier::<
            EdPublicKey,
            QuasiBlake3Q16,
            TreeLayout<1, 0>,
            TestNs,
        >::max_light_certificate_size(6);
        let huge = AlignedLightClientVerifier::<
            EdPublicKey,
            QuasiBlake3Q16,
            TreeLayout<1, 0>,
            TestNs,
        >::max_light_certificate_size(u32::MAX);
        assert!(huge >= small);

        // Exact aligned single-chunk proof bounds at n = 100 (64 participant siblings + log2(R)).
        assert_eq!(
            AlignedLightClientVerifier::<
                EdPublicKey,
                QuasiBlake3Q1,
                TreeLayout<4096, 0>,
                TestNs,
            >::max_proof_size(100),
            7_242
        );
        assert_eq!(
            AlignedLightClientVerifier::<
                EdPublicKey,
                QuasiBlake3Q1,
                TreeLayout<32768, 0>,
                TestNs,
            >::max_proof_size(100),
            7_338
        );
    }

    /// Checks that optional QUASI roots commit empty chunk leaves for unregistered validators,
    /// match full-committee commitments bit-for-bit when all validators register, reject
    /// unregistered signers across full and light verification, and allow partial-quorum
    /// verification for hybrid certificates.
    #[test]
    fn optional_roots_commit_empty_leaves_and_partial_quorum_verification() {
        let strategy = Sequential;
        let ns = b"quasi-optional";
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x55; 32]),
        };

        // Build four ordered validators and matching trees.
        let (full_bimap, trees) =
            build_committee::<QuasiBlake3Q16, SlotMajor64>(4, 4, 707, &strategy);
        let ids: Vec<EdPublicKey> = full_bimap.keys().iter().cloned().collect();
        let roots: Vec<EpochRoots<QuasiBlake3Q16, SlotMajor64>> = full_bimap.values().to_vec();

        // Full registration via Map matches BiMap bit-for-bit.
        let full_map = Map::try_from(
            ids.iter()
                .cloned()
                .zip(roots.iter().cloned().map(Some))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let full_super = AlignedEpochSuperTree::build(&full_bimap, &strategy).unwrap();
        let full_opt_super = AlignedEpochSuperTree::build_optional(&full_map, &strategy).unwrap();
        assert_eq!(full_super.commitment(), full_opt_super.commitment());

        // Duplicate registered roots fail while multiple None entries succeed.
        let dup_map = Map::try_from([
            (ids[0].clone(), Some(roots[0].clone())),
            (ids[1].clone(), Some(roots[0].clone())),
            (ids[2].clone(), None),
            (ids[3].clone(), None),
        ])
        .unwrap();
        assert!(QuorumVerifier::new_optional(ns, dup_map.clone()).is_none());
        assert!(AlignedEpochSuperTree::build_optional(&dup_map, &strategy).is_none());

        // Zero registrations commit committee size and empty leaves.
        let zero_map =
            Map::try_from(ids.iter().cloned().map(|id| (id, None)).collect::<Vec<_>>()).unwrap();
        let zero_verifier =
            QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new_optional(ns, zero_map)
                .unwrap();
        let zero_super = zero_verifier.aligned_epoch_super_tree(&strategy).unwrap();
        assert_eq!(zero_super.commitment().participants.get(), 4);
        for i in 0..4u32 {
            assert!(!zero_verifier.has_roots(Participant::new(i)));
        }

        // Partial registration: validators 0 and 1 registered, 2 and 3 unregistered.
        let partial_map = Map::try_from([
            (ids[0].clone(), Some(roots[0].clone())),
            (ids[1].clone(), Some(roots[1].clone())),
            (ids[2].clone(), None),
            (ids[3].clone(), None),
        ])
        .unwrap();
        let partial_verifier =
            QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new_optional(
                ns,
                partial_map,
            )
            .unwrap();
        assert!(partial_verifier.has_roots(Participant::new(0)));
        assert!(partial_verifier.has_roots(Participant::new(1)));
        assert!(!partial_verifier.has_roots(Participant::new(2)));
        assert!(!partial_verifier.has_roots(Participant::new(3)));

        let mut tree_iter = trees.into_iter();
        let t0 = tree_iter.next().unwrap();
        let t1 = tree_iter.next().unwrap();
        let t2 = tree_iter.next().unwrap();
        let mut s0 = partial_verifier.slot_signer(t0).unwrap();
        let mut s1 = partial_verifier.slot_signer(t1).unwrap();
        assert!(partial_verifier.slot_signer(t2).is_none());

        // Two registered votes (< N3f1 quorum 3) assemble and verify under Part on full and light.
        let v0 = Attestation {
            signer: s0.index(),
            signature: s0.sign(0, subject).unwrap().into(),
        };
        let v1 = Attestation {
            signer: s1.index(),
            signature: s1.sign(0, subject).unwrap().into(),
        };
        assert!(matches!(
            partial_verifier.assemble(
                NonEmpty::try_new([v0.clone(), v1.clone()].into_iter()).unwrap(),
                &strategy,
            ),
            Err(AssemblyError::InsufficientAttestations(3, 2))
        ));
        let partial_cert = partial_verifier
            .assemble_with::<Part, _>(
                NonEmpty::try_new([v0.clone(), v1.clone()].into_iter()).unwrap(),
            )
            .unwrap();
        let mut rng = test_rng();
        assert!(!partial_verifier.verify_certificate(&mut rng, subject, &partial_cert, &strategy));
        assert_eq!(
            partial_verifier
                .verify_certificates_with::<Part, _>(&[(subject, &partial_cert)], &strategy,),
            vec![true]
        );
        let partial_super = partial_verifier
            .aligned_epoch_super_tree(&strategy)
            .unwrap();
        let partial_light = partial_super.prove_certificate(partial_cert).unwrap();
        let partial_lv = AlignedLightVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(
            ns,
            partial_super.commitment(),
        )
        .unwrap();
        assert!(!partial_lv.verify_certificate(&mut rng, subject, &partial_light, &strategy));
        assert_eq!(
            partial_lv
                .verify_certificates_with::<Part, _>(&[(subject, &partial_light)], &strategy,),
            vec![true]
        );

        // A valid vote from unregistered validator 2 under the full committee is rejected.
        let (_, full_trees2) = build_committee::<QuasiBlake3Q16, SlotMajor64>(4, 4, 707, &strategy);
        let mut full_s2 = SlotSigner::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
            ns,
            &full_bimap,
            full_trees2.into_iter().nth(2).unwrap(),
        )
        .unwrap();
        let v2 = Attestation {
            signer: full_s2.index(),
            signature: full_s2.sign(0, subject).unwrap().into(),
        };
        assert!(!partial_verifier.verify_attestation(&mut rng, subject, &v2, &strategy));
        assert!(matches!(
            partial_verifier.assemble_with::<Part, _>(
                NonEmpty::try_new([v0.clone(), v1.clone(), v2.clone()].into_iter()).unwrap(),
            ),
            Err(AssemblyError::UnknownSigner(p)) if p == v2.signer
        ));
        let full_verifier =
            QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(ns, full_bimap)
                .unwrap();
        let full_cert = full_verifier
            .assemble(
                NonEmpty::try_new([v0, v1, v2].into_iter()).unwrap(),
                &strategy,
            )
            .unwrap();
        assert!(!partial_verifier.verify_certificate(&mut rng, subject, &full_cert, &strategy));
        assert!(partial_super.prove(&full_cert).is_none());
        let full_light = full_super.prove_certificate(full_cert).unwrap();
        assert!(!partial_lv.verify_certificate(&mut rng, subject, &full_light, &strategy));
    }

    #[test]
    fn sugar_committee_soundness_enforced_at_construction() {
        let strategy = Sequential;
        let ns = b"sugar-soundness-check";

        // S3W1024 requires g = n - 3f >= 3 (n = 3f + 3). Reject n = 4 (g = 1), 5 (g = 2), 64 (g = 1).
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
                SlotSigner::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::new(
                    ns,
                    &p,
                    t.into_iter().next().unwrap(),
                )
                .is_none()
            );
            assert!(AlignedEpochSuperTree::build(&p, &strategy).is_none());
            assert!(
                AlignedLightClientVerifier::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::new(
                    ns,
                    AlignedEpochCommitment {
                        participants: NonZeroU32::new(bad_n as u32).unwrap(),
                        root: <SugarBlake3S3W1024 as QuorumVariant>::Digest::EMPTY,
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
        verify_committee_roundtrip::<SugarBlake3S3W512UnstretchedCompact, SlotMajor64>(6, 2, 600);
        verify_committee_roundtrip::<SugarBlake3S3W512UnstretchedCompact, Subtree16x4>(6, 2, 601);
        verify_committee_roundtrip::<SugarBlake3S3W1024, SlotMajor64>(6, 2, 602);
        verify_committee_roundtrip::<SugarSha256S3W512UnstretchedCompact, SlotMajor64>(6, 2, 603);
        verify_committee_roundtrip::<SugarSha3S3W512UnstretchedCompact, SlotMajor64>(6, 2, 604);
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

        let atts: Vec<Attestation<QuorumVerifier<EdPublicKey, SugarBlake3S3W1024, SlotMajor4096>>> =
            trees
                .into_iter()
                .take(quorum)
                .map(|t| {
                    let mut signer = SlotSigner::new(ns, &participants, t).unwrap();
                    Attestation {
                        signer: signer.index(),
                        signature: signer.sign(0, subject).unwrap().into(),
                    }
                })
                .collect();
        let verifier = QuorumVerifier::<EdPublicKey, SugarBlake3S3W1024, SlotMajor4096>::new(
            ns,
            participants.clone(),
        )
        .unwrap();
        let cert = verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .unwrap();

        let mut rng = test_rng();
        assert!(verifier.verify_certificate(&mut rng, subject, &cert, &strategy));

        let super_tree = verifier.aligned_epoch_super_tree(&strategy).unwrap();
        let proof = super_tree.prove(&cert).unwrap();
        let light = AlignedLightCertificate {
            certificate: cert.clone(),
            proof: proof.clone(),
        };

        assert_eq!(
            VoteSignature::<SugarBlake3S3W1024, SlotMajor4096>::SIZE,
            148
        );
        assert_eq!(cert.encode().len(), 9_640);
        assert_eq!(proof.encode().len(), 3_698);
        assert_eq!(light.encode().len(), 13_338);

        let lc = AlignedLightClientVerifier::<
            EdPublicKey,
            SugarBlake3S3W1024,
            SlotMajor4096,
            TestNs,
        >::new(ns, super_tree.commitment())
        .unwrap();
        assert!(lc.verify_certificate(subject, &light.certificate, &light.proof, &strategy));

        // Tamper with the first signer's committed salt -> both full and light verifiers reject.
        let mut bad_cert = cert.clone();
        let mut bad_raw = bad_cert.signatures[0].signature.as_ref().to_vec();
        bad_raw[0] ^= 0x01;
        bad_cert.signatures[0].signature =
            SugarSignature::<SugarBlake3S3W1024>::decode(Copying(bad_raw.as_slice())).unwrap();
        assert!(!verifier.verify_certificate(&mut rng, subject, &bad_cert, &strategy));
        assert!(!lc.verify_certificate(subject, &bad_cert, &proof, &strategy));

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

    #[test]
    fn sugar_mixed_slot_certificates_rejected_by_full_and_light_verifiers() {
        let strategy = Sequential;
        let ns = b"sugar-mixed-slot";
        let (p, trees) = build_committee::<SugarBlake3S3W512UnstretchedCompact, SlotMajor64>(
            6, 64, 840, &strategy,
        );
        let subject = TestSubject {
            tag: b"notarize",
            digest: Sha256Digest::from([0xaa; 32]),
        };
        let verifier = QuorumVerifier::<
            EdPublicKey,
            SugarBlake3S3W512UnstretchedCompact,
            SlotMajor64,
        >::new(ns, p.clone())
        .unwrap();
        let mut signers: Vec<_> = trees
            .into_iter()
            .take(5)
            .map(|t| {
                SlotSigner::<
                    EdPublicKey,
                    SugarBlake3S3W512UnstretchedCompact,
                    SlotMajor64,
                    TestNs,
                >::new(ns, &p, t)
                .unwrap()
            })
            .collect();

        // Both full and aligned light verifiers require all signers to share one slot.
        let mixed_atts: Vec<
            Attestation<
                QuorumVerifier<EdPublicKey, SugarBlake3S3W512UnstretchedCompact, SlotMajor64>,
            >,
        > = signers
            .iter_mut()
            .enumerate()
            .map(|(i, s)| Attestation {
                signer: s.index(),
                signature: s.sign(i as u32, subject).unwrap().into(),
            })
            .collect();
        assert_eq!(
            verifier.assemble(
                NonEmpty::try_new(mixed_atts.clone().into_iter()).unwrap(),
                &strategy,
            ),
            Err(AssemblyError::RecoveryFailed)
        );
        let mut rng = test_rng();
        let opt_err = verifier
            .optimistic_assemble(&mut rng, subject, mixed_atts.clone(), [], &strategy)
            .unwrap_err();
        assert_eq!(opt_err.verified.len(), mixed_atts.len());
        assert!(opt_err.invalid.is_empty());

        let mut mixed_entries: Vec<_> = mixed_atts
            .into_iter()
            .map(|a| (a.signer, a.signature.get().unwrap().clone()))
            .collect();
        mixed_entries.sort_by_key(|(s, _)| *s);
        let mixed_cert = Certificate {
            signers: Signers::new(p.len() as u32, mixed_entries.iter().map(|(s, _)| *s)).unwrap(),
            signatures: mixed_entries.into_iter().map(|(_, v)| v).collect(),
        };
        assert!(!verifier.verify_certificate(&mut rng, subject, &mixed_cert, &strategy));

        let super_tree = verifier.aligned_epoch_super_tree(&strategy).unwrap();
        assert!(super_tree.prove(&mixed_cert).is_none());
        let lc = AlignedLightClientVerifier::<
            EdPublicKey,
            SugarBlake3S3W512UnstretchedCompact,
            SlotMajor64,
            TestNs,
        >::new(ns, super_tree.commitment())
        .unwrap();
        let fake_proof = AlignedCertificateProof::new(
            mixed_cert
                .signers
                .iter()
                .map(|s| AlignedSignerProof {
                    identity: p.get(usize::from(s)).unwrap().clone(),
                    label: p.value(usize::from(s)).unwrap().label,
                })
                .collect(),
            Vec::new(),
        );
        assert!(!lc.verify_certificate(subject, &mixed_cert, &fake_proof, &strategy));
    }

    #[test]
    fn certificate_rejects_empty_and_mismatched_construction_and_decode() {
        type Cert = Certificate<QuasiBlake3Q16, SlotMajor64>;

        let empty_signers = Signers::new(4, []).unwrap();
        assert!(Cert::new(empty_signers.clone(), Vec::new()).is_none());

        let one_signer = Signers::new(4, [Participant::new(0)]).unwrap();
        assert!(Cert::new(one_signer, Vec::new()).is_none());

        // Wire decoding also rejects an empty signer bitmap.
        let encoded_empty = empty_signers.encode();
        assert!(Cert::decode_cfg(encoded_empty, &4).is_err());
    }

    #[allow(dead_code)]
    mod macro_hygiene {
        // Shadow prelude types, constructors, and Vec with zero-arity structs and use a Clone-only
        // Namespace (no Debug) so any unqualified name or undocumented N: Debug bound fails to
        // compile.
        struct Option;
        struct Result;
        struct Some;
        struct None;
        struct Ok;
        struct Err;
        struct Vec;

        #[derive(Clone)]
        pub struct CloneOnlyNs(std::vec::Vec<u8>);

        impl commonware_cryptography::certificate::Namespace for CloneOnlyNs {
            fn derive(namespace: &[u8]) -> Self {
                Self(namespace.to_vec())
            }
        }

        #[derive(Clone, Copy, Debug)]
        pub struct HygieneSubject<'a, D: commonware_cryptography::Digest> {
            digest: &'a D,
        }

        impl<'a, D: commonware_cryptography::Digest> commonware_cryptography::certificate::Subject
            for HygieneSubject<'a, D>
        {
            type Namespace = CloneOnlyNs;

            fn namespace<'b>(&self, derived: &'b Self::Namespace) -> &'b [u8] {
                &derived.0
            }

            fn message(&self) -> bytes::Bytes {
                bytes::Bytes::copy_from_slice(self.digest.as_ref())
            }
        }

        crate::impl_certificate_quasi!(HygieneSubject<'a, D>, CloneOnlyNs);

        fn assert_verifiers<
            P: commonware_cryptography::PublicKey,
            V: crate::QuorumVariant,
            E: crate::consensus::EpochConfig,
        >() {
            fn check<T: commonware_cryptography::certificate::Verifier>() {}
            check::<QuorumVerifier<P, V, E>>();
            check::<AlignedLightVerifier<P, V, E>>();
        }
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
            CodecConformance<AlignedCertificateProof<EdPublicKey, QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<AlignedLightCertificate<EdPublicKey, QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<EpochRoots<SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<EpochRegistration<EdPublicKey, SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<VoteSignature<SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<VoteSignature<SugarBlake3S3W1024, TreeLayout<4, 2>>>,
            CodecConformance<Certificate<SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<AlignedCertificateProof<EdPublicKey, SugarBlake3S3W1024, TreeLayout<8, 0>>>,
            CodecConformance<AlignedLightCertificate<EdPublicKey, SugarBlake3S3W1024, TreeLayout<8, 0>>>,
        }
    }
}
