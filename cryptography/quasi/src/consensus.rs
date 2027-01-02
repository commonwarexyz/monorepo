//! Deterministic QUASI and Salted Sugar-QUASI consensus votes authenticated by Merkle roots
//! registered for one epoch.
//!
//! A full tree divides `E::SLOTS` one-time keys among `E::NUM_ROOTS` subtrees. A
//! `TreeLayout<SLOTS, 0>` has `HEIGHT = 0`, so votes carry no Merkle path and every one-time public
//! key is itself a published root.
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
//! The application selects the hash family. If several families share an identity key, give each a
//! distinct namespace for registrations and votes.
//!
//! # Soundness
//!
//! [SlotSigner], [Generic], [EpochSuperTree] and [LightClientVerifier] can only be constructed
//! for committees that pass `V::supports_committee(n, E::SLOTS)` under `N3f1` (`f = (n - 1) / 3`).
//! All votes in a certificate must share one protocol-assigned slot. Sign individual votes with
//! [SlotSigner].
//!
//! Deterministic QUASI variants (`Quasi<H, Qd>`) are sound only when every honest signer of a
//! slot signs the same validated statement. Use Salted Sugar-QUASI (`Sugar<H, P>`) or WOTS+C when
//! honest signers can sign conflicting proposals in the same slot.
//!
//! Callers of [Generic] or `QuorumVerifier` must check that each individual vote carries the slot
//! assigned to its subject. They must also bind the slot or view inside `Subject::message()`. The
//! per-view stretching bound of Salted Sugar-QUASI depends on this binding.
//!
//! Unforgeability holds for a quorum of votes. An individual share is not attributable to its
//! signer.
//!
//! # Recovery
//!
//! With `std`, signers cache the active subtree, keep the last replaced subtree for delayed
//! slots, and precompute leaves for the next one. Without `std`, non-zero-height subtrees are
//! rebuilt on demand. Use one durable partition per signing tree. Persist signed votes before
//! releasing them and retransmit the original bytes on retry. After a restart, call
//! `SlotSigner::mark_spent` only for previously spent slots that the protocol can still request
//! (and for the excluded partner of any `sign_exclusive` vote) before signing again.
//!
//! # Light Clients
//!
//! [EpochSuperTree] commits to the registered subtree roots in chunk-major order, with one
//! chunk per root index. Every leaf and node above `R_{i,r}` is a full 32-byte `V::Digest`, so
//! commitments across validators keep 128-bit collision resistance. All votes in a light
//! certificate share one slot and therefore one chunk:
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

use crate::{LABEL_LEN, Label, QuorumVariant, SEED_LEN, engine::private::Engine, rs::DIGEST_LEN};
#[cfg(not(feature = "std"))]
use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec,
    vec::Vec,
};
#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Result as ArbitraryResult, Unstructured};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write, util::read_fixed_vec,
    varint::MAX_U64_VARINT_SIZE,
};
use commonware_cryptography::{
    Hasher, PublicKey as IdentityPublicKey, Signer as IdentitySigner,
    certificate::{
        AssemblyError, Attestation, Attester, Namespace, Signers, Subject, Verification,
    },
};
use commonware_cryptography_wots_c::merkle::{
    self, AlignedSuperTreeCore, EpochKeyEngine, EpochTreeCore, SlotSignerCore, slots_per_root,
};
pub use commonware_cryptography_wots_c::{
    consensus::EpochConfig,
    merkle::{AlignedEpochCommitment as EpochCommitment, AlignedSignerProof as SignerProof},
};
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::{
    Faults, Participant, Widen,
    iter::NonEmpty,
    ordered::{Map, Set},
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

/// Encodes the variant parameters and epoch tree dimensions in little-endian order.
pub fn parameters<V: QuorumVariant, E: EpochConfig>() -> impl AsRef<[u8]> + Copy + Debug + Eq {
    V::Engine::parameters::<E>()
}

/// Computes the committee-wide statement digest bound to the variant parameters, tree dimensions,
/// committee size, namespace and message.
fn statement_digest<V: QuorumVariant, E: EpochConfig>(
    participants: NonZeroU32,
    namespace: &[u8],
    msg: &[u8],
) -> [u8; DIGEST_LEN] {
    let params = parameters::<V, E>();
    let mut prefix_buf = [0u8; MAX_U64_VARINT_SIZE];
    let prefix = merkle::encode_len_prefix(namespace.len(), &mut prefix_buf);
    V::Hasher::hash(&[
        V::Engine::DOMAINS.vote,
        params.as_ref(),
        &participants.get().to_le_bytes(),
        prefix,
        namespace,
        msg,
    ])
    .into()
}

/// Returns whether `V` is sound for `participants` across all `E::SLOTS` slots.
#[inline(always)]
pub fn supports_committee<V: QuorumVariant, E: EpochConfig>(participants: NonZeroU32) -> bool {
    V::supports_committee(
        participants,
        const { NonZeroUsize::new(E::SLOTS).expect("SLOTS must be non-zero") },
    )
}

/// Returns the committee size if `V` is sound for it over all `E::SLOTS` slots.
#[inline(always)]
fn check_committee_size<V: QuorumVariant, E: EpochConfig>(
    participants: usize,
) -> Option<NonZeroU32> {
    let n = NonZeroU32::new(u32::try_from(participants).ok()?)?;
    supports_committee::<V, E>(n).then_some(n)
}

/// Finds the participant index whose entire registered root set matches `tree`.
fn signer_index<V: QuorumVariant, E: EpochConfig>(
    roots: &[Option<EpochRoots<V, E>>],
    tree: &EpochTree<V, E>,
) -> Option<Participant> {
    let label = tree.core.label();
    let tree_roots = tree.core.roots();
    roots
        .iter()
        .position(|entry| {
            entry.as_ref().is_some_and(|registered| {
                registered.label == label && registered.roots() == tree_roots
            })
        })
        .map(Participant::from_usize)
}

/// Adapts a [QuorumVariant] to the shared epoch tree and signer implementation.
struct KeyEngine<V: QuorumVariant>(PhantomData<V>);

impl<V: QuorumVariant> EpochKeyEngine for KeyEngine<V> {
    type Hasher = V::Hasher;
    type PublicKey = V::PublicKey;
    type Signature = V::Signature;
    type Payload = [u8; DIGEST_LEN];

    const DOMAIN_NODE: &'static [u8] = V::Engine::DOMAINS.node;
    const DOMAIN_EMPTY_ROOT: &'static [u8] = V::Engine::DOMAINS.empty_root;

    fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<Self::PublicKey> {
        V::Engine::public_keys_batch(seed, label, start_counter, count)
    }

    fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &Self::Payload,
    ) -> Self::Signature {
        V::Engine::sign_stateless(seed, label, counter, payload)
    }

    fn recover_key(
        label: Label,
        counter: u64,
        payload: &Self::Payload,
        signature: &Self::Signature,
    ) -> Option<Self::PublicKey> {
        Some(V::Engine::recover_key(label, counter, payload, signature))
    }
}

/// Returns whether `leaf` opens to the registered root that covers `slot`.
#[inline]
fn verify_merkle_path<V: QuorumVariant, E: EpochConfig>(
    roots: &EpochRoots<V, E>,
    slot: u32,
    leaf: &V::PublicKey,
    path: &[V::PublicKey],
) -> bool {
    merkle::verify_path::<KeyEngine<V>, E>(&roots.label, &roots.roots, slot, leaf, path)
}

/// Published per-validator epoch Merkle roots (`label` + `E::NUM_ROOTS` roots).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EpochRoots<V: QuorumVariant, E: EpochConfig> {
    /// Validator's per-epoch randomizer label.
    pub label: Label,

    /// `E::NUM_ROOTS` Merkle subtree roots (direct one-time keys when `HEIGHT == 0`).
    roots: Vec<V::PublicKey>,

    /// Fixes the number of roots through the epoch configuration.
    _epoch: PhantomData<E>,
}

impl<V: QuorumVariant, E: EpochConfig> EpochRoots<V, E> {
    /// Constructs `EpochRoots` from `label` and `E::NUM_ROOTS` subtree roots.
    ///
    /// # Panics
    ///
    /// Panics if `roots.len() != E::NUM_ROOTS`.
    pub fn new(label: Label, roots: Vec<V::PublicKey>) -> Self {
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
    pub fn roots(&self) -> &[V::PublicKey] {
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
        let roots = read_fixed_vec(buf, E::NUM_ROOTS, &())?;
        Ok(Self {
            label,
            roots,
            _epoch: PhantomData,
        })
    }
}

impl<V: QuorumVariant, E: EpochConfig> FixedSize for EpochRoots<V, E> {
    const SIZE: usize = LABEL_LEN + E::NUM_ROOTS * V::PublicKey::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<'a, V: QuorumVariant, E: EpochConfig> Arbitrary<'a> for EpochRoots<V, E>
where
    V::PublicKey: Arbitrary<'a>,
{
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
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

/// An identity-signed registration that binds a validator's [EpochRoots] to an epoch and variant
/// parameters.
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
    /// Encodes the registration domain, parameters, epoch and roots for signing.
    fn registration_payload(epoch_id: u64, roots: &EpochRoots<V, E>) -> Vec<u8> {
        let params = parameters::<V, E>();
        let params = params.as_ref();
        let domain = V::Engine::DOMAINS.registration;
        let mut payload =
            Vec::with_capacity(domain.len() + params.len() + 8 + EpochRoots::<V, E>::SIZE);
        payload.extend_from_slice(domain);
        payload.extend_from_slice(params);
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
    /// A valid signature does not prove possession of the one-time keys. Collectors should reject
    /// duplicate root sets before constructing a committee.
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
impl<'a, P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Arbitrary<'a>
    for EpochRegistration<P, V, E>
where
    P::Signature: Arbitrary<'a>,
    V::PublicKey: Arbitrary<'a>,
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
pub struct EpochTree<V: QuorumVariant, E: EpochConfig> {
    core: EpochTreeCore<KeyEngine<V>, E>,
}

impl<V: QuorumVariant, E: EpochConfig> EpochTree<V, E> {
    /// Builds all subtrees sequentially.
    pub fn build(seed: &[u8; SEED_LEN], label: Label) -> Self {
        Self::build_parallel(seed, label, &Sequential)
    }

    /// Builds all subtrees in parallel with `strategy`.
    pub fn build_parallel(seed: &[u8; SEED_LEN], label: Label, strategy: &impl Strategy) -> Self {
        Self {
            core: EpochTreeCore::build_parallel(seed, label, strategy),
        }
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
        Self {
            core: EpochTreeCore::build_prefix(seed, label, active_roots, strategy),
        }
    }

    /// Restores a full tree from its seed and registered roots.
    ///
    /// Returns `None` under the same conditions as [EpochTree::from_roots_prefix].
    pub fn from_roots(seed: &[u8; SEED_LEN], roots: EpochRoots<V, E>) -> Option<Self> {
        Some(Self {
            core: EpochTreeCore::from_roots(seed, roots.label, roots.roots)?,
        })
    }

    /// Restores a tree with signing limited to the first `active_roots` subtrees.
    ///
    /// Returns `None` if an active root is an empty commitment or the seed does not derive the
    /// first root. The remaining roots are checked as their slots are signed.
    ///
    /// # Panics
    ///
    /// Panics if `active_roots` exceeds `E::NUM_ROOTS`.
    pub fn from_roots_prefix(
        seed: &[u8; SEED_LEN],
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
    pub const fn active_roots(&self) -> usize {
        self.core.active_roots()
    }

    /// Returns the maximum number of signing slots available in this tree.
    pub const fn max_slots(&self) -> usize {
        self.core.max_slots()
    }
}

/// A vote signature, encoded as `slot || signature || path`.
///
/// A `QuasiBlake3Q1` vote under `TreeLayout<SLOTS, 0>` takes 36 bytes (4-byte slot and 32-byte
/// signature).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct VoteSignature<V: QuorumVariant, E: EpochConfig> {
    /// One-time key slot in `0..E::SLOTS`.
    pub slot: u32,

    /// One-time signature under `K(slot)`.
    pub signature: V::Signature,

    /// Inline Merkle authentication path of length `E::SUBTREE_HEIGHT` (empty for `HEIGHT == 0`).
    pub path: E::Path<V::PublicKey>,

    /// Binds the path to its epoch tree dimensions.
    _epoch: PhantomData<E>,
}

impl<V: QuorumVariant, E: EpochConfig> VoteSignature<V, E> {
    /// Constructs a vote signature for `slot` in `0..E::SLOTS`.
    ///
    /// # Panics
    ///
    /// Panics if `slot >= E::SLOTS`.
    pub fn new(slot: u32, signature: V::Signature, path: E::Path<V::PublicKey>) -> Self {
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
        if Widen::widen(slot) >= E::SLOTS {
            return Err(CodecError::Invalid(
                "quasi::consensus::VoteSignature",
                "slot out of range",
            ));
        }
        let signature = V::Signature::read(buf)?;
        let path = E::try_build_path(|_| V::PublicKey::read(buf))?;
        Ok(Self {
            slot,
            signature,
            path,
            _epoch: PhantomData,
        })
    }
}

impl<V: QuorumVariant, E: EpochConfig> FixedSize for VoteSignature<V, E> {
    const SIZE: usize = u32::SIZE + V::Signature::SIZE + E::SUBTREE_HEIGHT * V::PublicKey::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<'a, V: QuorumVariant, E: EpochConfig> Arbitrary<'a> for VoteSignature<V, E>
where
    V::PublicKey: Arbitrary<'a>,
    V::Signature: Arbitrary<'a>,
{
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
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

/// A signer bitmap followed by one [VoteSignature] per set bit, with at least one signer.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Certificate<V: QuorumVariant, E: EpochConfig> {
    signers: Signers,
    signatures: Vec<VoteSignature<V, E>>,
}

impl<V: QuorumVariant, E: EpochConfig> Certificate<V, E> {
    /// Pairs one vote signature per set bit in `signers` in ascending participant order.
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

    /// Returns the shared slot if every vote carries the same in-range slot.
    pub fn common_slot(&self) -> Option<u32> {
        let first = self.signatures.first()?.slot;
        if Widen::widen(first) >= E::SLOTS {
            return None;
        }
        self.signatures
            .iter()
            .all(|vote| vote.slot == first)
            .then_some(first)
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
        let count = signers.count();
        if count == 0 {
            return Err(CodecError::Invalid(
                "quasi::consensus::Certificate",
                "empty signers",
            ));
        }
        let signatures = read_fixed_vec(buf, count, &())?;
        Ok(Self::new(signers, signatures))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, V: QuorumVariant, E: EpochConfig> Arbitrary<'a> for Certificate<V, E>
where
    V::PublicKey: Arbitrary<'a>,
    V::Signature: Arbitrary<'a>,
{
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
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

/// Signs at most once per protocol-assigned slot, in any order.
///
/// Share one signer per tree. After a restart, call [SlotSigner::mark_spent] only for previously
/// spent slots that the protocol can still request (and for the excluded partner of any
/// [SlotSigner::sign_exclusive] vote) before signing again.
#[derive(Debug)]
pub struct SlotSigner<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> {
    /// Committee size, which fits in `u32`.
    ///
    /// A whole word leaves no padding behind it, which would take along old stack in a move.
    participants: NonZeroUsize,
    core: SlotSignerCore<KeyEngine<V>, E>,
    namespace: N,
    _identity: PhantomData<P>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> SlotSigner<P, V, E, N> {
    /// Opens a tree at its registered participant index.
    ///
    /// Returns `None` if the committee size fails `V::supports_committee`, two participants
    /// share identical registered roots, or `tree`'s roots are not registered in `participants`.
    pub fn new(
        namespace: &[u8],
        participants: &Map<P, Option<EpochRoots<V, E>>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        let participants_nz = check_committee_size::<V, E>(participants.len())?;
        let roots = participants.values();
        if !has_unique_roots(roots) {
            return None;
        }
        let index = signer_index(roots, &tree)?;
        Some(Self::from_index(
            N::derive(namespace),
            participants_nz,
            index,
            tree,
        ))
    }

    /// Opens a tree already matched to participant `index` of a sound committee.
    fn from_index(
        namespace: N,
        participants: NonZeroU32,
        index: Participant,
        tree: EpochTree<V, E>,
    ) -> Self {
        let core = SlotSignerCore::new(index, tree.core);
        Self {
            participants: participants
                .try_into()
                .expect("a committee must fit in memory"),
            core,
            namespace,
            _identity: PhantomData,
        }
    }

    /// Returns the participant index of the registered signing tree.
    pub const fn index(&self) -> Participant {
        self.core.index()
    }

    /// Returns the number of active signing slots in this tree.
    pub const fn max_slots(&self) -> u32 {
        self.core.max_slots()
    }

    /// Returns whether `slot` is within range and already spent.
    #[cfg(all(test, feature = "std"))]
    fn is_spent(&self, slot: u32) -> bool {
        self.core.is_spent(slot)
    }

    /// Marks a slot as spent. Returns `false` for an invalid or already spent slot.
    pub fn mark_spent(&mut self, slot: u32) -> bool {
        self.core.mark_spent(slot)
    }

    /// Spends `slot` and signs `subject` with its one-time key. Persist the returned vote before
    /// releasing it.
    ///
    /// Returns `None` if `slot` is out of range or spent. Also returns `None`, and disables the
    /// signer, if the derived key does not match the registered root.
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

    /// Spends both `slot` and `exclude`, then signs `subject` at `slot`.
    ///
    /// Returns `None` without spending either slot if one of them is out of range or already spent,
    /// and otherwise behaves like [SlotSigner::sign]. Use this when two slots, such as those of
    /// `Finalize(v)` and `Nullify(v)`, are mutually exclusive.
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

    /// Computes this signer's payload for `subject`.
    fn vote_payload(&self, subject: impl Subject<Namespace = N>) -> [u8; DIGEST_LEN] {
        let participants = self
            .participants
            .try_into()
            .expect("a committee size must fit in u32");
        let digest = statement_digest::<V, E>(
            participants,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        V::Engine::single_vote_payload(&digest, participants, self.core.index().get())
    }
}

/// Returns whether all registered [EpochRoots] are distinct. Unregistered (`None`) entries may
/// repeat.
fn has_unique_roots<V: QuorumVariant, E: EpochConfig>(roots: &[Option<EpochRoots<V, E>>]) -> bool {
    let mut seen = BTreeSet::new();
    for entry in roots.iter().flatten() {
        if !seen.insert(entry) {
            return false;
        }
    }
    true
}

/// Slot-assigned quorum verifier and assembler for identity keys `P`, variant `V`,
/// epoch tree `E` and subject namespace `N`.
#[derive(Clone)]
pub struct Generic<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> {
    committee_size: NonZeroU32,
    participants: Arc<Map<P, Option<EpochRoots<V, E>>>>,
    namespace: N,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> fmt::Debug
    for Generic<P, V, E, N>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generic")
            .field("committee_size", &self.committee_size)
            .field("participants", self.participants.keys())
            .finish_non_exhaustive()
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> Generic<P, V, E, N> {
    /// Creates a verifier and certificate assembler when zero or more participants registered
    /// epoch roots.
    ///
    /// Returns `None` if the committee size fails `V::supports_committee` or two participants
    /// share identical registered roots.
    pub fn new(namespace: &[u8], participants: Map<P, Option<EpochRoots<V, E>>>) -> Option<Self> {
        let committee_size = check_committee_size::<V, E>(participants.len())?;
        if !has_unique_roots(participants.values()) {
            return None;
        }
        Some(Self {
            committee_size,
            participants: Arc::new(participants),
            namespace: N::derive(namespace),
        })
    }

    /// Returns the ordered set of participant identity keys.
    pub fn participants(&self) -> &Set<P> {
        self.participants.keys()
    }

    /// Returns whether `signer` registered epoch roots in this committee.
    pub fn has_roots(&self, signer: Participant) -> bool {
        self.roots_of(signer).is_some()
    }

    /// Opens a [SlotSigner] for `tree` under this committee's namespace.
    ///
    /// Returns `None` if no participant registered the roots of `tree`.
    pub fn slot_signer(&self, tree: EpochTree<V, E>) -> Option<SlotSigner<P, V, E, N>> {
        let index = signer_index(self.participants.values(), &tree)?;
        Some(SlotSigner::from_index(
            self.namespace.clone(),
            self.committee_size,
            index,
            tree,
        ))
    }

    /// Returns the registered roots of `signer`, if any.
    #[inline]
    fn roots_of(&self, signer: Participant) -> Option<&EpochRoots<V, E>> {
        let idx: usize = signer.into();
        self.participants.values().get(idx)?.as_ref()
    }

    /// Verifies a single attestation share against its signer's registered roots.
    ///
    /// A valid share is not attributable to its signer. Unforgeability holds only for a verified
    /// quorum.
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
        if Widen::widen(vote.slot) >= E::SLOTS {
            return false;
        }
        let digest = statement_digest::<V, E>(
            self.committee_size,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        let payload =
            V::Engine::single_vote_payload(&digest, self.committee_size, attestation.signer.get());
        let pk =
            V::Engine::recover_key(roots.label, u64::from(vote.slot), &payload, &vote.signature);
        verify_merkle_path(roots, vote.slot, &pk, vote.path.as_ref())
    }

    /// Verifies attestations in one batch and separates the valid ones from the signers of invalid
    /// ones.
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

        // Drop unknown signers, malformed votes and out-of-range slots first, so a batch with no
        // viable vote skips subject preparation.
        let mut candidates = Vec::with_capacity(items.len());
        for (i, att) in items.iter().enumerate() {
            let Some(roots) = self.roots_of(att.signer) else {
                continue;
            };
            let Some(vote) = att.signature.get() else {
                continue;
            };
            if Widen::widen(vote.slot) >= E::SLOTS {
                continue;
            }
            candidates.push((i, att.signer.get(), roots, vote));
        }

        // Verify the viable votes against one shared prepared subject.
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

        // Split the attestations by verdict. Everything dropped above counts as invalid.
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

    /// Assembles a certificate meeting fault threshold `F` from unique registered signers sharing
    /// one slot, without verifying their signatures.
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
        let mut common_slot: Option<u32> = None;

        // Admit each registered signer once and require one common slot.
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
            if Widen::widen(vote.slot) >= E::SLOTS {
                return Err(AssemblyError::MalformedSignature(att.signer));
            }
            match common_slot {
                Some(slot) if slot != vote.slot => return Err(AssemblyError::RecoveryFailed),
                None => common_slot = Some(vote.slot),
                _ => {}
            }
            entries.push((att.signer, vote));
        }

        // Require at least a quorum of distinct valid votes.
        let quorum_u32 = F::quorum(self.committee_size);
        let quorum: usize = Widen::widen(quorum_u32);
        if entries.len() < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum_u32,
                u32::try_from(entries.len())
                    .expect("the number of entries below quorum must fit in u32"),
            ));
        }

        // Certificates list signatures in ascending participant order.
        entries.sort_by_key(|(signer, _)| *signer);
        let signers = Signers::new(self.committee_size.get(), entries.iter().map(|(s, _)| *s))?;
        let signatures = entries.into_iter().map(|(_, v)| v).collect();

        Ok(Certificate {
            signers,
            signatures,
        })
    }

    /// Verifies a certificate meeting fault threshold `F` of distinct registered signers sharing
    /// one slot.
    pub fn verify_certificate<F: Faults>(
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

    /// Verifies certificates under fault threshold `F` in one batch and returns one verdict per
    /// certificate in input order.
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
        // Filter structurally invalid certificates and prepare each unique statement once.
        let (prepared_subjects, staged) = prepare_batch_subjects::<V, E, N, _, _>(
            &self.namespace,
            self.committee_size,
            certificates.into_iter().map(|(subject, certificate)| {
                self.check_certificate_structure::<F>(certificate)
                    .then_some((subject, certificate))
            }),
            strategy,
        );

        // Pool all votes and remember the span of each certificate. A certificate passes only if
        // its whole span verifies.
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

        // Verify all pooled votes in one batch, then reconstruct per-certificate verdicts.
        let valid = map_vote_batches::<V, _, _>(&items, verify_votes_chunk, strategy);
        spans
            .into_iter()
            .map(|span| span.is_some_and(|range| valid[range].iter().all(|&ok| ok)))
            .collect()
    }

    /// Returns whether the bitmap matches the committee and at least a quorum of registered signers
    /// share one valid slot.
    fn check_certificate_structure<F: Faults>(&self, certificate: &Certificate<V, E>) -> bool {
        if certificate.signers.len() != self.participants.len()
            || certificate.signatures.len() < Widen::widen(F::quorum(self.committee_size))
            || certificate.common_slot().is_none()
        {
            return false;
        }
        certificate
            .signers
            .iter()
            .all(|s| self.roots_of(s).is_some())
    }

    /// Appends the votes of a structurally valid certificate to `out`.
    fn push_certificate_votes<'a>(
        &'a self,
        prepared: &<V::Engine as Engine>::PreparedSubject,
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

    /// Returns `true` because many votes can be verified in one batch.
    pub const fn is_batchable() -> bool {
        true
    }

    /// Returns `false` because an individual share is not attributable to its signer.
    pub const fn is_attributable() -> bool {
        false
    }

    /// Returns an upper bound on the encoded size of a certificate for at most `participants`
    /// validators.
    pub fn max_certificate_size(participants: u32) -> usize {
        let n: usize = Widen::widen(participants);
        Signers::max_encode_size(participants)
            .saturating_add(n.saturating_mul(VoteSignature::<V, E>::SIZE))
    }

    /// Returns the certificate codec config bounded by this committee's size.
    pub fn certificate_codec_config(&self) -> usize {
        self.participants.len()
    }

    /// Returns the unbounded certificate codec config for trusted local storage.
    pub const fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }

    /// Builds an [EpochSuperTree] committing all participants for light-client proofs.
    /// Unregistered positions hash to empty chunk leaves.
    pub fn epoch_super_tree(&self, strategy: &impl Strategy) -> Option<EpochSuperTree<P, V, E>> {
        EpochSuperTree::build_slice(
            self.participants.keys(),
            self.participants.values(),
            strategy,
        )
    }
}

/// Deduplicates statement digests across valid entries, prepares each unique statement once
/// through `strategy`, and preserves each input's position (with `None` for rejected entries).
#[allow(clippy::type_complexity)]
fn prepare_batch_subjects<
    V: QuorumVariant,
    E: EpochConfig,
    N: Namespace,
    S: Subject<Namespace = N>,
    T,
>(
    namespace: &N,
    participants: NonZeroU32,
    entries: impl IntoIterator<Item = Option<(S, T)>>,
    strategy: &impl Strategy,
) -> (
    Vec<<V::Engine as Engine>::PreparedSubject>,
    Vec<Option<(usize, T)>>,
) {
    // Deduplicate statement digests while preserving each entry's input index.
    let mut digest_index: BTreeMap<[u8; DIGEST_LEN], usize> = BTreeMap::new();
    let mut unique_digests: Vec<[u8; DIGEST_LEN]> = Vec::new();
    let mut staged = Vec::new();
    for entry in entries {
        let Some((subject, payload)) = entry else {
            staged.push(None);
            continue;
        };
        let digest = statement_digest::<V, E>(
            participants,
            subject.namespace(namespace),
            &subject.message(),
        );
        let idx = *digest_index.entry(digest).or_insert_with(|| {
            let next = unique_digests.len();
            unique_digests.push(digest);
            next
        });
        staged.push(Some((idx, payload)));
    }

    // Prepare each unique statement once through the configured strategy.
    let prepared = strategy.map_collect_vec(&unique_digests, |digest| {
        V::Engine::prepare_subject(digest, participants)
    });
    (prepared, staged)
}

/// Runs `process` over `items` through `strategy` and concatenates the results in input order.
/// When splitting, each batch has at least the variant's minimum size. `strategy` may also process
/// the whole slice inline on the calling thread.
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

/// Registered roots, payload and vote of one signer.
type VoteCheckItem<'a, V, E> = (
    &'a EpochRoots<V, E>,
    [u8; DIGEST_LEN],
    &'a VoteSignature<V, E>,
);

/// Recovers the one-time key behind each vote and checks that it opens to the signer's registered
/// root.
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
            verify_merkle_path(roots, vote.slot, &pk, vote.path.as_ref())
        })
        .collect()
}

/// Opens the subtree roots behind one [Certificate] to an [EpochCommitment].
///
/// All signers share one chunk, so the proof holds one participant multiproof and one path through
/// the upper tree.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CertificateProof<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    /// Per-signer identities and labels in ascending participant order matching
    /// `certificate.signers`.
    pub signers: Vec<SignerProof<P>>,

    /// Participant multiproof for the single active chunk followed by the upper chunk-tree path.
    pub siblings: Vec<V::Digest>,

    /// Fixes the epoch layout (`E::NUM_ROOTS`) that bounds decoding.
    _epoch: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Write for CertificateProof<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        self.siblings.write(buf);
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> EncodeSize
    for CertificateProof<P, V, E>
{
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.siblings.encode_size()
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> CertificateProof<P, V, E> {
    /// Constructs a [CertificateProof] from ordered signer metadata and canonical
    /// multiproof siblings.
    pub const fn new(signers: Vec<SignerProof<P>>, siblings: Vec<V::Digest>) -> Self {
        Self {
            signers,
            siblings,
            _epoch: PhantomData,
        }
    }

    /// Decodes a proof and, if `expected_signers` is set, requires exactly that many signers.
    fn read_cfg_inner(
        buf: &mut impl Buf,
        max_participants: usize,
        expected_signers: Option<usize>,
    ) -> Result<Self, CodecError> {
        let (signers, siblings) = merkle::read_aligned_proof::<P, V::Digest, E>(
            buf,
            max_participants,
            expected_signers,
            "quasi::consensus::LightCertificate",
        )?;
        Ok(Self::new(signers, siblings))
    }

    /// Generates an aligned proof for `count` signers bounded by the chunk-major sibling limit.
    #[cfg(feature = "arbitrary")]
    fn arbitrary_with_signers<'a>(u: &mut Unstructured<'a>, count: usize) -> ArbitraryResult<Self>
    where
        P: Arbitrary<'a>,
        V::Digest: Arbitrary<'a>,
    {
        let (signers, siblings) = merkle::arbitrary_aligned_proof::<P, V::Digest, E>(u, count)?;
        Ok(Self::new(signers, siblings))
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Read for CertificateProof<P, V, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        Self::read_cfg_inner(buf, *max_participants, None)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Arbitrary<'a>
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

/// Consensus [Certificate] bundled with its upper [CertificateProof] for light-client
/// verification against an [EpochCommitment].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LightCertificate<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    /// Consensus certificate.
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
impl<'a, P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Arbitrary<'a>
    for LightCertificate<P, V, E>
where
    P: Arbitrary<'a>,
    V::Digest: Arbitrary<'a>,
    V::PublicKey: Arbitrary<'a>,
    V::Signature: Arbitrary<'a>,
{
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
        let certificate = Certificate::<V, E>::arbitrary(u)?;
        let proof = CertificateProof::arbitrary_with_signers(u, certificate.signatures.len())?;
        Ok(Self { certificate, proof })
    }
}

/// A full node's chunk-major commitment to the committee.
///
/// Retains the upper chunk tree, signer metadata digests and transposed subtree roots. Each proof
/// rebuilds its active chunk tree from them.
pub struct EpochSuperTree<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> {
    core: AlignedSuperTreeCore<P, V::Hasher>,
    _phantom: PhantomData<E>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> Clone for EpochSuperTree<P, V, E> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            _phantom: PhantomData,
        }
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> fmt::Debug
    for EpochSuperTree<P, V, E>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochSuperTree")
            .field("commitment", &self.core.commitment())
            .finish_non_exhaustive()
    }
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig> EpochSuperTree<P, V, E> {
    /// Builds a chunk-major commitment when zero or more participants registered roots.
    /// Unregistered positions hash to empty chunk leaves.
    ///
    /// Returns `None` if the committee size fails `V::supports_committee` or two participants
    /// share identical registered roots.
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

    /// Builds the commitment from parallel participant and root slices whose registered roots are
    /// known to be distinct.
    fn build_slice(
        participants: &Set<P>,
        roots: &[Option<EpochRoots<V, E>>],
        strategy: &impl Strategy,
    ) -> Option<Self> {
        // Validate slice alignment and committee soundness before allocating the super-tree.
        assert_eq!(
            participants.len(),
            roots.len(),
            "roots length must match participant count"
        );
        check_committee_size::<V, E>(participants.len())?;

        // Build the chunk-major commitment over all ordered identities and optional roots.
        let identities: Vec<P> = participants.iter().cloned().collect();
        let registrations: Vec<_> = roots
            .iter()
            .map(|entry| entry.as_ref().map(|r| (r.label, r.roots())))
            .collect();
        let params = parameters::<V, E>();
        let core = AlignedSuperTreeCore::build(
            identities,
            &registrations,
            E::NUM_ROOTS,
            V::PublicKey::SIZE,
            params.as_ref(),
            V::Engine::DOMAINS.super_tree,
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

    /// Proves the signers of a same-slot [Certificate] without verifying signatures or quorum.
    ///
    /// Returns `None` if the bitmap does not match the committee, the votes span several slots or a
    /// signer is unregistered.
    pub fn prove(&self, certificate: &Certificate<V, E>) -> Option<CertificateProof<P, V, E>> {
        if certificate.signers.len() != Widen::widen(self.core.commitment().participants.get()) {
            return None;
        }

        // The shared slot selects the one chunk that holds every signer's root.
        let slot_usize: usize = Widen::widen(certificate.common_slot()?);
        let chunk = slot_usize / slots_per_root::<E>();
        let signer_chunks: Vec<_> = certificate
            .signers
            .iter()
            .map(|signer| (signer.get(), chunk))
            .collect();

        let (signers, siblings) = self.core.prove(&signer_chunks)?;
        Some(CertificateProof::new(signers, siblings))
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
#[derive(Clone)]
pub struct LightClientVerifier<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace>
{
    namespace: N,
    commitment: EpochCommitment<V::Digest>,
    _phantom: PhantomData<(P, V, E)>,
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace> fmt::Debug
    for LightClientVerifier<P, V, E, N>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LightClientVerifier")
            .field("commitment", &self.commitment)
            .finish_non_exhaustive()
    }
}

/// Participant index, signer record, payload and vote of one signer.
type LightVoteCheckItem<'a, P, V, E> = (
    u32,
    &'a SignerProof<P>,
    [u8; DIGEST_LEN],
    &'a VoteSignature<V, E>,
);

/// Recovers `(chunk index, participant index, chunk leaf)` for each vote. The leaves are authentic
/// only once they open to the epoch commitment.
fn recover_chunk_leaves<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig>(
    chunk: &[LightVoteCheckItem<'_, P, V, E>],
) -> Vec<Option<(u32, u32, V::Digest)>> {
    // Recover one-time keys in input order across the whole chunk.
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

    // Fold each recovered key up to its subtree root and hash its chunk leaf.
    chunk
        .iter()
        .zip(recovered)
        .map(|(&(idx, signer_proof, _, vote), pk)| {
            let (root_idx, r_r) = merkle::root_from_path::<KeyEngine<V>, E>(
                &signer_proof.label,
                vote.slot,
                &pk,
                vote.path.as_ref(),
            )?;
            let chunk_idx = root_idx as u32;
            let domains = V::Engine::DOMAINS.super_tree;
            let signer_meta = merkle::hash_signer_meta::<P, V::Hasher>(
                domains.signer_meta,
                idx,
                &signer_proof.identity,
                &signer_proof.label,
            );
            let leaf = merkle::hash_chunk_leaf::<V::Hasher>(
                domains.chunk_leaf,
                chunk_idx,
                idx,
                &signer_meta,
                r_r.as_ref(),
            );
            Some((chunk_idx, idx, leaf))
        })
        .collect()
}

impl<P: IdentityPublicKey, V: QuorumVariant, E: EpochConfig, N: Namespace>
    LightClientVerifier<P, V, E, N>
{
    /// Opens the authenticated commitment for this epoch.
    ///
    /// Returns `None` if `commitment.participants` fails `V::supports_committee`.
    pub fn new(namespace: &[u8], commitment: EpochCommitment<V::Digest>) -> Option<Self> {
        if !supports_committee::<V, E>(commitment.participants) {
            return None;
        }
        Some(Self {
            namespace: N::derive(namespace),
            commitment,
            _phantom: PhantomData,
        })
    }

    /// Returns the trusted epoch commitment.
    pub const fn commitment(&self) -> EpochCommitment<V::Digest> {
        self.commitment
    }

    /// Returns the codec config for decoding a [Certificate] bounded by this epoch's committee
    /// size.
    pub const fn certificate_codec_config(&self) -> usize {
        self.commitment.participants.get() as usize
    }

    /// Returns the unbounded codec config for decoding locally trusted light certificates.
    pub const fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }

    /// Returns the codec config for decoding a [CertificateProof] bounded by this epoch's
    /// committee size.
    pub const fn proof_codec_config(&self) -> usize {
        self.commitment.participants.get() as usize
    }

    /// Returns an upper bound on the encoded size of a [CertificateProof] for `participants`
    /// validators.
    pub fn max_proof_size(participants: u32) -> usize {
        AlignedSuperTreeCore::<P, V::Hasher>::max_proof_size::<E>(participants)
    }

    /// Returns an upper bound on the encoded size of a [LightCertificate] for `participants`
    /// validators.
    pub fn max_light_certificate_size(participants: u32) -> usize {
        Generic::<P, V, E, N>::max_certificate_size(participants)
            .saturating_add(Self::max_proof_size(participants))
    }

    /// Verifies a [Certificate] and its [CertificateProof] against the trusted commitment under
    /// fault threshold `F`.
    pub fn verify_certificate<F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V, E>,
        proof: &CertificateProof<P, V, E>,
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
        let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves, strategy);
        self.verify_leaves(&recovered, &proof.siblings)
    }

    /// Verifies certificates with their proofs under fault threshold `F` in one batch and returns
    /// one verdict per certificate in input order.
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
        // Filter structurally invalid entries and prepare each unique statement once.
        let (prepared_subjects, staged) = prepare_batch_subjects::<V, E, N, _, _>(
            &self.namespace,
            self.commitment.participants,
            certificates
                .into_iter()
                .map(|(subject, certificate, proof)| {
                    self.check_light_structure::<F>(certificate, proof)
                        .then_some((subject, (certificate, proof)))
                }),
            strategy,
        );

        // Pool all votes and remember the span of each certificate. Each span of recovered leaves
        // must then open to the commitment.
        let mut items = Vec::new();
        let spans: Vec<_> = staged
            .into_iter()
            .map(|entry| {
                let (idx, (certificate, proof)) = entry?;
                let start = items.len();
                self.push_light_votes(&prepared_subjects[idx], certificate, proof, &mut items);
                Some((start..items.len(), &proof.siblings))
            })
            .collect();

        // Recover leaves in one batch and verify each certificate against its own proof.
        let recovered = map_vote_batches::<V, _, _>(&items, recover_chunk_leaves, strategy);
        spans
            .into_iter()
            .map(|entry| {
                entry.is_some_and(|(range, proof)| self.verify_leaves(&recovered[range], proof))
            })
            .collect()
    }

    /// Returns whether the recovered chunk leaves open to the trusted commitment through `proof`.
    fn verify_leaves(&self, leaves: &[Option<(u32, u32, V::Digest)>], proof: &[V::Digest]) -> bool {
        let params = parameters::<V, E>();
        AlignedSuperTreeCore::<P, V::Hasher>::verify_leaves(
            self.commitment,
            E::NUM_ROOTS,
            params.as_ref(),
            V::Engine::DOMAINS.super_tree,
            leaves,
            proof,
        )
    }

    /// Returns whether the bitmap matches the committee, the proof covers every signer and at least
    /// a quorum share one valid slot.
    fn check_light_structure<F: Faults>(
        &self,
        certificate: &Certificate<V, E>,
        proof: &CertificateProof<P, V, E>,
    ) -> bool {
        let participants = self.commitment.participants.get();
        let count = certificate.signatures.len();
        certificate.signers.len() == Widen::widen(participants)
            && count >= Widen::widen(F::quorum(self.commitment.participants))
            && proof.signers.len() == count
            && certificate.common_slot().is_some()
    }

    /// Appends the votes of a structurally valid certificate and proof to `out`.
    fn push_light_votes<'a>(
        &self,
        prepared: &<V::Engine as Engine>::PreparedSubject,
        certificate: &'a Certificate<V, E>,
        proof: &'a CertificateProof<P, V, E>,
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

/// Generates a read-only `QuorumVerifier` and `LightVerifier` for a [QuorumVariant] and
/// protocol `Subject` / `Namespace`.
///
/// The two-argument form fixes the fault model to `N3f1`. Pass a third `$faults` type when an
/// enclosing scheme enforces the outer `N3f1` quorum over several certificate parts.
///
/// Sign assigned-slot votes directly with [SlotSigner]. Callers must enforce the
/// protocol-assigned slot per subject and bind the slot or view in `Subject::message()`.
/// Deterministic QUASI variants require every honest signer of a slot to sign the same statement.
#[macro_export]
macro_rules! impl_certificate_quasi {
    ($subject:ty, $namespace:ty) => {
        $crate::impl_certificate_quasi!(
            $subject,
            $namespace,
            $crate::consensus::__private::N3f1
        );
    };
    ($subject:ty, $namespace:ty, $faults:ty) => {
        /// Protocol-specific quorum verifier and certificate assembler for a `QuorumVariant`.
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
            /// Creates a quorum verifier when zero or more participants registered epoch roots.
            ///
            /// Returns `None` if the committee fails `V::supports_committee` or two participants
            /// share identical registered roots.
            pub fn new(
                namespace: &[u8],
                participants: $crate::consensus::__private::commonware_utils::ordered::Map<
                    P,
                    ::core::option::Option<$crate::consensus::EpochRoots<V, E>>,
                >,
            ) -> ::core::option::Option<Self> {
                ::core::option::Option::Some(Self {
                    generic: $crate::consensus::Generic::new(namespace, participants)?,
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

            /// Builds an `EpochSuperTree` committing all participants for light-client
            /// proofs. Unregistered positions hash to empty chunk leaves.
            pub fn epoch_super_tree(
                &self,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> ::core::option::Option<$crate::consensus::EpochSuperTree<P, V, E>> {
                self.generic.epoch_super_tree(strategy)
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
                $crate::consensus::Generic::<
                    P,
                    V,
                    E,
                    $namespace,
                >::certificate_codec_config_unbounded()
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
                self.generic
                    .verify_certificates::<$faults, _, _>(certificates.iter().cloned(), strategy)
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
                attestation: &$crate::consensus::__private::
                    commonware_cryptography::certificate::Attestation<Self>,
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
            ) -> $crate::consensus::__private::
                commonware_cryptography::certificate::Verification<Self>
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::consensus::__private::
                        commonware_cryptography::certificate::Attestation<Self>,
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
                $crate::consensus::__private::
                    commonware_cryptography::certificate::Verification<Self>,
            >
            where
                R: $crate::consensus::__private::rand_core::CryptoRng,
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::consensus::__private::
                        commonware_cryptography::certificate::Attestation<Self>,
                >,
                I::IntoIter: ::core::iter::ExactSizeIterator,
                J: ::core::iter::IntoIterator<
                    Item = &'a $crate::consensus::__private::
                        commonware_cryptography::certificate::Attestation<Self>,
                >,
            {
                $crate::consensus::__private::
                    commonware_cryptography::certificate::verify_then_assemble::<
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
                    Item = $crate::consensus::__private::
                        commonware_cryptography::certificate::Attestation<Self>,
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
                    Item = $crate::consensus::__private::
                        commonware_cryptography::certificate::Attestation<Self>,
                >,
                J: ::core::iter::IntoIterator<
                    Item = &'a $crate::consensus::__private::
                        commonware_cryptography::certificate::Attestation<Self>,
                >,
            {
                (certificate, $crate::consensus::__private::Vec::new())
            }
        }

        /// Verifies light certificates against an authenticated `EpochCommitment`.
        #[derive(Clone, Debug)]
        pub struct LightVerifier<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > {
            generic: $crate::consensus::LightClientVerifier<P, V, E, $namespace>,
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > LightVerifier<P, V, E>
        {
            /// Opens the authenticated commitment for this epoch if its committee size satisfies
            /// `V::supports_committee`.
            pub fn new(
                namespace: &[u8],
                commitment: $crate::consensus::EpochCommitment<V::Digest>,
            ) -> ::core::option::Option<Self> {
                ::core::option::Option::Some(Self {
                    generic: $crate::consensus::LightClientVerifier::new(
                        namespace, commitment,
                    )?,
                })
            }

            /// Returns the trusted epoch commitment.
            pub const fn commitment(
                &self,
            ) -> $crate::consensus::EpochCommitment<V::Digest> {
                self.generic.commitment()
            }

            /// Returns the codec config for decoding a `CertificateProof`.
            pub const fn proof_codec_config(&self) -> usize {
                self.generic.proof_codec_config()
            }

            /// Returns an upper bound on the encoded size of a `CertificateProof`.
            pub fn max_proof_size(participants: u32) -> usize {
                $crate::consensus::LightClientVerifier::<P, V, E, $namespace>::max_proof_size(
                    participants,
                )
            }

            /// Verifies a `Certificate` against a separately held `CertificateProof`.
            pub fn verify_proof<D: $crate::consensus::__private::commonware_cryptography::Digest>(
                &self,
                subject: <Self as $crate::consensus::__private::
                    commonware_cryptography::certificate::Verifier>::Subject<'_, D>,
                certificate: &$crate::consensus::Certificate<V, E>,
                proof: &$crate::consensus::CertificateProof<P, V, E>,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> bool {
                self.generic
                    .verify_certificate::<$faults>(subject, certificate, proof, strategy)
            }

            /// Batch-verifies `Certificate`s paired with separately held `CertificateProof`s.
            pub fn verify_proofs<'a, D, I>(
                &self,
                certificates: I,
                strategy: &impl $crate::consensus::__private::commonware_parallel::Strategy,
            ) -> $crate::consensus::__private::Vec<bool>
            where
                D: $crate::consensus::__private::commonware_cryptography::Digest,
                I: ::core::iter::IntoIterator<
                    Item = (
                        <Self as $crate::consensus::__private::
                            commonware_cryptography::certificate::Verifier>::Subject<'a, D>,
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
            V: $crate::QuorumVariant,
            E: $crate::consensus::EpochConfig,
        > $crate::consensus::__private::commonware_cryptography::certificate::UnboundedCodec
            for LightVerifier<P, V, E>
        {
            fn certificate_codec_config_unbounded() -> usize {
                $crate::consensus::LightClientVerifier::<
                    P,
                    V,
                    E,
                    $namespace,
                >::certificate_codec_config_unbounded()
            }
        }

        impl<
            P: $crate::consensus::__private::commonware_cryptography::PublicKey,
            V: $crate::QuorumVariant,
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
                $crate::consensus::LightClientVerifier::<
                    P,
                    V,
                    E,
                    $namespace,
                >::max_light_certificate_size(participants)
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
        QuasiBlake3Q1, QuasiBlake3Q2, QuasiBlake3Q6, QuasiBlake3Q8, QuasiBlake3Q16, QuasiSha3Q1,
        QuasiSha256Q1, SugarBlake3S2W1024, SugarBlake3S3W512K1Compact, SugarBlake3S3W1024,
        SugarSha3S3W512K1Compact, SugarSha256S3W512K1Compact, TreeLayout, rs,
        sugar::Signature as SugarSignature,
    };
    use bytes::Bytes;
    use commonware_codec::{Copying, Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Digest,
        certificate::{UnboundedCodec as _, Verifier as _},
        ed25519::{PrivateKey as EdPrivateKey, PublicKey as EdPublicKey},
        sha256::Digest as Sha256Digest,
    };
    use commonware_utils::{N3f1, TestRng, test_rng};
    use rand_core::Rng as _;
    use rstest::rstest;
    use std::panic::catch_unwind;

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

    /// Fault model whose quorum is a single vote, for partial certificates.
    pub struct Part;

    impl Faults for Part {
        fn quorum(_total: NonZeroU32) -> u32 {
            1
        }

        fn max_faults(_total: NonZeroU32) -> u32 {
            0
        }
    }

    #[allow(dead_code)]
    mod partial {
        use super::{Part, TestNs, TestSubject};

        crate::impl_certificate_quasi!(TestSubject<'a, D>, TestNs, Part);
    }

    type SlotMajor64 = TreeLayout<64, 0>;
    type Subtree16x4 = TreeLayout<16, 2>;
    type SlotMajor4096 = TreeLayout<4096, 0>;

    type TestCommittee<V, E> = (
        Map<EdPublicKey, Option<EpochRoots<V, E>>>,
        Vec<EpochTree<V, E>>,
    );

    /// Builds `n` deterministic validators ordered by identity, with trees in participant order.
    fn build_committee<V: QuorumVariant, E: EpochConfig>(
        n: usize,
        active_roots: usize,
        seed_base: u64,
        strategy: &impl Strategy,
    ) -> TestCommittee<V, E> {
        // Sample deterministic identities and secret material for each validator.
        let mut rng = TestRng::new(seed_base);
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

        // Sort by identity so tree `i` belongs to participant `i`.
        keys.sort_by(|a, b| a.0.cmp(&b.0));

        // Build each tree and pair identities with their registered roots.
        let trees: Vec<EpochTree<V, E>> = keys
            .iter()
            .map(|(_, seed, label)| {
                EpochTree::<V, E>::build_prefix(
                    seed,
                    *label,
                    NonZeroUsize::new(active_roots).unwrap(),
                    strategy,
                )
            })
            .collect();
        let pairs: Vec<(EdPublicKey, Option<EpochRoots<V, E>>)> = keys
            .into_iter()
            .zip(trees.iter())
            .map(|((pk, _, _), t)| (pk, Some(t.roots())))
            .collect();
        let participants = Map::try_from(pairs).expect("identities must be unique");
        (participants, trees)
    }

    /// Signs with a quorum of an `n`-validator committee and checks full and light verification,
    /// codecs and size bounds.
    fn verify_committee_roundtrip<V: QuorumVariant, E: EpochConfig>(
        n: usize,
        active_roots: usize,
        seed_base: u64,
    ) {
        // Build the committee and check scheme flags.
        let mut rng = TestRng::new(seed_base);
        let strategy = Sequential;
        let (participants, trees) = build_committee::<V, E>(n, active_roots, seed_base, &strategy);
        let ns = b"test-quasi-consensus";
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x42; 32]),
        };
        let quorum: usize = Widen::widen(N3f1::quorum(NonZeroU32::new(n as u32).unwrap()));
        assert!(!QuorumVerifier::<EdPublicKey, V, E>::is_attributable());
        assert!(QuorumVerifier::<EdPublicKey, V, E>::is_batchable());

        // Every quorum vote must verify alone and in a batch.
        let atts: Vec<Attestation<QuorumVerifier<EdPublicKey, V, E>>> = trees
            .into_iter()
            .take(quorum)
            .map(|t| {
                let mut signer = SlotSigner::new(ns, &participants, t).unwrap();
                let sig = signer.sign(0, subject).expect("slot 0 must be unspent");
                Attestation {
                    signer: signer.index(),
                    signature: sig.into(),
                }
            })
            .collect();

        let verifier = QuorumVerifier::<EdPublicKey, V, E>::new(ns, participants)
            .expect("the committee must be sound");
        for att in &atts {
            assert!(verifier.verify_attestation(&mut rng, subject, att, &Sequential));
        }

        let ver = verifier.verify_attestations(&mut rng, subject, atts.clone(), &strategy);
        assert!(ver.invalid.is_empty());
        assert_eq!(ver.verified.len(), quorum);

        // The assembled certificate must verify for its subject only.
        let cert = verifier
            .assemble(NonEmpty::try_new(atts.into_iter()).unwrap(), &Sequential)
            .expect("a quorum must assemble");
        assert!(verifier.verify_certificate(&mut rng, subject, &cert, &strategy));
        let bad_subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x43; 32]),
        };
        assert!(!verifier.verify_certificate(&mut rng, bad_subject, &cert, &strategy));

        // The light certificate must survive bounded and unbounded decoding and fit its size bound.
        let super_tree = verifier
            .epoch_super_tree(&strategy)
            .expect("a sound committee must have a super-tree");
        let light_cert = super_tree
            .prove_certificate(cert)
            .expect("the certificate must be provable");
        let encoded = light_cert.encode();
        let decoded = LightCertificate::<EdPublicKey, V, E>::decode_cfg(
            encoded.clone(),
            &verifier.certificate_codec_config(),
        )
        .expect("the light certificate must decode under the committee bound");
        assert_eq!(decoded, light_cert);
        let decoded_unbounded = LightCertificate::<EdPublicKey, V, E>::decode_cfg(
            encoded.clone(),
            &QuorumVerifier::<EdPublicKey, V, E>::certificate_codec_config_unbounded(),
        )
        .expect("the light certificate must decode without a committee bound");
        assert_eq!(decoded_unbounded, light_cert);
        assert!(
            encoded.len()
                <= LightClientVerifier::<EdPublicKey, V, E, TestNs>::max_light_certificate_size(
                    n as u32
                )
        );

        // The light verifier must accept both the split and bundled forms and reject another
        // subject.
        let lv = LightVerifier::<EdPublicKey, V, E>::new(ns, super_tree.commitment())
            .expect("the commitment must be sound");
        assert_eq!(lv.commitment(), super_tree.commitment());
        assert_eq!(lv.proof_codec_config(), n);
        assert!(
            light_cert.proof.encode().len()
                <= LightVerifier::<EdPublicKey, V, E>::max_proof_size(n as u32)
        );
        assert_eq!(light_cert.certificate.common_slot(), Some(0));
        let first_vote = &light_cert.certificate.signatures()[0];
        assert_eq!(
            VoteSignature::<V, E>::new(
                first_vote.slot,
                first_vote.signature.clone(),
                first_vote.path.clone(),
            ),
            *first_vote
        );
        assert!(lv.verify_proof(
            subject,
            &light_cert.certificate,
            &light_cert.proof,
            &strategy
        ));
        assert_eq!(
            lv.verify_proofs(
                [
                    (subject, &light_cert.certificate, &light_cert.proof),
                    (bad_subject, &light_cert.certificate, &light_cert.proof),
                ],
                &strategy,
            ),
            [true, false]
        );
        assert!(lv.verify_certificate(&mut rng, subject, &light_cert, &strategy));
        assert!(!lv.verify_certificate(&mut rng, bad_subject, &light_cert, &strategy));
    }

    /// Checks that Q1 rejects `n = 91` across all constructors and that Q2 and Q16 reject
    /// committees below their thresholds in [Generic::new].
    #[test]
    fn committee_soundness_enforced_at_construction() {
        let strategy = Sequential;
        let ns = b"soundness-check";

        // Q1 is sound for every n >= 92 and for n = 90, so n = 91 must be rejected.
        let (p91, t91) = build_committee::<QuasiBlake3Q1, SlotMajor64>(91, 2, 10, &strategy);
        assert!(
            Generic::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::new(ns, p91.clone())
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
        assert!(EpochSuperTree::build(&p91, &strategy).is_none());
        assert!(
            LightClientVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::new(
                ns,
                EpochCommitment {
                    participants: NonZeroU32::new(91).unwrap(),
                    root: <QuasiBlake3Q1 as QuorumVariant>::Digest::EMPTY,
                },
            )
            .is_none()
        );

        // Q2 is sound for every n >= 44 and for n = 42, so n = 43 must be rejected.
        let (p43, _) = build_committee::<QuasiBlake3Q2, SlotMajor64>(43, 2, 11, &strategy);
        assert!(Generic::<EdPublicKey, QuasiBlake3Q2, SlotMajor64, TestNs>::new(ns, p43).is_none());

        // Q16 is sound for every n >= 2, so n = 1 must be rejected.
        let (p1, _) = build_committee::<QuasiBlake3Q16, SlotMajor64>(1, 2, 12, &strategy);
        assert!(Generic::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(ns, p1).is_none());
    }

    /// Covers each hash family, both tree layouts and committees from 4 validators to past the
    /// 256-point domain.
    #[rstest]
    // Smallest committee with f = 1 and slot-major Q16.
    #[case::b3_q16_slot_major(PhantomData::<(QuasiBlake3Q16, SlotMajor64)>, 4, 4, 100)]
    // Smallest committee with f = 1 and subtree Q16.
    #[case::b3_q16_subtree(PhantomData::<(QuasiBlake3Q16, Subtree16x4)>, 4, 2, 101)]
    // Small 10-validator committee with Q8.
    #[case::b3_q8(PhantomData::<(QuasiBlake3Q8, SlotMajor64)>, 10, 4, 102)]
    // 16-validator committee with Q6.
    #[case::b3_q6(PhantomData::<(QuasiBlake3Q6, SlotMajor64)>, 16, 4, 103)]
    // 46-validator committee with Q2.
    #[case::b3_q2(PhantomData::<(QuasiBlake3Q2, SlotMajor64)>, 46, 4, 104)]
    // 94-validator committee with BLAKE3 Q1.
    #[case::b3_q1(PhantomData::<(QuasiBlake3Q1, SlotMajor64)>, 94, 4, 105)]
    // 100-validator committee with subtree BLAKE3 Q1.
    #[case::b3_q1_subtree(PhantomData::<(QuasiBlake3Q1, Subtree16x4)>, 100, 2, 106)]
    // 260-validator committee past the 256-point GF(2^8) domain.
    #[case::b3_q1_wrap(PhantomData::<(QuasiBlake3Q1, SlotMajor64)>, 260, 2, 107)]
    // 94-validator committee with SHA-256 Q1.
    #[case::sha256_q1(PhantomData::<(QuasiSha256Q1, SlotMajor64)>, 94, 2, 108)]
    // 94-validator committee with SHA3-256 Q1.
    #[case::sha3_q1(PhantomData::<(QuasiSha3Q1, SlotMajor64)>, 94, 2, 109)]
    fn committee_roundtrips<V: QuorumVariant, E: EpochConfig>(
        #[case] _types: PhantomData<(V, E)>,
        #[case] n: usize,
        #[case] active_roots: usize,
        #[case] seed_offset: u64,
    ) {
        verify_committee_roundtrip::<V, E>(n, active_roots, seed_offset);
    }

    /// Checks that a message colliding on one signer's symbol passes for that share but cannot form
    /// a valid certificate.
    #[test]
    fn adversarial_single_share_collision_fails_at_quorum() {
        // Build a 100-validator committee and open its verifier.
        let strategy = Sequential;
        let n = 100usize;
        let f: usize = Widen::widen(N3f1::max_faults(NonZeroU32::new(n as u32).unwrap()));
        let quorum: usize = Widen::widen(N3f1::quorum(NonZeroU32::new(n as u32).unwrap()));
        let honest = quorum - f;
        let (participants, trees) =
            build_committee::<QuasiBlake3Q1, SlotMajor64>(n, 2, 200, &strategy);
        let ns = b"adversarial-quasi";
        let verifier = QuorumVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor64>::new(
            ns,
            participants.clone(),
        )
        .unwrap();

        // Compute participant 0's symbol for M1.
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
        rs::encode_participant(&d1, n_nz, 0, d_nz, &mut sym1_p0);

        // Search for an M2 whose symbol for participant 0 matches that of M1.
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
            rs::encode_participant(&d2, n_nz, 0, d_nz, &mut sym2_p0);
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

        // Honest signer 0 signs M1, and its share must also verify for the colliding M2.
        let mut rng = test_rng();
        let honest_att0: Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q1, SlotMajor64>> =
            Attestation {
                signer: signers[0].index(),
                signature: signers[0].sign(0, m1).unwrap().into(),
            };
        assert!(verifier.verify_attestation(&mut rng, m1, &honest_att0, &Sequential));
        assert!(verifier.verify_attestation(&mut rng, m2, &honest_att0, &Sequential));

        // Combine f + 1 honest shares for M1 with f Byzantine shares for M2.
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

        // Neither the full nor the light verifier may accept the forgery.
        assert!(!verifier.verify_certificate(&mut rng, m2, &forged_cert, &strategy));
        assert!(!verifier.verify_certificate(&mut rng, m1, &forged_cert, &strategy));
        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        let lc_proof = super_tree.prove(&forged_cert).unwrap();
        let lc = LightClientVerifier::<EdPublicKey, QuasiBlake3Q1, SlotMajor64, TestNs>::new(
            ns,
            super_tree.commitment(),
        )
        .unwrap();
        assert!(!lc.verify_certificate::<N3f1>(m2, &forged_cert, &lc_proof, &strategy));
    }

    /// Checks that signing one slot of an exclusive pair spends both, in either order.
    #[test]
    fn slot_signer_exclusive_pair_prevents_finalize_nullify_mix() {
        // Open one slot signer over 64 slots.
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

        // Signing slot 4 must also spend slot 5 and reject every reuse of either slot.
        let sig = signer
            .sign_exclusive(4, 5, subj)
            .expect("slots 4 and 5 must be unspent");
        assert_eq!(sig.slot, 4);
        assert!(signer.is_spent(4));
        assert!(signer.is_spent(5));
        assert!(signer.sign_exclusive(5, 4, subj).is_none());
        assert!(signer.sign(5, subj).is_none());
        assert!(signer.sign(4, subj).is_none());

        // The higher slot of a pair can also be the signed one.
        let sig7 = signer
            .sign_exclusive(7, 6, subj)
            .expect("slots 6 and 7 must be unspent");
        assert_eq!(sig7.slot, 7);
        assert!(signer.sign_exclusive(6, 7, subj).is_none());
    }

    /// Pins encoded sizes for 67 of 100 validators over 4,096 slots and rejects tampered proofs.
    #[test]
    fn slot_major_sizes() {
        // Sign slot 0 with a quorum of 67 validators and build both full and light certificates.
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

        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        let proof = super_tree.prove(&cert).unwrap();
        let light = LightCertificate {
            certificate: cert.clone(),
            proof: proof.clone(),
        };

        // Pin the vote, certificate, proof and light certificate sizes.
        assert_eq!(VoteSignature::<QuasiBlake3Q1, SlotMajor4096>::SIZE, 36);
        assert_eq!(cert.encode().len(), 2_433);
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

        // A modified proof sibling must fail.
        let mut bad_proof = proof.clone();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(bad_proof.siblings[0].as_ref());
        bytes[0] ^= 0x01;
        bad_proof.siblings[0] = <QuasiBlake3Q1 as QuorumVariant>::Digest::from(bytes);
        assert!(!lc.verify_certificate::<N3f1>(subject, &cert, &bad_proof, &strategy));

        // An extra trailing sibling must fail.
        let mut trailing_proof = proof.clone();
        trailing_proof
            .siblings
            .push(<QuasiBlake3Q1 as QuorumVariant>::Digest::EMPTY);
        assert!(!lc.verify_certificate::<N3f1>(subject, &cert, &trailing_proof, &strategy));

        // A missing sibling must fail.
        let mut truncated_proof = proof.clone();
        truncated_proof.siblings.pop();
        assert!(!lc.verify_certificate::<N3f1>(subject, &cert, &truncated_proof, &strategy));

        // A modified signer label must fail.
        let mut swapped_proof = proof;
        swapped_proof.signers[0].label[0] ^= 0xff;
        assert!(!lc.verify_certificate::<N3f1>(subject, &cert, &swapped_proof, &strategy));

        // A registration must verify only under its own namespace.
        let sk = EdPrivateKey::from_seed(999);
        let reg = EpochRegistration::<EdPublicKey, QuasiBlake3Q1, SlotMajor4096>::sign(
            &sk,
            b"reg",
            7,
            participants.value(0).unwrap().as_ref().unwrap().clone(),
        );
        assert!(reg.verify(&sk.public_key(), b"reg"));
        assert!(!reg.verify(&sk.public_key(), b"wrong-ns"));
    }

    /// Checks that votes from different slots cannot assemble, verify or prove as one certificate.
    #[test]
    fn mixed_slots_rejected() {
        type TestVerifier = QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>;

        // Open three signers and a verifier over four validators.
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
        let verifier = TestVerifier::new(ns, p.clone()).unwrap();

        // Assembly must fail with valid votes split across slots 0 and 1.
        let mixed_atts: Vec<Attestation<TestVerifier>> = vec![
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

        // A mixed certificate built by hand must fail full verification, proving and light
        // verification.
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

        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        assert!(super_tree.prove(&mixed_cert).is_none());
        let lc = LightClientVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
            ns,
            super_tree.commitment(),
        )
        .unwrap();
        let fake_proof = CertificateProof::new(
            mixed_cert
                .signers
                .iter()
                .map(|s| SignerProof {
                    identity: p.get(usize::from(s)).unwrap().clone(),
                    label: p.value(usize::from(s)).unwrap().as_ref().unwrap().label,
                })
                .collect(),
            Vec::new(),
        );
        assert!(!lc.verify_certificate::<N3f1>(subject, &mixed_cert, &fake_proof, &strategy));

        // A same-slot certificate from the same signers must pass both verifiers.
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
        assert!(lc.verify_certificate::<N3f1>(subject, &aligned_cert, &aligned_proof, &strategy));
    }

    /// A slot signer has no padding beside its fields, where a move would take along old stack.
    #[test]
    fn slot_signer_has_no_padding() {
        type Signer = SlotSigner<EdPublicKey, QuasiBlake3Q16, TreeLayout<4, 0>, TestNs>;
        const fn size<T>(_: fn(&Signer) -> &T) -> usize {
            size_of::<T>()
        }

        let fields = size(|signer| &signer.participants)
            + size(|signer| &signer.core)
            + size(|signer| &signer.namespace);
        assert_eq!(size_of::<Signer>(), fields);
    }

    /// Checks that signing under a restored height-zero tree detects a corrupted root and disables
    /// the signer.
    #[test]
    fn height_zero_from_roots_mismatch_fails_closed() {
        type Layout = TreeLayout<4, 0>;
        let strategy = Sequential;
        let ns = b"height-zero-mismatch";
        let (mut p, _) = build_committee::<QuasiBlake3Q16, Layout>(4, 4, 820, &strategy);

        // Register roots whose entry for slot 1 is corrupted.
        let seed = [0x44u8; SEED_LEN];
        let label = [0x88u8; LABEL_LEN];
        let full = EpochTree::<QuasiBlake3Q16, Layout>::build(&seed, label);
        let mut bad_roots = full.roots();
        let mut raw = bad_roots.roots[1].as_ref().to_vec();
        raw[0] ^= 0xff;
        bad_roots.roots[1] =
            <QuasiBlake3Q16 as QuorumVariant>::PublicKey::decode(Copying(raw.as_slice())).unwrap();

        // Replace validator 0's registration with the corrupted roots and restore its signer.
        let id0 = p.keys()[0].clone();
        let mut pairs: Vec<_> = p
            .keys()
            .iter()
            .zip(p.values())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        pairs[0] = (id0, Some(bad_roots.clone()));
        p = Map::try_from(pairs).unwrap();

        let restored = EpochTree::<QuasiBlake3Q16, Layout>::from_roots(&seed, bad_roots)
            .expect("the first root must match the seed");
        let mut signer =
            SlotSigner::<EdPublicKey, QuasiBlake3Q16, Layout, TestNs>::new(ns, &p, restored)
                .unwrap();
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x11; 32]),
        };

        // Slot 0 matches its registered root and must sign.
        assert!(signer.sign(0, subject).is_some());

        // Slot 1 mismatches its root, so it must fail and disable every later slot.
        assert!(signer.sign(1, subject).is_none());
        assert!(signer.sign(2, subject).is_none());
    }

    /// Checks that a proof for a full power-of-two committee holds only the upper chunk-tree path.
    #[test]
    fn full_power_of_two_committee_emits_zero_participant_siblings() {
        // Sign slot 0 with all four validators and build the light proof.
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
        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        let proof = super_tree.prove(&cert).unwrap();

        // All 4 leaves of the chunk are known, leaving only the log2(64) = 6 upper siblings.
        assert_eq!(proof.siblings.len(), 6);
        let lc = LightClientVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
            ns,
            super_tree.commitment(),
        )
        .unwrap();
        assert!(lc.verify_certificate::<N3f1>(subject, &cert, &proof, &strategy));
    }

    /// Checks that size bounds stay monotonic at `u32::MAX` participants and pins exact proof
    /// bounds.
    #[test]
    fn max_size_bounds_monotonic_and_exact() {
        // The combined light-certificate bound must grow monotonically to u32::MAX.
        let small = LightClientVerifier::<
            EdPublicKey,
            QuasiBlake3Q16,
            TreeLayout<1, 0>,
            TestNs,
        >::max_light_certificate_size(6);
        let huge = LightClientVerifier::<
            EdPublicKey,
            QuasiBlake3Q16,
            TreeLayout<1, 0>,
            TestNs,
        >::max_light_certificate_size(u32::MAX);
        assert!(huge >= small);

        // At n = 100, a proof has at most 64 participant siblings and log2(NUM_ROOTS) upper
        // siblings.
        assert_eq!(
            LightClientVerifier::<
                EdPublicKey,
                QuasiBlake3Q1,
                TreeLayout<4096, 0>,
                TestNs,
            >::max_proof_size(100),
            7_242
        );
        assert_eq!(
            LightClientVerifier::<
                EdPublicKey,
                QuasiBlake3Q1,
                TreeLayout<32768, 0>,
                TestNs,
            >::max_proof_size(100),
            7_338
        );
    }

    /// Checks that attestation verification, assembly, and vote decoding reject corrupted,
    /// duplicate, unregistered, and out-of-range inputs, and that registrations round-trip.
    #[test]
    fn attestation_verification_and_assembly_reject_invalid_inputs() {
        let strategy = Sequential;
        let ns = b"quasi-invalid-inputs";
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x33; 32]),
        };

        // Build a fully registered 4-validator committee.
        let (full_map, trees) =
            build_committee::<QuasiBlake3Q16, SlotMajor64>(4, 4, 706, &strategy);
        let ids: Vec<EdPublicKey> = full_map.keys().iter().cloned().collect();
        let roots: Vec<EpochRoots<QuasiBlake3Q16, SlotMajor64>> = full_map
            .values()
            .iter()
            .map(|r| r.clone().unwrap())
            .collect();

        // EpochRoots::new must preserve the configured roots, and EpochRegistration must
        // round-trip through the codec.
        let rebuilt =
            EpochRoots::<QuasiBlake3Q16, SlotMajor64>::new(roots[0].label, roots[0].roots.clone());
        assert_eq!(rebuilt, roots[0]);
        let reg_sk = EdPrivateKey::from_seed(505);
        let reg = EpochRegistration::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::sign(
            &reg_sk, b"reg-rt", 9, rebuilt,
        );
        let decoded_reg =
            EpochRegistration::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::decode(reg.encode())
                .expect("encoded EpochRegistration must decode");
        assert_eq!(decoded_reg, reg);

        // Leave validator 3 unregistered and open signers against the matching registrations.
        let partial_map = Map::try_from([
            (ids[0].clone(), Some(roots[0].clone())),
            (ids[1].clone(), Some(roots[1].clone())),
            (ids[2].clone(), Some(roots[2].clone())),
            (ids[3].clone(), None),
        ])
        .unwrap();
        let verifier =
            QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(ns, partial_map)
                .unwrap();
        let mut tree_iter = trees.into_iter();
        let mut s0 = verifier.slot_signer(tree_iter.next().unwrap()).unwrap();
        let mut s1 = verifier.slot_signer(tree_iter.next().unwrap()).unwrap();
        let mut s2 = verifier.slot_signer(tree_iter.next().unwrap()).unwrap();
        let mut s3_full = SlotSigner::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
            ns,
            &full_map,
            tree_iter.next().unwrap(),
        )
        .unwrap();

        // Sign valid, wrong-subject, and unregistered votes.
        let valid0 = s0.sign(0, subject).unwrap();
        let valid1 = s1.sign(0, subject).unwrap();
        let other_subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x44; 32]),
        };
        let wrong_msg2 = s2.sign(0, other_subject).unwrap();
        let unreg3 = s3_full.sign(0, subject).unwrap();

        // Decoding a vote with an out-of-range slot must fail.
        let mut oob_wire = valid0.encode_mut();
        oob_wire[..4].copy_from_slice(&(SlotMajor64::SLOTS as u32).to_be_bytes());
        assert!(VoteSignature::<QuasiBlake3Q16, SlotMajor64>::decode(oob_wire.freeze()).is_err());

        // Build valid, corrupted, unregistered, out-of-range-slot, and undecodable attestations.
        let att0: Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>> =
            Attestation {
                signer: s0.index(),
                signature: valid0.into(),
            };
        let mut oob_sig = valid1;
        oob_sig.slot = SlotMajor64::SLOTS as u32;
        let att1_oob: Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>> =
            Attestation {
                signer: s1.index(),
                signature: oob_sig.into(),
            };
        let att2_bad: Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>> =
            Attestation {
                signer: s2.index(),
                signature: wrong_msg2.into(),
            };
        let att3_unreg: Attestation<QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>> =
            Attestation {
                signer: s3_full.index(),
                signature: unreg3.into(),
            };
        let mut bad_att_wire = att0.encode_mut();
        let slot_offset = att0.signer.encode_size();
        bad_att_wire[slot_offset..slot_offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let att0_undecodable = Attestation::<
            QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>,
        >::decode(bad_att_wire.freeze())
        .unwrap();
        assert!(att0_undecodable.signature.get().is_none());

        // Single-vote verification rejects undecodable and out-of-range votes.
        let mut rng = test_rng();
        assert!(!verifier.verify_attestation(&mut rng, subject, &att0_undecodable, &strategy));
        assert!(!verifier.verify_attestation(&mut rng, subject, &att1_oob, &strategy));

        // Batch verification handles empty input and classifies every invalid case.
        let empty_ver = verifier.verify_attestations(&mut rng, subject, [], &strategy);
        assert!(empty_ver.verified.is_empty());
        assert!(empty_ver.invalid.is_empty());

        let batch = verifier.verify_attestations(
            &mut rng,
            subject,
            [
                att0.clone(),
                att1_oob.clone(),
                att2_bad,
                att3_unreg,
                att0_undecodable.clone(),
            ],
            &strategy,
        );
        assert_eq!(batch.verified.len(), 1);
        assert_eq!(batch.verified[0].signer, Participant::new(0));
        assert_eq!(
            batch.invalid,
            vec![
                Participant::new(0),
                Participant::new(1),
                Participant::new(2),
                Participant::new(3),
            ]
        );

        // Assembly rejects duplicate signers, undecodable signatures, and out-of-range slots.
        assert_eq!(
            verifier.assemble(
                NonEmpty::try_new([att0.clone(), att0].into_iter()).unwrap(),
                &strategy,
            ),
            Err(AssemblyError::DuplicateSigner(Participant::new(0)))
        );
        assert_eq!(
            verifier.assemble(
                NonEmpty::try_new([att0_undecodable].into_iter()).unwrap(),
                &strategy,
            ),
            Err(AssemblyError::MalformedSignature(Participant::new(0)))
        );
        assert_eq!(
            verifier.assemble(
                NonEmpty::try_new([att1_oob].into_iter()).unwrap(),
                &strategy,
            ),
            Err(AssemblyError::MalformedSignature(Participant::new(1)))
        );
    }

    /// Checks committees where some validators did not register.
    ///
    /// Unregistered validators must commit as empty leaves and cannot sign, duplicate roots must
    /// be rejected alongside `None` entries, and a lower fault threshold must accept a partial
    /// quorum.
    #[test]
    fn optional_roots_and_partial_quorum() {
        let strategy = Sequential;
        let ns = b"quasi-optional";
        let subject = TestSubject {
            tag: b"finalize",
            digest: Sha256Digest::from([0x55; 32]),
        };

        // Build four ordered validators and matching trees.
        let (full_map, trees) =
            build_committee::<QuasiBlake3Q16, SlotMajor64>(4, 4, 707, &strategy);
        let ids: Vec<EdPublicKey> = full_map.keys().iter().cloned().collect();
        let roots: Vec<EpochRoots<QuasiBlake3Q16, SlotMajor64>> = full_map
            .values()
            .iter()
            .map(|r| r.clone().unwrap())
            .collect();
        let full_super = EpochSuperTree::build(&full_map, &strategy).unwrap();

        // Duplicate registered roots must fail even when several entries are None.
        let dup_map = Map::try_from([
            (ids[0].clone(), Some(roots[0].clone())),
            (ids[1].clone(), Some(roots[0].clone())),
            (ids[2].clone(), None),
            (ids[3].clone(), None),
        ])
        .unwrap();
        assert!(QuorumVerifier::new(ns, dup_map.clone()).is_none());
        assert!(EpochSuperTree::build(&dup_map, &strategy).is_none());

        // A committee without registrations must still commit to its size.
        let zero_map =
            Map::try_from(ids.iter().cloned().map(|id| (id, None)).collect::<Vec<_>>()).unwrap();
        let zero_verifier =
            QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(ns, zero_map).unwrap();
        let zero_super = zero_verifier.epoch_super_tree(&strategy).unwrap();
        assert_eq!(zero_super.commitment().participants.get(), 4);
        for i in 0..4u32 {
            assert!(!zero_verifier.has_roots(Participant::new(i)));
        }

        // Register validators 0 and 1 and leave 2 and 3 unregistered.
        let partial_map = Map::try_from([
            (ids[0].clone(), Some(roots[0].clone())),
            (ids[1].clone(), Some(roots[1].clone())),
            (ids[2].clone(), None),
            (ids[3].clone(), None),
        ])
        .unwrap();
        let partial_verifier = QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(
            ns,
            partial_map.clone(),
        )
        .unwrap();
        let part_verifier =
            partial::QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(
                ns,
                partial_map,
            )
            .unwrap();
        assert!(partial_verifier.has_roots(Participant::new(0)));
        assert!(partial_verifier.has_roots(Participant::new(1)));
        assert!(!partial_verifier.has_roots(Participant::new(2)));
        assert!(!partial_verifier.has_roots(Participant::new(3)));

        // Open signers for registered validators and confirm validator 2 cannot sign.
        let mut tree_iter = trees.into_iter();
        let t0 = tree_iter.next().unwrap();
        let t1 = tree_iter.next().unwrap();
        let t2 = tree_iter.next().unwrap();
        let mut s0 = partial_verifier.slot_signer(t0).unwrap();
        let mut s1 = partial_verifier.slot_signer(t1).unwrap();
        assert!(partial_verifier.slot_signer(t2).is_none());

        // Two votes miss the N3f1 quorum of 3 but must verify under Part in both verifiers.
        let sig0 = s0.sign(0, subject).unwrap();
        let sig1 = s1.sign(0, subject).unwrap();
        let v0 = Attestation {
            signer: s0.index(),
            signature: sig0.clone().into(),
        };
        let v1 = Attestation {
            signer: s1.index(),
            signature: sig1.clone().into(),
        };
        let pv0: Attestation<partial::QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>> =
            Attestation {
                signer: s0.index(),
                signature: sig0.into(),
            };
        let pv1: Attestation<partial::QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>> =
            Attestation {
                signer: s1.index(),
                signature: sig1.into(),
            };
        assert!(matches!(
            partial_verifier.assemble(
                NonEmpty::try_new([v0.clone(), v1.clone()].into_iter()).unwrap(),
                &strategy,
            ),
            Err(AssemblyError::InsufficientAttestations(3, 2))
        ));
        let partial_cert = part_verifier
            .assemble(
                NonEmpty::try_new([pv0.clone(), pv1.clone()].into_iter()).unwrap(),
                &strategy,
            )
            .unwrap();
        let mut rng = test_rng();
        assert!(!partial_verifier.verify_certificate(&mut rng, subject, &partial_cert, &strategy));
        assert_eq!(
            part_verifier.verify_certificates(&mut rng, &[(subject, &partial_cert)], &strategy),
            vec![true]
        );
        let partial_super = partial_verifier.epoch_super_tree(&strategy).unwrap();
        let partial_light = partial_super.prove_certificate(partial_cert).unwrap();
        let partial_lv = LightVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(
            ns,
            partial_super.commitment(),
        )
        .unwrap();
        let part_lv = partial::LightVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(
            ns,
            partial_super.commitment(),
        )
        .unwrap();
        assert!(!partial_lv.verify_certificate(&mut rng, subject, &partial_light, &strategy));
        assert_eq!(
            part_lv.verify_certificates(&mut rng, &[(subject, &partial_light)], &strategy),
            vec![true]
        );

        // A vote from validator 2 that is valid in the full committee must be rejected here.
        let (_, full_trees2) = build_committee::<QuasiBlake3Q16, SlotMajor64>(4, 4, 707, &strategy);
        let mut full_s2 = SlotSigner::<EdPublicKey, QuasiBlake3Q16, SlotMajor64, TestNs>::new(
            ns,
            &full_map,
            full_trees2.into_iter().nth(2).unwrap(),
        )
        .unwrap();
        let sig2 = full_s2.sign(0, subject).unwrap();
        let v2 = Attestation {
            signer: full_s2.index(),
            signature: sig2.clone().into(),
        };
        let pv2: Attestation<partial::QuorumVerifier<EdPublicKey, QuasiBlake3Q16, SlotMajor64>> =
            Attestation {
                signer: full_s2.index(),
                signature: sig2.into(),
            };
        assert!(!partial_verifier.verify_attestation(&mut rng, subject, &v2, &strategy));
        assert!(matches!(
            part_verifier.assemble(
                NonEmpty::try_new([pv0, pv1, pv2].into_iter()).unwrap(),
                &strategy,
            ),
            Err(AssemblyError::UnknownSigner(p)) if p == v2.signer
        ));
        let full_verifier =
            QuorumVerifier::<EdPublicKey, QuasiBlake3Q16, SlotMajor64>::new(ns, full_map).unwrap();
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

    /// Checks that S3W1024 rejects committees below `g = 3` across all constructors and that
    /// S2W1024 rejects `g = 1` and accepts `g = 2` in [Generic::new].
    #[test]
    fn sugar_committee_soundness_enforced_at_construction() {
        let strategy = Sequential;
        let ns = b"sugar-soundness-check";

        // S3W1024 requires g = n - 3f >= 3, so n = 4 (g = 1), 5 (g = 2) and 64 (g = 1) must be
        // rejected.
        for bad_n in [4usize, 5, 64] {
            let offset: u64 = Widen::widen(bad_n);
            let (p, t) = build_committee::<SugarBlake3S3W1024, SlotMajor64>(
                bad_n,
                1,
                500 + offset,
                &strategy,
            );
            assert!(
                Generic::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::new(ns, p.clone())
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
            assert!(EpochSuperTree::build(&p, &strategy).is_none());
            assert!(
                LightClientVerifier::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::new(
                    ns,
                    EpochCommitment {
                        participants: NonZeroU32::new(bad_n as u32).unwrap(),
                        root: <SugarBlake3S3W1024 as QuorumVariant>::Digest::EMPTY,
                    },
                )
                .is_none()
            );
        }

        // S3W1024 must accept n = 6 (g = 3).
        let (p6, _) = build_committee::<SugarBlake3S3W1024, SlotMajor64>(6, 1, 510, &strategy);
        assert!(
            Generic::<EdPublicKey, SugarBlake3S3W1024, SlotMajor64, TestNs>::new(ns, p6).is_some()
        );

        // S2W1024 requires g >= 2, so it must reject n = 4 (g = 1) and accept n = 5 (g = 2).
        let (p4, _) = build_committee::<SugarBlake3S2W1024, SlotMajor64>(4, 1, 511, &strategy);
        assert!(
            Generic::<EdPublicKey, SugarBlake3S2W1024, SlotMajor64, TestNs>::new(ns, p4).is_none()
        );
        let (p5, _) = build_committee::<SugarBlake3S2W1024, SlotMajor64>(5, 1, 512, &strategy);
        assert!(
            Generic::<EdPublicKey, SugarBlake3S2W1024, SlotMajor64, TestNs>::new(ns, p5).is_some()
        );
    }

    /// Covers each hash family, both tree layouts and honest overlaps of 2 and 3.
    #[rstest]
    // BLAKE3 unstretched g >= 3 profile on slot-major layout.
    #[case::b3_k1_slot_major(PhantomData::<(SugarBlake3S3W512K1Compact, SlotMajor64)>, 6, 2, 600)]
    // BLAKE3 unstretched g >= 3 profile on subtree layout.
    #[case::b3_k1_subtree(PhantomData::<(SugarBlake3S3W512K1Compact, Subtree16x4)>, 6, 2, 601)]
    // BLAKE3 stretched g >= 3 profile.
    #[case::b3_s3(PhantomData::<(SugarBlake3S3W1024, SlotMajor64)>, 6, 2, 602)]
    // SHA-256 unstretched g >= 3 profile.
    #[case::sha256_k1(PhantomData::<(SugarSha256S3W512K1Compact, SlotMajor64)>, 6, 2, 603)]
    // SHA3-256 unstretched g >= 3 profile.
    #[case::sha3_k1(PhantomData::<(SugarSha3S3W512K1Compact, SlotMajor64)>, 6, 2, 604)]
    // BLAKE3 unstretched g >= 2 profile.
    #[case::b3_s2(PhantomData::<(SugarBlake3S2W1024, SlotMajor64)>, 5, 2, 605)]
    fn sugar_committee_roundtrips<V: QuorumVariant, E: EpochConfig>(
        #[case] _types: PhantomData<(V, E)>,
        #[case] n: usize,
        #[case] active_roots: usize,
        #[case] seed_offset: u64,
    ) {
        verify_committee_roundtrip::<V, E>(n, active_roots, seed_offset);
    }

    /// Pins encoded sizes for 65 of 96 validators over 4,096 slots and rejects a tampered salt.
    #[test]
    fn sugar_slot_major_sizes() {
        // Sign slot 0 with a quorum of 65 validators and build both full and light certificates.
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

        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        let proof = super_tree.prove(&cert).unwrap();
        let light = LightCertificate {
            certificate: cert.clone(),
            proof: proof.clone(),
        };

        // Pin the vote, certificate, proof and light certificate sizes.
        assert_eq!(
            VoteSignature::<SugarBlake3S3W1024, SlotMajor4096>::SIZE,
            148
        );
        assert_eq!(cert.encode().len(), 9_640);
        assert_eq!(proof.encode().len(), 3_698);
        assert_eq!(light.encode().len(), 13_338);

        // Verify the light certificate against the epoch commitment.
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

        // Changing the first signer's committed salt must fail in both verifiers.
        let mut bad_cert = cert;
        let mut bad_raw = bad_cert.signatures[0].signature.as_ref().to_vec();
        bad_raw[0] ^= 0x01;
        bad_cert.signatures[0].signature =
            SugarSignature::<SugarBlake3S3W1024>::decode(Copying(bad_raw.as_slice())).unwrap();
        assert!(!verifier.verify_certificate(&mut rng, subject, &bad_cert, &strategy));
        assert!(!lc.verify_certificate::<N3f1>(subject, &bad_cert, &proof, &strategy));

        // A registration must verify only under its own namespace.
        let sk = EdPrivateKey::from_seed(998);
        let reg = EpochRegistration::<EdPublicKey, SugarBlake3S3W1024, SlotMajor4096>::sign(
            &sk,
            b"sugar-reg",
            7,
            participants.value(0).unwrap().as_ref().unwrap().clone(),
        );
        assert!(reg.verify(&sk.public_key(), b"sugar-reg"));
        assert!(!reg.verify(&sk.public_key(), b"wrong-ns"));
    }

    /// Checks that Sugar-QUASI votes from different slots cannot assemble, verify or prove as one
    /// certificate.
    #[test]
    fn sugar_mixed_slots_rejected() {
        // Open five signers and a verifier over a 6-validator committee.
        let strategy = Sequential;
        let ns = b"sugar-mixed-slot";
        let (p, trees) =
            build_committee::<SugarBlake3S3W512K1Compact, SlotMajor64>(6, 64, 840, &strategy);
        let subject = TestSubject {
            tag: b"notarize",
            digest: Sha256Digest::from([0xaa; 32]),
        };
        let verifier = QuorumVerifier::<EdPublicKey, SugarBlake3S3W512K1Compact, SlotMajor64>::new(
            ns,
            p.clone(),
        )
        .unwrap();
        let mut signers: Vec<_> = trees
            .into_iter()
            .take(5)
            .map(|t| {
                SlotSigner::<EdPublicKey, SugarBlake3S3W512K1Compact, SlotMajor64, TestNs>::new(
                    ns, &p, t,
                )
                .unwrap()
            })
            .collect();

        // Assembly must fail when five valid votes use five different slots.
        let mixed_atts: Vec<
            Attestation<QuorumVerifier<EdPublicKey, SugarBlake3S3W512K1Compact, SlotMajor64>>,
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

        // A mixed certificate built by hand must fail full verification, proving and light
        // verification.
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

        let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
        assert!(super_tree.prove(&mixed_cert).is_none());
        let lc = LightClientVerifier::<
            EdPublicKey,
            SugarBlake3S3W512K1Compact,
            SlotMajor64,
            TestNs,
        >::new(ns, super_tree.commitment())
        .unwrap();
        let fake_proof = CertificateProof::new(
            mixed_cert
                .signers
                .iter()
                .map(|s| SignerProof {
                    identity: p.get(usize::from(s)).unwrap().clone(),
                    label: p.value(usize::from(s)).unwrap().as_ref().unwrap().label,
                })
                .collect(),
            Vec::new(),
        );
        assert!(!lc.verify_certificate::<N3f1>(subject, &mixed_cert, &fake_proof, &strategy));
    }

    /// Checks that a certificate needs at least one signer and exactly one signature per signer.
    #[test]
    fn certificate_rejects_empty_and_count_mismatch() {
        type Cert = Certificate<QuasiBlake3Q16, SlotMajor64>;

        // Direct construction must panic on zero signers or a signature-count mismatch.
        let empty_signers = Signers::new(4, []).unwrap();
        assert!(catch_unwind(|| Cert::new(empty_signers.clone(), Vec::new())).is_err());
        let one_signer = Signers::new(4, [Participant::new(0)]).unwrap();
        assert!(catch_unwind(|| Cert::new(one_signer, Vec::new())).is_err());

        // Decoding must also reject an empty signer bitmap.
        let encoded_empty = empty_signers.encode();
        assert!(Cert::decode_cfg(encoded_empty, &4).is_err());
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;
        use commonware_conformance::conformance_tests;

        conformance_tests! {
            CodecConformance<EpochRoots<QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<EpochRegistration<EdPublicKey, QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<VoteSignature<QuasiBlake3Q1, TreeLayout<8, 0>>>,
            CodecConformance<VoteSignature<QuasiBlake3Q1, TreeLayout<4, 2>>>,
            CodecConformance<Certificate<QuasiBlake3Q1, TreeLayout<8, 0>>>,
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

#[cfg(test)]
#[allow(dead_code)]
mod macro_hygiene {
    use crate::{QuorumVariant as Variant, consensus::EpochConfig as Layout};
    use bytes::Bytes;
    use commonware_cryptography::{
        Digest as CryptoDigest, PublicKey as IdentityKey,
        certificate::{
            Namespace as CertNamespace, Subject as CertSubject, Verifier as CertVerifier,
        },
    };
    use std::vec::Vec as StdVec;

    // Shadow prelude names with unit structs and use a namespace without Debug. An unqualified
    // name or an implicit `N: Debug` bound in the macro then fails to compile.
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

        fn message(&self) -> Bytes {
            Bytes::copy_from_slice(self.digest.as_ref())
        }
    }

    crate::impl_certificate_quasi!(HygieneSubject<'a, D>, CloneOnlyNs);

    fn assert_verifiers<P: IdentityKey, V: Variant, E: Layout>() {
        fn check<T: CertVerifier>() {}
        check::<QuorumVerifier<P, V, E>>();
        check::<LightVerifier<P, V, E>>();
    }
}
