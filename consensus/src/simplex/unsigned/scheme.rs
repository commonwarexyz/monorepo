//! Certificate schemes and finalizers for signature-free Simplex.
//!
//! Two variants share one consensus scheme type [`Scheme`]:
//!
//! - **Pure unsigned** (`F = Unsigned`): no vote carries a signature and every certificate is a
//!   local [`Certificate::Receipt`] signer bitmap. Verification fails closed and
//!   `TRANSFER = Transfer::Nothing`.
//! - **Signed finalize** (`F = Signed<I>`): only `Finalize` votes carry a cryptographic signature
//!   over the candidate [`Id`] under [`FinalizeSubject`] and [`FinalizeNamespace`]. A quorum of
//!   valid `Finalize` votes assembles into a transferable [`Certificate::Finalization`] carrying
//!   `parent_id` and the inner certificate. `verify_certificate` verifies finalizations by
//!   rebuilding the candidate from the public proposal and `parent_id`, and fails closed on
//!   notarizations, nullifications, and local receipts. `TRANSFER = Transfer::Finalizations`.

use crate::{
    Epochable as _, Viewable as _,
    simplex::{
        scheme::{Scheme as SimplexScheme, Transfer},
        types::{Finalization, Subject},
        unsigned::types::{Candidate, Id},
    },
    types::Epoch,
};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Codec, Encode, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write,
    types::lazy::Lazy,
};
use commonware_cryptography::{
    Digest, Hasher as _, PublicKey, Sha256,
    certificate::{
        AssemblyError, Attestation, Membership, Namespace as CertificateNamespace,
        Scheme as CertificateScheme, Signers, Subject as CertificateSubject, Verification,
        Verifier,
    },
    sha256::Digest as Sha256Digest,
};
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::{
    N3f1, Participant,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
    union,
};
use core::{any::TypeId, fmt::Debug, hash::Hash};
use rand::{SeedableRng, rngs::StdRng};
use rand_core::CryptoRng;
use std::collections::BTreeSet;

/// Reserved suffix appended to an application namespace for signed `Finalize` votes.
///
/// The suffix does not end with any signed-engine subject tag (`_NOTARIZE`, `_NULLIFY`,
/// `_FINALIZE`, `_SEED`), keeping signed-finalize signatures disjoint from the signed engine.
pub(crate) const FINALIZE_NAMESPACE_SUFFIX: &[u8] = b"_UNSIGNED_FINALIZE_ID";

/// Domain of the generator seed for a quorum attempt over pending and verified signatures.
const ASSEMBLE_RNG_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_UNSIGNED_ASSEMBLE_RNG";

/// Domain of the generator seed for the check of a certificate that a peer handed over.
const VERIFY_HANDOVER_RNG_DOMAIN: &[u8] =
    b"_COMMONWARE_CONSENSUS_SIMPLEX_UNSIGNED_VERIFY_HANDOVER_RNG";

/// Domain of the generator seed for the check of the configured floor certificate.
const VERIFY_FLOOR_RNG_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_UNSIGNED_VERIFY_FLOOR_RNG";

/// Pre-computed namespace for [`FinalizeSubject`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FinalizeNamespace(Vec<u8>);

impl FinalizeNamespace {
    /// Derives the signed-finalize namespace from an application base namespace.
    pub(crate) fn new(namespace: &[u8]) -> Self {
        Self(union(namespace, FINALIZE_NAMESPACE_SUFFIX))
    }
}

impl CertificateNamespace for FinalizeNamespace {
    fn derive(namespace: &[u8]) -> Self {
        Self::new(namespace)
    }
}

/// Signing subject for a `Finalize` vote in the signed-finalize variant.
///
/// The signed message is the 32-byte hash-chained candidate [`Id`], which binds epoch, view,
/// parent view, parent id, and payload digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FinalizeSubject<'a> {
    /// Hash-chained identifier of the finalized candidate.
    pub id: &'a Id,
}

impl CertificateSubject for FinalizeSubject<'_> {
    type Namespace = FinalizeNamespace;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        &derived.0
    }

    fn message(&self) -> Bytes {
        Bytes::copy_from_slice(self.id.as_ref())
    }
}

/// Ed25519 inner signing scheme instantiated for [`FinalizeSubject`].
pub mod ed25519 {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography::impl_certificate_ed25519;
    use commonware_utils::N3f1;

    impl_certificate_ed25519!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// Secp256r1 inner signing scheme instantiated for [`FinalizeSubject`].
pub mod secp256r1 {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography::impl_certificate_secp256r1;
    use commonware_utils::N3f1;

    impl_certificate_secp256r1!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// BLS12-381 multi-signature inner signing scheme instantiated for [`FinalizeSubject`].
pub mod bls12381_multisig {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography::impl_certificate_bls12381_multisig;
    use commonware_utils::N3f1;

    impl_certificate_bls12381_multisig!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// Standard BLS12-381 threshold inner signing scheme instantiated for [`FinalizeSubject`].
///
/// Threshold VRF is excluded because leaders follow a fixed schedule.
pub mod bls12381_threshold {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography::impl_certificate_bls12381_threshold;
    use commonware_utils::N3f1;

    impl_certificate_bls12381_threshold!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// Uninhabited inner certificate type used by [`Unsigned`].
///
/// Makes [`Certificate::Finalization`] unrepresentable in the pure unsigned variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Never {}

impl Write for Never {
    fn write(&self, _writer: &mut impl BufMut) {
        match *self {}
    }
}

impl EncodeSize for Never {
    fn encode_size(&self) -> usize {
        match *self {}
    }
}

impl Read for Never {
    type Cfg = ();

    fn read_cfg(_reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Err(CodecError::Invalid(
            "consensus::simplex::unsigned::scheme::Never",
            "uninhabited certificate cannot be decoded",
        ))
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for Never {
    fn arbitrary(_u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Err(arbitrary::Error::IncorrectFormat)
    }
}

/// Returns whether `C` is the uninhabited [`Never`] type.
#[inline]
pub(crate) fn is_never<C: 'static>() -> bool {
    TypeId::of::<C>() == TypeId::of::<Never>()
}

/// Zero-size signature placeholder used by [`Unsigned`] and by [`Scheme`]'s fail-closed
/// [`CertificateScheme`] surface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Signature;

impl FixedSize for Signature {
    const SIZE: usize = 0;
}

impl Write for Signature {
    fn write(&self, _writer: &mut impl BufMut) {}
}

impl Read for Signature {
    type Cfg = ();

    fn read_cfg(_reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self)
    }
}

/// Certificate carried by [`Scheme`].
///
/// - [`Self::Receipt`] records locally counted participants for notarizations, nullifications,
///   and pure unsigned finalizations. It is never transferable.
/// - [`Self::Finalization`] carries the parent candidate id and an inner cryptographic
///   certificate over the finalized candidate id. In the pure variant (`C = Never`), this variant
///   is uninhabited and [`Self::Receipt`] encodes without a leading tag byte.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Certificate<C = Never> {
    /// Non-transferable local quorum receipt recording counted participants. Outside this crate,
    /// build it with [`Self::new`], which rejects an empty signer set.
    #[non_exhaustive]
    Receipt(Signers),
    /// Transferable finalization certificate binding `parent_id` and an inner quorum proof.
    Finalization {
        /// Hash-chained identifier of the finalized candidate's parent.
        parent_id: Id,
        /// Inner cryptographic certificate over the finalized candidate id.
        certificate: C,
    },
}

impl<C> Certificate<C> {
    /// Builds a local receipt from a participant count and distinct in-range signers.
    ///
    /// Returns [`AssemblyError::InsufficientAttestations`] if `signers` is empty.
    pub fn new(
        participants: u32,
        signers: impl IntoIterator<Item = Participant>,
    ) -> Result<Self, AssemblyError> {
        let signers = Signers::new(participants, signers)?;
        if signers.count() == 0 {
            return Err(AssemblyError::InsufficientAttestations(1, 0));
        }
        Ok(Self::Receipt(signers))
    }

    /// Builds a transferable finalization certificate from `parent_id` and an inner certificate.
    pub const fn finalization(parent_id: Id, certificate: C) -> Self {
        Self::Finalization {
            parent_id,
            certificate,
        }
    }

    /// Returns the local signer bitmap if this is a [`Self::Receipt`].
    #[cfg(test)]
    pub(crate) const fn receipt_signers(&self) -> Option<&Signers> {
        match self {
            Self::Receipt(signers) => Some(signers),
            Self::Finalization { .. } => None,
        }
    }

    /// Returns whether this certificate is a transferable [`Self::Finalization`].
    pub const fn is_finalization(&self) -> bool {
        matches!(self, Self::Finalization { .. })
    }
}

impl Certificate<Never> {
    /// Returns the non-empty bitmap of locally counted participant indices.
    pub const fn signers(&self) -> &Signers {
        match self {
            Self::Receipt(signers) => signers,
            Self::Finalization { certificate, .. } => match *certificate {},
        }
    }

    /// Converts a pure receipt into a [`Certificate::Receipt`] for any inner certificate type.
    pub(crate) fn into_certificate<C>(self) -> Certificate<C> {
        match self {
            Self::Receipt(signers) => Certificate::Receipt(signers),
            Self::Finalization { certificate, .. } => match certificate {},
        }
    }

    /// Returns an upper bound on the encoded size of a pure receipt for at most `participants`
    /// participants.
    pub fn max_encode_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
    }
}

impl<C: 'static> Certificate<C> {
    /// Returns an upper bound on the encoded size of a [`Certificate`] for at most
    /// `participants` participants and an inner certificate bounded by `inner_max_size`.
    pub(crate) fn max_encode_size_with_inner(participants: u32, inner_max_size: usize) -> usize {
        let receipt = BitMap::<1>::max_encode_size(u64::from(participants));
        if is_never::<C>() {
            receipt
        } else {
            u8::SIZE + receipt.max(Id::SIZE + inner_max_size)
        }
    }
}

impl<C: Write + 'static> Write for Certificate<C> {
    fn write(&self, writer: &mut impl BufMut) {
        if is_never::<C>() {
            match self {
                Self::Receipt(signers) => signers.write(writer),
                Self::Finalization { .. } => unreachable!("Never is uninhabited"),
            }
            return;
        }
        match self {
            Self::Receipt(signers) => {
                0u8.write(writer);
                signers.write(writer);
            }
            Self::Finalization {
                parent_id,
                certificate,
            } => {
                1u8.write(writer);
                parent_id.write(writer);
                certificate.write(writer);
            }
        }
    }
}

impl<C: EncodeSize + 'static> EncodeSize for Certificate<C> {
    fn encode_size(&self) -> usize {
        if is_never::<C>() {
            return match self {
                Self::Receipt(signers) => signers.encode_size(),
                Self::Finalization { .. } => unreachable!("Never is uninhabited"),
            };
        }
        u8::SIZE
            + match self {
                Self::Receipt(signers) => signers.encode_size(),
                Self::Finalization {
                    parent_id,
                    certificate,
                } => parent_id.encode_size() + certificate.encode_size(),
            }
    }
}

impl<C: Read + 'static> Read for Certificate<C> {
    type Cfg = (usize, C::Cfg);

    fn read_cfg(
        reader: &mut impl Buf,
        (max_participants, inner_cfg): &Self::Cfg,
    ) -> Result<Self, CodecError> {
        if is_never::<C>() {
            let signers = Signers::read_cfg(reader, max_participants)?;
            if signers.count() == 0 {
                return Err(CodecError::Invalid(
                    "consensus::simplex::unsigned::scheme::Certificate",
                    "certificate contains no signers",
                ));
            }
            return Ok(Self::Receipt(signers));
        }

        let tag = u8::read(reader)?;
        match tag {
            0 => {
                let signers = Signers::read_cfg(reader, max_participants)?;
                if signers.count() == 0 {
                    return Err(CodecError::Invalid(
                        "consensus::simplex::unsigned::scheme::Certificate",
                        "certificate contains no signers",
                    ));
                }
                Ok(Self::Receipt(signers))
            }
            1 => {
                let parent_id = Id::read(reader)?;
                let certificate = C::read_cfg(reader, inner_cfg)?;
                Ok(Self::Finalization {
                    parent_id,
                    certificate,
                })
            }
            _ => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<C> arbitrary::Arbitrary<'_> for Certificate<C>
where
    C: for<'a> arbitrary::Arbitrary<'a> + 'static,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        if is_never::<C>() || u.arbitrary::<bool>()? {
            let participants = u.int_in_range(1u32..=10)?;
            let signer_count = u.int_in_range(1u32..=participants)?;
            let signers = (0..signer_count).map(Participant::new);
            Ok(Self::Receipt(
                Signers::new(participants, signers).expect("indices are unique and in range"),
            ))
        } else {
            Ok(Self::Finalization {
                parent_id: Id::arbitrary(u)?,
                certificate: C::arbitrary(u)?,
            })
        }
    }
}

pub(crate) mod sealed {
    pub trait Sealed {}
}

/// Validates non-genesis floor candidate invariants against `epoch`.
pub(crate) fn validate_floor_candidate<D: Digest>(epoch: Epoch, candidate: &Candidate<D>) {
    assert_eq!(
        candidate.epoch(),
        epoch,
        "floor candidate epoch must match engine epoch"
    );
    assert!(!candidate.view().is_zero(), "use Floor::Genesis for view 0");
    assert!(
        candidate.view().get() < u64::MAX,
        "floor view cannot be u64::MAX"
    );
    assert!(
        candidate.parent_view < candidate.view(),
        "floor parent view must be strictly less than floor view"
    );
}

/// Signature carried by a `Finalize` vote or statement and by an own `Finalize` journal record.
///
/// [`Unsigned`] carries the zero-size [`Signature`]. [`Signed`] carries a [`Lazy`] inner
/// signature: decoding reads exactly [`Self::SIZE`] bytes and decodes the signature only when
/// it is first used.
pub trait FinalizeSignature:
    sealed::Sealed
    + Clone
    + Debug
    + Eq
    + Hash
    + Send
    + Sync
    + Write
    + EncodeSize
    + Read<Cfg = ()>
    + 'static
{
    /// Encoded size in bytes.
    const SIZE: usize;

    /// Returns this signature in a buffer of its own, still undecoded, so that a stored
    /// signature does not keep the received message alive.
    fn detached(self) -> Self;
}

impl sealed::Sealed for Signature {}

impl FinalizeSignature for Signature {
    const SIZE: usize = 0;

    fn detached(self) -> Self {
        self
    }
}

impl<T: Read> sealed::Sealed for Lazy<T> {}

impl<T> FinalizeSignature for Lazy<T>
where
    T: Clone + Debug + Eq + Hash + Send + Sync + FixedSize + Write + Read<Cfg = ()> + 'static,
{
    const SIZE: usize = T::SIZE;

    fn detached(self) -> Self {
        Self::deferred(&mut self.encode(), ())
    }
}

/// Builds an arbitrary [`FinalizeSignature`] for fuzzing and codec conformance.
#[cfg(feature = "arbitrary")]
pub trait ArbitrarySignature: sealed::Sealed + Sized {
    /// Returns an arbitrary signature value.
    fn arbitrary_signature(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self>;
}

#[cfg(feature = "arbitrary")]
impl ArbitrarySignature for Signature {
    fn arbitrary_signature(_u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self)
    }
}

#[cfg(feature = "arbitrary")]
impl<T> ArbitrarySignature for Lazy<T>
where
    T: Read + for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary_signature(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::new(T::arbitrary(u)?))
    }
}

/// Variant of the engine: how `Finalize` votes are authenticated and how finalization
/// certificates are assembled and verified.
///
/// Sealed to [`Unsigned`] (zero-size signatures, no certificates) and [`Signed`] (delegates
/// to an inner certificate scheme over [`FinalizeSubject`]).
pub trait Finalizer: sealed::Sealed + Clone + Debug + Send + Sync + 'static {
    /// Signature carried by `Finalize` votes, statements, and own vote records.
    type WireSignature: FinalizeSignature;

    /// Inner cryptographic certificate carried inside [`Certificate::Finalization`].
    type Certificate: Clone + Debug + Eq + Hash + Send + Sync + Codec + 'static;

    /// Non-genesis starting floor anchor accepted by this variant.
    type FloorAnchor<P: PublicKey, D: Digest>: Clone + Debug + Eq;

    /// Transferability declared by [`Scheme`].
    const TRANSFER: Transfer;

    /// Returns the signature field for an own `Finalize` vote on `id`, if available.
    fn sign(&self, id: &Id) -> Option<Self::WireSignature>;

    /// Assembles `(signer, signature)` pairs into an inner certificate.
    ///
    /// Every signature must already have verified for the same candidate id.
    fn assemble<I>(&self, signatures: I) -> Option<Self::Certificate>
    where
        I: Iterator<Item = (Participant, Self::WireSignature)> + Send;

    /// Attempts to assemble a certificate over `id` from unverified `pending` signatures and
    /// already verified `verified` signatures, with signers unique across both.
    ///
    /// The signatures are borrowed so that each one is decoded in place, once. `Ok`
    /// authenticates the certificate, not each pending signature. `Err` returns the signers of
    /// the pending signatures that verified and of those that did not.
    #[allow(clippy::type_complexity)]
    fn optimistic_assemble(
        &self,
        id: &Id,
        pending: &[(Participant, &Self::WireSignature)],
        verified: &[(Participant, &Self::WireSignature)],
    ) -> Result<Self::Certificate, (Vec<Participant>, Vec<Participant>)>;

    /// Verifies an inner certificate over candidate `id`.
    fn verify_certificate<R: CryptoRng>(
        &self,
        rng: &mut R,
        id: &Id,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool;

    /// Verifies a non-empty stream of inner certificates over candidate ids.
    fn verify_certificates<'a, R, It>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<It>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        It: Iterator<Item = (&'a Id, &'a Self::Certificate)>,
    {
        for (id, certificate) in certificates {
            if !self.verify_certificate(rng, id, certificate, strategy) {
                return false;
            }
        }
        true
    }

    /// Verifies an inner certificate over `id` that a peer handed over.
    fn verify_handover_certificate(&self, id: &Id, certificate: &Self::Certificate) -> bool;

    /// Returns whether inner certificate verification benefits from batching.
    fn is_batchable() -> bool {
        false
    }

    /// Returns an upper bound on the encoded size of an inner certificate for at most
    /// `participants` participants.
    fn max_certificate_size(participants: u32) -> usize;

    /// Bounded codec configuration for decoding inner certificates.
    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg;

    /// Unbounded codec configuration for decoding inner certificates from local storage.
    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg;

    /// Validates a non-genesis floor anchor and extracts its [`Candidate`] and optional
    /// transferable [`Certificate`].
    ///
    /// # Panics
    ///
    /// Panics if the floor violates epoch, view ordering, or certificate verification invariants.
    fn resolve_floor_anchor<P: PublicKey, D: Digest>(
        &self,
        epoch: Epoch,
        anchor: &Self::FloorAnchor<P, D>,
    ) -> (Candidate<D>, Option<Certificate<Self::Certificate>>);
}

/// Pure unsigned [`Finalizer`]: zero-size signatures, no certificates, `Transfer::Nothing`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Unsigned;

impl sealed::Sealed for Unsigned {}

impl Finalizer for Unsigned {
    type WireSignature = Signature;
    type Certificate = Never;
    type FloorAnchor<P: PublicKey, D: Digest> = Candidate<D>;

    const TRANSFER: Transfer = Transfer::Nothing;

    fn sign(&self, _id: &Id) -> Option<Self::WireSignature> {
        Some(Signature)
    }

    fn assemble<I>(&self, _signatures: I) -> Option<Self::Certificate>
    where
        I: Iterator<Item = (Participant, Self::WireSignature)> + Send,
    {
        None
    }

    /// Unsigned votes carry nothing to check, so every pending vote counts as verified and no
    /// certificate forms.
    fn optimistic_assemble(
        &self,
        _id: &Id,
        pending: &[(Participant, &Self::WireSignature)],
        _verified: &[(Participant, &Self::WireSignature)],
    ) -> Result<Self::Certificate, (Vec<Participant>, Vec<Participant>)> {
        Err((
            pending.iter().map(|(signer, _)| *signer).collect(),
            Vec::new(),
        ))
    }

    fn verify_certificate<R: CryptoRng>(
        &self,
        _rng: &mut R,
        _id: &Id,
        certificate: &Self::Certificate,
        _strategy: &impl Strategy,
    ) -> bool {
        match *certificate {}
    }

    fn verify_handover_certificate(&self, _id: &Id, certificate: &Self::Certificate) -> bool {
        match *certificate {}
    }

    fn max_certificate_size(_participants: u32) -> usize {
        0
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {}

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {}

    fn resolve_floor_anchor<P: PublicKey, D: Digest>(
        &self,
        epoch: Epoch,
        candidate: &Self::FloorAnchor<P, D>,
    ) -> (Candidate<D>, Option<Certificate<Self::Certificate>>) {
        validate_floor_candidate(epoch, candidate);
        (candidate.clone(), None)
    }
}

/// Signed-finalize [`Finalizer`] delegating to an inner certificate scheme `I` over
/// [`FinalizeSubject`].
///
/// # Derived randomness
///
/// The state machine takes no RNG. For each check that the engine runs, `Signed` derives a
/// generator and passes it to the inner scheme. Verification through [`Verifier`] uses the
/// caller's generator. Each derived generator is seeded with SHA-256 over an encoding of the
/// complete statement it checks, under a domain of its own for each operation: a quorum attempt
/// hashes the candidate id and the length-prefixed lists of pending and verified signatures (each
/// sorted by signer, each entry the signer index and the signature bytes), and a handed-over or
/// configured certificate hashes the candidate id and the encoded certificate.
///
/// A seed derived this way is sound only if the inner scheme satisfies these conditions:
/// - its configuration (scheme, committee keys, namespace) is fixed at construction and does not
///   depend on any seed: a scheme whose configuration can change must bind a commitment to it
///   into the statement it checks,
/// - its randomized check is a public-coin check with a stated bound for a fixed transcript,
/// - it draws independent coefficients of at least 128 bits from at least 128 bits of generator
///   output, directly or through sub-seeds of that size,
/// - it uses the generator for nothing else.
///
/// The shipped Ed25519, BLS12-381 and secp256r1 schemes, and the generic fallback of
/// [`CertificateScheme::optimistic_assemble`], satisfy them.
#[derive(Clone, Debug)]
pub struct Signed<I> {
    inner: I,
}

impl<I> sealed::Sealed for Signed<I> {}

impl<I> Signed<I> {
    /// Wraps an inner certificate scheme instantiated for [`FinalizeSubject`].
    pub(crate) const fn new(inner: I) -> Self {
        Self { inner }
    }

    /// Returns a reference to the inner certificate scheme.
    #[cfg(test)]
    pub(crate) const fn inner(&self) -> &I {
        &self.inner
    }
}

/// Returns the generator seed of a quorum attempt over `id`: SHA-256 over `domain`, `id`, and
/// the pending and verified lists, each prefixed with its length and sorted by signer, each entry
/// the signer index and the signature bytes. The lengths keep one byte string from naming two
/// different pending sets.
fn attempt_seed<S: Write>(
    domain: &[u8],
    id: &Id,
    pending: &[(Participant, &S)],
    verified: &[(Participant, &S)],
) -> [u8; 32] {
    let mut transcript = Vec::new();
    transcript.extend_from_slice(domain);
    transcript.extend_from_slice(id.as_ref());
    for list in [pending, verified] {
        let mut list = list.to_vec();
        list.sort_by_key(|(signer, _)| *signer);
        transcript.extend_from_slice(&(list.len() as u64).to_be_bytes());
        for (signer, signature) in list {
            transcript.extend_from_slice(&signer.get().to_be_bytes());
            signature.write(&mut transcript);
        }
    }
    Sha256::hash(&[&transcript]).into()
}

impl<I> Signed<I>
where
    I: CertificateScheme
        + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
{
    /// Verifies `certificate` over `id` with a generator seeded from `domain`, `id`, and the
    /// encoded certificate.
    fn verify_derived(&self, domain: &[u8], id: &Id, certificate: &I::Certificate) -> bool {
        let cert_bytes = certificate.encode();
        let seed: [u8; 32] = Sha256::hash(&[domain, id.as_ref(), cert_bytes.as_ref()]).into();
        let mut rng = StdRng::from_seed(seed);
        self.inner.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            FinalizeSubject { id },
            certificate,
            &Sequential,
        )
    }
}

impl<I> Finalizer for Signed<I>
where
    I: CertificateScheme
        + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
{
    type WireSignature = Lazy<I::Signature>;
    type Certificate = I::Certificate;
    type FloorAnchor<P: PublicKey, D: Digest> = Finalization<Scheme<P, Self>, D>;

    const TRANSFER: Transfer = Transfer::Finalizations;

    fn sign(&self, id: &Id) -> Option<Self::WireSignature> {
        let attestation = self.inner.sign::<Sha256Digest>(FinalizeSubject { id })?;
        Some(attestation.signature)
    }

    fn assemble<It>(&self, signatures: It) -> Option<Self::Certificate>
    where
        It: Iterator<Item = (Participant, Self::WireSignature)> + Send,
    {
        let attestations =
            NonEmpty::try_new(
                signatures.map(|(signer, signature)| Attestation::<I> { signer, signature }),
            )?;
        self.inner.assemble(attestations, &Sequential).ok()
    }

    fn optimistic_assemble(
        &self,
        id: &Id,
        pending: &[(Participant, &Self::WireSignature)],
        verified: &[(Participant, &Self::WireSignature)],
    ) -> Result<Self::Certificate, (Vec<Participant>, Vec<Participant>)> {
        // Decode each pending signature in place. The copies passed to the inner scheme and the
        // caller's stored value then share the decoded form, so no signature is decoded twice.
        for (_, signature) in pending {
            let _ = signature.get();
        }
        let seed = attempt_seed(ASSEMBLE_RNG_DOMAIN, id, pending, verified);
        let mut rng = StdRng::from_seed(seed);

        let to_attestation =
            |(signer, signature): (Participant, &Lazy<I::Signature>)| Attestation::<I> {
                signer,
                signature: signature.clone(),
            };
        let pending: Vec<_> = pending.iter().copied().map(to_attestation).collect();
        let verified: Vec<_> = verified.iter().copied().map(to_attestation).collect();
        self.inner
            .optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                FinalizeSubject { id },
                pending,
                verified.iter(),
                &Sequential,
            )
            .map_err(|verification| {
                (
                    verification
                        .verified
                        .into_iter()
                        .map(|attestation| attestation.signer)
                        .collect(),
                    verification.invalid,
                )
            })
    }

    fn verify_certificate<R: CryptoRng>(
        &self,
        rng: &mut R,
        id: &Id,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        self.inner.verify_certificate::<_, Sha256Digest>(
            rng,
            FinalizeSubject { id },
            certificate,
            strategy,
        )
    }

    fn verify_certificates<'a, R, It>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<It>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        It: Iterator<Item = (&'a Id, &'a Self::Certificate)>,
    {
        let (first, rest) = certificates.into_parts();
        let mapped = NonEmpty::new(
            (FinalizeSubject { id: first.0 }, first.1),
            rest.map(|(id, cert)| (FinalizeSubject { id }, cert)),
        );
        self.inner
            .verify_certificates::<_, Sha256Digest, _>(rng, mapped, strategy)
    }

    fn verify_handover_certificate(&self, id: &Id, certificate: &Self::Certificate) -> bool {
        self.verify_derived(VERIFY_HANDOVER_RNG_DOMAIN, id, certificate)
    }

    fn is_batchable() -> bool {
        I::is_batchable()
    }

    fn max_certificate_size(participants: u32) -> usize {
        I::max_certificate_size(participants)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.inner.certificate_codec_config()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        I::certificate_codec_config_unbounded()
    }

    fn resolve_floor_anchor<P: PublicKey, D: Digest>(
        &self,
        epoch: Epoch,
        finalization: &Self::FloorAnchor<P, D>,
    ) -> (Candidate<D>, Option<Certificate<Self::Certificate>>) {
        let proposal = &finalization.proposal;
        let Certificate::Finalization {
            parent_id,
            certificate,
        } = &finalization.certificate
        else {
            panic!("floor finalization must carry a cryptographic certificate");
        };
        let candidate = Candidate::new(
            proposal.round,
            proposal.parent,
            *parent_id,
            proposal.payload,
        );
        validate_floor_candidate(epoch, &candidate);
        assert!(
            self.verify_derived(VERIFY_FLOOR_RNG_DOMAIN, &candidate.id(), certificate),
            "floor finalization certificate must verify"
        );
        (candidate, Some(finalization.certificate.clone()))
    }
}

/// Consensus scheme for [`crate::simplex::unsigned`], parameterized by [`Finalizer`].
///
/// With `F = Unsigned` (the default), verification rejects every attestation and certificate
/// because another peer cannot authenticate it. With `F = Signed<I>`,
/// [`Verifier::verify_certificate`] and [`Verifier::verify_certificates`] verify
/// [`Certificate::Finalization`] values over [`Subject::Finalize`] by rebuilding the candidate
/// from the public proposal and `parent_id`, and reject everything else.
#[derive(Clone, Debug)]
pub struct Scheme<P: PublicKey, F: Finalizer = Unsigned> {
    participants: Set<P>,
    me: Option<Membership>,
    finalizer: F,
}

impl<P: PublicKey> Scheme<P, Unsigned> {
    /// Creates a participating signer instance for `public_key` if it is in `participants`.
    pub fn signer(participants: Set<P>, public_key: &P) -> Option<Self> {
        let index = participants.index(public_key)?;
        Some(Self {
            participants,
            me: Some(Membership::Signer(index)),
            finalizer: Unsigned,
        })
    }

    /// Creates a committee member instance that knows its index but does not emit votes.
    pub fn member(participants: Set<P>, public_key: &P) -> Option<Self> {
        let index = participants.index(public_key)?;
        Some(Self {
            participants,
            me: Some(Membership::Member(index)),
            finalizer: Unsigned,
        })
    }

    /// Creates an observer instance with no participant identity.
    pub const fn verifier(participants: Set<P>) -> Self {
        Self {
            participants,
            me: None,
            finalizer: Unsigned,
        }
    }

    /// Builds a receipt certificate directly from distinct in-range participant indices meeting
    /// quorum.
    pub fn certificate(
        &self,
        signers: impl IntoIterator<Item = Participant>,
    ) -> Result<Certificate<Never>, AssemblyError> {
        self.receipt(signers)
    }
}

impl<I> Scheme<I::PublicKey, Signed<I>>
where
    I: CertificateScheme
        + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
{
    /// Wraps an inner finalize certificate scheme into a signed-finalize consensus [`Scheme`].
    ///
    /// Participant order and local membership are taken directly from `inner` so voting,
    /// verification, assembly, and replay always share one immutable committee order.
    ///
    /// Requires an inner signer, keyless member, or full participant-set verifier. For lightweight
    /// certificate-only verifiers (such as [`bls12381_threshold::Scheme::certificate_verifier`]),
    /// use [`Self::certificate_verifier`].
    pub fn signed(inner: I) -> Self {
        let participants = inner.participants().clone();
        let me = inner.me();
        Self {
            participants,
            me,
            finalizer: Signed::new(inner),
        }
    }

    /// Wraps an inner finalize verifier into a certificate-only [`Scheme`] for light clients.
    ///
    /// Does not query `inner.participants()`, so it works with identity-only verifiers such as
    /// [`bls12381_threshold::Scheme::certificate_verifier`] as well as full verifiers of any
    /// inner scheme. The resulting scheme cannot participate in consensus (`participants` is empty
    /// and `me` is `None`) and verifies [`Certificate::Finalization`] proofs.
    pub fn certificate_verifier(inner: I) -> Self {
        Self {
            participants: Set::default(),
            me: None,
            finalizer: Signed::new(inner),
        }
    }
}

impl<P: PublicKey, F: Finalizer> Scheme<P, F> {
    /// Builds a scheme from explicit participants, membership, and [`Finalizer`] for tests.
    #[cfg(test)]
    pub(crate) const fn with_finalizer(
        participants: Set<P>,
        me: Option<Membership>,
        finalizer: F,
    ) -> Self {
        Self {
            participants,
            me,
            finalizer,
        }
    }

    /// Returns a reference to the configured [`Finalizer`].
    pub const fn finalizer(&self) -> &F {
        &self.finalizer
    }

    /// Builds a local receipt from distinct in-range participant indices meeting quorum.
    pub(crate) fn receipt(
        &self,
        signers: impl IntoIterator<Item = Participant>,
    ) -> Result<Certificate<F::Certificate>, AssemblyError> {
        self.receipt_never(signers)
            .map(Certificate::into_certificate)
    }

    /// Builds a pure local receipt from distinct in-range participant indices meeting quorum.
    pub(crate) fn receipt_never(
        &self,
        signers: impl IntoIterator<Item = Participant>,
    ) -> Result<Certificate<Never>, AssemblyError> {
        let signers = Signers::try_from((&self.participants, signers))?;
        if self.participants.is_empty() {
            return Err(AssemblyError::InsufficientAttestations(1, 0));
        }
        let required = self.participants.quorum::<N3f1>();
        let found = u32::try_from(signers.count()).expect("signer count exceeds u32::MAX");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }
        Ok(Certificate::Receipt(signers))
    }
}

/// Returns the candidate id and the inner certificate of a finalization certificate over a
/// `Finalize` subject. Returns `None` for any other subject or certificate, and for a proposal at
/// view 0, at the last view, or with a parent view at or above its view.
fn finalization_id<'a, D: Digest, C>(
    subject: Subject<'_, D>,
    certificate: &'a Certificate<C>,
) -> Option<(Id, &'a C)> {
    let (
        Subject::Finalize { proposal },
        Certificate::Finalization {
            parent_id,
            certificate,
        },
    ) = (subject, certificate)
    else {
        return None;
    };
    let view = proposal.view();
    if view.is_zero() || view.get() == u64::MAX || proposal.parent >= view {
        return None;
    }
    let id = Candidate::new(
        proposal.round,
        proposal.parent,
        *parent_id,
        proposal.payload,
    )
    .id();
    Some((id, certificate))
}

impl<P: PublicKey, F: Finalizer> Verifier for Scheme<P, F> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = P;
    type Certificate = Certificate<F::Certificate>;

    fn verify_certificate<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        let Some((id, certificate)) = finalization_id(subject, certificate) else {
            return false;
        };
        self.finalizer
            .verify_certificate(rng, &id, certificate, strategy)
    }

    fn verify_certificates<'a, R, D, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
        I: Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
    {
        let mut items: Vec<(Id, &'a F::Certificate)> = Vec::new();
        for (subject, certificate) in certificates {
            let Some(item) = finalization_id(subject, certificate) else {
                return false;
            };
            items.push(item);
        }
        let Some(pairs) = NonEmpty::try_new(items.iter().map(|(id, cert)| (id, *cert))) else {
            return false;
        };
        self.finalizer.verify_certificates(rng, pairs, strategy)
    }

    fn is_batchable() -> bool {
        F::is_batchable()
    }

    fn max_certificate_size(participants: u32) -> usize {
        Certificate::<F::Certificate>::max_encode_size_with_inner(
            participants,
            F::max_certificate_size(participants),
        )
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        (
            self.participants.len(),
            self.finalizer.certificate_codec_config(),
        )
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        (u32::MAX as usize, F::certificate_codec_config_unbounded())
    }
}

impl<P: PublicKey, F: Finalizer> CertificateScheme for Scheme<P, F> {
    type Signature = Signature;

    fn me(&self) -> Option<Membership> {
        self.me
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        &self.participants
    }

    fn sign<D: Digest>(&self, _subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let signer = self.me?.signer()?;
        Some(Attestation {
            signer,
            signature: Signature.into(),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        _rng: &mut R,
        _subject: Self::Subject<'_, D>,
        _attestation: &Attestation<Self>,
        _strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        false
    }

    fn verify_attestations<R, D, I>(
        &self,
        _rng: &mut R,
        _subject: Self::Subject<'_, D>,
        attestations: I,
        _strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: Send,
    {
        let invalid: BTreeSet<Participant> = attestations.into_iter().map(|a| a.signer).collect();
        Verification::new(Vec::new(), invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        _verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        Err(self.verify_attestations(rng, subject, pending, strategy))
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let mut signers = Vec::new();
        for Attestation { signer, signature } in attestations {
            self.participants
                .key(signer)
                .ok_or(AssemblyError::UnknownSigner(signer))?;
            if signature.get().is_none() {
                return Err(AssemblyError::MalformedSignature(signer));
            }
            signers.push(signer);
        }

        self.receipt(signers)
    }

    fn is_attributable() -> bool {
        false
    }
}

impl<D: Digest, P: PublicKey, F: Finalizer> SimplexScheme<D> for Scheme<P, F> {
    const TRANSFER: Transfer = F::TRANSFER;
}

/// Generates a test fixture with Ed25519 identities and pure unsigned [`Scheme`] instances.
#[cfg(feature = "mocks")]
pub fn fixture<R>(
    rng: &mut R,
    n: u32,
) -> commonware_cryptography::certificate::mocks::Fixture<
    Scheme<commonware_cryptography::ed25519::PublicKey>,
>
where
    R: CryptoRng,
{
    assert!(n > 0, "committee must be non-empty");

    let associated = commonware_cryptography::ed25519::certificate::mocks::participants(rng, n);
    let participants = associated.keys().clone();
    let participants_vec: Vec<_> = participants.clone().into();
    let private_keys: Vec<_> = participants_vec
        .iter()
        .map(|pk| {
            associated
                .get_value(pk)
                .expect("participant key must have an associated private key")
                .clone()
        })
        .collect();
    let schemes = participants_vec
        .iter()
        .map(|pk| {
            Scheme::signer(participants.clone(), pk).expect("participant must be in committee")
        })
        .collect();
    let verifier = Scheme::verifier(participants);

    commonware_cryptography::certificate::mocks::Fixture {
        participants: participants_vec,
        private_keys,
        schemes,
        verifier,
    }
}

/// Generates a test fixture with Ed25519 identities and signed-finalize [`Scheme`] instances.
#[cfg(feature = "mocks")]
pub fn signed_ed25519_fixture<R>(
    rng: &mut R,
    namespace: &[u8],
    n: u32,
) -> commonware_cryptography::certificate::mocks::Fixture<
    Scheme<commonware_cryptography::ed25519::PublicKey, Signed<ed25519::Scheme>>,
>
where
    R: CryptoRng,
{
    let inner = ed25519::fixture(rng, namespace, n);
    commonware_cryptography::certificate::mocks::Fixture {
        participants: inner.participants,
        private_keys: inner.private_keys,
        schemes: inner.schemes.into_iter().map(Scheme::signed).collect(),
        verifier: Scheme::signed(inner.verifier),
    }
}

/// Ed25519 whose signature type counts its decodes, to observe decoding below [`Signed`].
#[cfg(test)]
pub(crate) mod counted {
    use super::*;
    use commonware_utils::non_empty;
    use std::cell::Cell;

    thread_local! {
        static DECODES: Cell<usize> = const { Cell::new(0) };
        static LAST_DRAW: Cell<[u8; 32]> = const { Cell::new([0; 32]) };
    }

    /// Returns the number of signature decodes on this thread.
    pub(crate) fn decodes() -> usize {
        DECODES.with(Cell::get)
    }

    /// Returns the first 32 bytes that the last randomized check on this thread drew from the
    /// generator it received.
    pub(crate) fn last_draw() -> [u8; 32] {
        LAST_DRAW.with(Cell::get)
    }

    /// Records the first 32 bytes of `rng`.
    fn draw(rng: &mut impl CryptoRng) {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        LAST_DRAW.with(|d| d.set(bytes));
    }

    /// Ed25519 signature that counts each decode. Sixty-four 0xFF bytes fail to decode.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub(crate) struct Sig(pub(crate) commonware_cryptography::ed25519::Signature);

    impl FixedSize for Sig {
        const SIZE: usize = commonware_cryptography::ed25519::Signature::SIZE;
    }

    impl Write for Sig {
        fn write(&self, writer: &mut impl BufMut) {
            self.0.write(writer);
        }
    }

    impl Read for Sig {
        type Cfg = ();

        fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
            DECODES.with(|d| d.set(d.get() + 1));
            let sig = commonware_cryptography::ed25519::Signature::read(reader)?;
            if sig.as_ref().iter().all(|b| *b == 0xFF) {
                return Err(CodecError::Invalid("Sig", "malformed"));
            }
            Ok(Self(sig))
        }
    }

    /// Ed25519 inner scheme with [`Sig`] signatures.
    #[derive(Clone, Debug)]
    pub(crate) struct Counted(pub(crate) ed25519::Scheme);

    /// Decodes the signature of `attestation` and converts it for the Ed25519 scheme.
    fn to_ed(attestation: &Attestation<Counted>) -> Attestation<ed25519::Scheme> {
        Attestation {
            signer: attestation.signer,
            signature: Lazy::new(
                attestation
                    .signature
                    .get()
                    .expect("test signatures decode")
                    .0
                    .clone(),
            ),
        }
    }

    fn from_ed(attestation: Attestation<ed25519::Scheme>) -> Attestation<Counted> {
        Attestation {
            signer: attestation.signer,
            signature: Lazy::new(Sig(attestation
                .signature
                .get()
                .expect("Ed25519 signatures decode")
                .clone())),
        }
    }

    impl Verifier for Counted {
        type Subject<'a, D: Digest> = FinalizeSubject<'a>;
        type Faults = N3f1;
        type PublicKey = <ed25519::Scheme as Verifier>::PublicKey;
        type Certificate = <ed25519::Scheme as Verifier>::Certificate;

        fn verify_certificate<R, D>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            certificate: &Self::Certificate,
            strategy: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            D: Digest,
        {
            draw(rng);
            self.0
                .verify_certificate::<_, D>(rng, subject, certificate, strategy)
        }

        fn is_batchable() -> bool {
            ed25519::Scheme::is_batchable()
        }

        fn max_certificate_size(participants: u32) -> usize {
            ed25519::Scheme::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.0.certificate_codec_config()
        }

        fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
            ed25519::Scheme::certificate_codec_config_unbounded()
        }
    }

    impl CertificateScheme for Counted {
        type Signature = Sig;

        fn me(&self) -> Option<Membership> {
            self.0.me()
        }

        fn participants(&self) -> &Set<Self::PublicKey> {
            self.0.participants()
        }

        fn sign<D: Digest>(&self, subject: FinalizeSubject<'_>) -> Option<Attestation<Self>> {
            self.0.sign::<D>(subject).map(from_ed)
        }

        fn verify_attestation<R, D>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            attestation: &Attestation<Self>,
            strategy: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            D: Digest,
        {
            self.0
                .verify_attestation::<_, D>(rng, subject, &to_ed(attestation), strategy)
        }

        fn optimistic_assemble<'a, R, D, I, J>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            pending: I,
            verified: J,
            strategy: &impl Strategy,
        ) -> Result<Self::Certificate, Verification<Self>>
        where
            R: CryptoRng,
            D: Digest,
            I: IntoIterator<Item = Attestation<Self>>,
            I::IntoIter: ExactSizeIterator + Send,
            J: IntoIterator<Item = &'a Attestation<Self>>,
            J::IntoIter: Send,
        {
            draw(rng);
            let pending: Vec<_> = pending.into_iter().map(|a| to_ed(&a)).collect();
            let verified: Vec<_> = verified.into_iter().map(to_ed).collect();
            self.0
                .optimistic_assemble::<_, D, _, _>(rng, subject, pending, verified.iter(), strategy)
                .map_err(|v| {
                    Verification::new(v.verified.into_iter().map(from_ed).collect(), v.invalid)
                })
        }

        fn assemble<I>(
            &self,
            attestations: NonEmpty<I>,
            strategy: &impl Strategy,
        ) -> Result<Self::Certificate, AssemblyError>
        where
            I: Iterator<Item = Attestation<Self>> + Send,
        {
            self.0.assemble(
                non_empty![@attestations.into_iter().map(|a| to_ed(&a))],
                strategy,
            )
        }

        fn is_attributable() -> bool {
            ed25519::Scheme::is_attributable()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::types::{Proposal, Subject},
        types::{Epoch, Round, View},
    };
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Signer as _,
        bls12381::primitives::variant::{MinPk, MinSig},
        certificate::Scoped,
        ed25519::{PrivateKey, PublicKey},
        sha256::Digest as Sha256Digest,
    };
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};
    use std::sync::Arc;

    const TEST_NS: &[u8] = b"unsigned_signed_finalize_scheme_test";

    /// Returns whether one signature verifies for `id` in a quorum attempt that cannot assemble.
    fn signature_verifies<I>(
        verifier: &Scheme<I::PublicKey, Signed<I>>,
        signer: Participant,
        id: &Id,
        signature: &Lazy<I::Signature>,
    ) -> bool
    where
        I: CertificateScheme
            + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
        I::Certificate: 'static,
    {
        match verifier
            .finalizer()
            .optimistic_assemble(id, &[(signer, signature)], &[])
        {
            Ok(_) => true,
            Err((verified, invalid)) => {
                assert_eq!(
                    verified.len() + invalid.len(),
                    1,
                    "one verdict per signature"
                );
                verified == [signer]
            }
        }
    }

    fn sample_proposal() -> Proposal<Sha256Digest> {
        Proposal::new(
            Round::new(Epoch::new(1), View::new(2)),
            View::new(1),
            Sha256Digest::from([7u8; 32]),
        )
    }

    #[test]
    fn test_scheme_properties() {
        assert_eq!(
            <Scheme<PublicKey> as SimplexScheme<Sha256Digest>>::TRANSFER,
            Transfer::Nothing
        );
        assert!(!<Scheme<PublicKey> as SimplexScheme<Sha256Digest>>::TRANSFER.finalizations());
        assert!(!<Scheme<PublicKey> as SimplexScheme<Sha256Digest>>::TRANSFER.notarizations());
        assert!(!Scheme::<PublicKey>::is_attributable());
        assert!(!Scheme::<PublicKey>::is_batchable());

        type SignedEd = Scheme<PublicKey, Signed<ed25519::Scheme>>;
        assert_eq!(
            <SignedEd as SimplexScheme<Sha256Digest>>::TRANSFER,
            Transfer::Finalizations
        );
        assert!(<SignedEd as SimplexScheme<Sha256Digest>>::TRANSFER.finalizations());
        assert!(!<SignedEd as SimplexScheme<Sha256Digest>>::TRANSFER.notarizations());
        assert!(!SignedEd::is_attributable());
        assert_eq!(SignedEd::is_batchable(), ed25519::Scheme::is_batchable());
    }

    #[test]
    fn test_membership_and_sign() {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, 4);
        let proposal = sample_proposal();
        let subject = Subject::Notarize {
            proposal: &proposal,
        };

        // Signer produces an empty attestation with its participant index.
        for (i, scheme) in fx.schemes.iter().enumerate() {
            let expected = Participant::from_usize(i);
            assert_eq!(scheme.me(), Some(Membership::Signer(expected)));
            let att = scheme.sign(subject).expect("signer signs");
            assert_eq!(att.signer, expected);
            assert_eq!(att.signature.get(), Some(&Signature));
        }

        // Verifier and member cannot sign.
        assert_eq!(fx.verifier.me(), None);
        assert!(fx.verifier.sign(subject).is_none());

        let member = Scheme::member(fx.verifier.participants().clone(), &fx.participants[0])
            .expect("participant is in set");
        assert_eq!(member.me(), Some(Membership::Member(Participant::new(0))));
        assert!(member.sign(subject).is_none());

        // Non-participant returns None.
        let outsider = PrivateKey::random(&mut rng).public_key();
        assert!(Scheme::signer(fx.verifier.participants().clone(), &outsider).is_none());
        assert!(Scheme::member(fx.verifier.participants().clone(), &outsider).is_none());
    }

    #[test]
    fn test_assemble_quorum_duplicates_and_bounds() {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, 4); // Q = 3
        let proposal = sample_proposal();
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let atts: Vec<_> = fx
            .schemes
            .iter()
            .map(|s| s.sign(subject).unwrap())
            .collect();

        // Below quorum fails.
        let err = fx
            .verifier
            .assemble(non_empty![atts[0].clone(), atts[1].clone()], &Sequential)
            .unwrap_err();
        assert_eq!(err, AssemblyError::InsufficientAttestations(3, 2));

        // Duplicate signer fails.
        let err = fx
            .verifier
            .assemble(
                non_empty![atts[0].clone(), atts[0].clone(), atts[1].clone()],
                &Sequential,
            )
            .unwrap_err();
        assert_eq!(err, AssemblyError::DuplicateSigner(Participant::new(0)));

        // Out-of-range signer fails.
        let out_of_range = Attestation::<Scheme<PublicKey>> {
            signer: Participant::new(4),
            signature: Signature.into(),
        };
        let err = fx
            .verifier
            .assemble(
                non_empty![atts[0].clone(), atts[1].clone(), out_of_range],
                &Sequential,
            )
            .unwrap_err();
        assert_eq!(err, AssemblyError::UnknownSigner(Participant::new(4)));

        // Quorum of distinct in-range signers succeeds.
        let cert = fx
            .verifier
            .assemble(
                non_empty![atts[2].clone(), atts[0].clone(), atts[1].clone()],
                &Sequential,
            )
            .expect("quorum assembles");
        assert_eq!(cert.signers().count(), 3);
        let collected: Vec<_> = cert.signers().iter().collect();
        assert_eq!(
            collected,
            vec![
                Participant::new(0),
                Participant::new(1),
                Participant::new(2)
            ]
        );
    }

    #[test]
    fn test_every_verify_fails_closed() {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, 4);
        let proposal = sample_proposal();
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let atts: Vec<_> = fx
            .schemes
            .iter()
            .take(3)
            .map(|s| s.sign(subject).unwrap())
            .collect();
        let cert = fx
            .verifier
            .assemble(non_empty![@atts.clone()], &Sequential)
            .unwrap();

        // Single and batch certificate verification always return false.
        assert!(
            !fx.verifier
                .verify_certificate(&mut rng, subject, &cert, &Sequential)
        );
        assert!(!fx.verifier.verify_certificates(
            &mut rng,
            non_empty![(subject, &cert)],
            &Sequential,
        ));
        assert_eq!(
            fx.verifier
                .verify_certificates_bisect(&mut rng, &[(subject, &cert)], &Sequential),
            vec![false]
        );

        // Scoped wrapper also fails closed on verification.
        let scoped = Scoped::verifier(Arc::new(fx.verifier.clone()));
        assert!(!scoped.verify_certificate(&mut rng, subject, &cert, &Sequential));

        // Attestation verification always rejects all attestations.
        assert!(
            !fx.verifier
                .verify_attestation(&mut rng, subject, &atts[0], &Sequential)
        );
        let res = fx
            .verifier
            .verify_attestations(&mut rng, subject, atts.clone(), &Sequential);
        assert!(res.verified.is_empty());
        assert_eq!(
            res.invalid,
            vec![
                Participant::new(0),
                Participant::new(1),
                Participant::new(2)
            ]
        );

        // optimistic_assemble always fails closed, even with empty pending and quorum verified.
        let err = fx
            .verifier
            .optimistic_assemble(&mut rng, subject, atts.clone(), &[], &Sequential)
            .unwrap_err();
        assert!(err.verified.is_empty());
        assert_eq!(err.invalid.len(), 3);

        let err = fx
            .verifier
            .optimistic_assemble(&mut rng, subject, [], atts.iter(), &Sequential)
            .unwrap_err();
        assert!(err.verified.is_empty());
        assert!(err.invalid.is_empty());
    }

    #[test]
    fn test_signed_finalize_all_inner_schemes_verify_and_fail_closed() {
        fn check_inner<I>(
            rng: &mut impl CryptoRng,
            schemes: Vec<Scheme<I::PublicKey, Signed<I>>>,
            verifier: Scheme<I::PublicKey, Signed<I>>,
        ) where
            I: CertificateScheme
                + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
            I::Certificate: 'static,
        {
            let proposal = sample_proposal();
            let parent_id = Id::new(Sha256Digest::from([3u8; 32]));
            let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
            let id = cand.id();

            // Sign and assemble a real finalization certificate from Q=3 participants.
            let votes: Vec<_> = schemes
                .iter()
                .take(3)
                .enumerate()
                .map(|(i, s)| {
                    let sig = s.finalizer().sign(&id).expect("signer produces signature");
                    assert!(signature_verifies(
                        &verifier,
                        Participant::from_usize(i),
                        &id,
                        &sig
                    ));
                    (Participant::from_usize(i), sig)
                })
                .collect();
            assert!(verifier.finalizer().sign(&id).is_none());

            let inner_cert = verifier
                .finalizer()
                .assemble(votes.clone().into_iter())
                .expect("quorum assembles");

            // Assembling from all n > Q valid signatures also succeeds and verifies.
            let mut all_votes = votes;
            let extra_idx = 3usize;
            all_votes.push((
                Participant::from_usize(extra_idx),
                schemes[extra_idx]
                    .finalizer()
                    .sign(&id)
                    .expect("extra signer signs"),
            ));
            let over_q_inner = verifier
                .finalizer()
                .assemble(all_votes.into_iter())
                .expect("more than Q signatures assemble");
            let over_q_cert = Certificate::finalization(parent_id, over_q_inner);
            assert!(verifier.verify_certificate(
                rng,
                Subject::Finalize {
                    proposal: &proposal
                },
                &over_q_cert,
                &Sequential,
            ));
            let cert = Certificate::finalization(parent_id, inner_cert.clone());
            let fin = Finalization::<Scheme<I::PublicKey, Signed<I>>, Sha256Digest> {
                proposal: proposal.clone(),
                certificate: cert.clone(),
            };

            // A proposal at view 0, at the last view, or with a parent at or above its view never
            // verifies, even with a quorum of valid signatures over its candidate id.
            for (view, parent) in [(0, 0), (u64::MAX, 4), (5, 5), (5, 6)] {
                let bad = Proposal::new(
                    Round::new(proposal.epoch(), View::new(view)),
                    View::new(parent),
                    proposal.payload,
                );
                let bad_id = Candidate::new(bad.round, bad.parent, parent_id, bad.payload).id();
                let signatures = schemes.iter().take(3).enumerate().map(|(i, s)| {
                    (
                        Participant::from_usize(i),
                        s.finalizer().sign(&bad_id).expect("signer signs"),
                    )
                });
                let bad_cert = Certificate::finalization(
                    parent_id,
                    verifier
                        .finalizer()
                        .assemble(signatures)
                        .expect("quorum assembles"),
                );
                assert!(!verifier.verify_certificate(
                    rng,
                    Subject::Finalize { proposal: &bad },
                    &bad_cert,
                    &Sequential,
                ));
            }

            // Finalization verifies through Finalization::verify and Scoped.
            assert!(fin.verify(rng, &verifier, &Sequential));
            let scoped = Scoped::verifier(Arc::new(verifier.clone()));
            assert!(fin.verify(rng, &scoped, &Sequential));
            assert!(verifier.verify_certificates(
                rng,
                non_empty![(
                    Subject::Finalize {
                        proposal: &proposal
                    },
                    &cert
                )],
                &Sequential,
            ));

            // Codec round-trip respects max_certificate_size and codec config.
            let encoded = cert.encode();
            let n = u32::try_from(verifier.participants().len()).unwrap();
            assert!(encoded.len() <= Scheme::<I::PublicKey, Signed<I>>::max_certificate_size(n));
            let decoded = Certificate::<I::Certificate>::decode_cfg(
                encoded,
                &verifier.certificate_codec_config(),
            )
            .expect("signed certificate decodes");
            assert_eq!(decoded, cert);

            // Wrong parent_id fails verification.
            let bad_parent =
                Certificate::finalization(Id::new(Sha256Digest::from([99u8; 32])), inner_cert);
            assert!(!verifier.verify_certificate(
                rng,
                Subject::Finalize {
                    proposal: &proposal
                },
                &bad_parent,
                &Sequential,
            ));

            // Different proposal and different epoch both fail verification.
            let other_proposal = Proposal::new(
                proposal.round,
                proposal.parent,
                Sha256Digest::from([8u8; 32]),
            );
            assert!(!verifier.verify_certificate(
                rng,
                Subject::Finalize {
                    proposal: &other_proposal,
                },
                &cert,
                &Sequential,
            ));
            let other_epoch_proposal = Proposal::new(
                Round::new(Epoch::new(99), proposal.view()),
                proposal.parent,
                proposal.payload,
            );
            assert!(!verifier.verify_certificate(
                rng,
                Subject::Finalize {
                    proposal: &other_epoch_proposal,
                },
                &cert,
                &Sequential,
            ));

            // Non-Finalize subjects fail closed even with a real Finalization certificate.
            assert!(!verifier.verify_certificate(
                rng,
                Subject::Notarize {
                    proposal: &proposal
                },
                &cert,
                &Sequential,
            ));
            assert!(!verifier.verify_certificate(
                rng,
                Subject::Nullify::<Sha256Digest> {
                    round: proposal.round,
                },
                &cert,
                &Sequential,
            ));

            // Local Receipt fails closed even on Subject::Finalize.
            let receipt = verifier
                .receipt([0, 1, 2].map(Participant::new))
                .expect("receipt builds");
            assert!(!verifier.verify_certificate(
                rng,
                Subject::Finalize {
                    proposal: &proposal
                },
                &receipt,
                &Sequential,
            ));
            assert!(!verifier.verify_certificates(
                rng,
                non_empty![
                    (
                        Subject::Finalize {
                            proposal: &proposal
                        },
                        &cert
                    ),
                    (
                        Subject::Finalize {
                            proposal: &proposal
                        },
                        &receipt
                    ),
                ],
                &Sequential,
            ));
        }

        let mut rng = test_rng();

        let fx_ed = signed_ed25519_fixture(&mut rng, TEST_NS, 4);
        check_inner(&mut rng, fx_ed.schemes, fx_ed.verifier);

        let fx_secp = secp256r1::fixture(&mut rng, TEST_NS, 4);
        check_inner(
            &mut rng,
            fx_secp.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_secp.verifier),
        );

        let fx_m_pk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, TEST_NS, 4);
        check_inner(
            &mut rng,
            fx_m_pk.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_m_pk.verifier),
        );

        let fx_m_sig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, TEST_NS, 4);
        check_inner(
            &mut rng,
            fx_m_sig.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_m_sig.verifier),
        );

        let fx_t_pk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, TEST_NS, 4);
        check_inner(
            &mut rng,
            fx_t_pk.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_t_pk.verifier),
        );

        let fx_t_sig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, TEST_NS, 4);
        check_inner(
            &mut rng,
            fx_t_sig.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_t_sig.verifier),
        );
    }

    #[test]
    fn test_certificate_only_verifier_all_inner_schemes() {
        fn check_light_client<I>(
            rng: &mut impl CryptoRng,
            signers: &[Scheme<I::PublicKey, Signed<I>>],
            cert_verifier: Scheme<I::PublicKey, Signed<I>>,
        ) where
            I: CertificateScheme
                + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
            I::Certificate: 'static,
        {
            assert!(cert_verifier.participants().is_empty());
            assert_eq!(cert_verifier.me(), None);
            // A receipt needs a committee: the empty request fails without a panic.
            assert!(matches!(
                cert_verifier.receipt([]),
                Err(AssemblyError::InsufficientAttestations(1, 0))
            ));

            let proposal = sample_proposal();
            let parent_id = Id::new(Sha256Digest::from([19u8; 32]));
            let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
            let id = cand.id();
            let votes = signers
                .iter()
                .take(3)
                .enumerate()
                .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()));
            let inner_cert = signers[0]
                .finalizer()
                .assemble(votes)
                .expect("quorum assembles");
            let cert = Certificate::finalization(parent_id, inner_cert.clone());
            let fin = Finalization::<Scheme<I::PublicKey, Signed<I>>, Sha256Digest> {
                proposal: proposal.clone(),
                certificate: cert.clone(),
            };

            // Light client verifies the finalization directly, via Scoped, and in a batch.
            assert!(fin.verify(rng, &cert_verifier, &Sequential));
            let scoped = Scoped::verifier(Arc::new(cert_verifier.clone()));
            assert!(fin.verify(rng, &scoped, &Sequential));
            assert!(cert_verifier.verify_certificates(
                rng,
                non_empty![(
                    Subject::Finalize {
                        proposal: &proposal
                    },
                    &cert
                )],
                &Sequential,
            ));

            // Codec decode of Certificate::Finalization succeeds with certificate_codec_config().
            let encoded = cert.encode();
            let decoded = Certificate::<I::Certificate>::decode_cfg(
                encoded,
                &cert_verifier.certificate_codec_config(),
            )
            .expect("light client decodes Finalization certificate");
            assert_eq!(decoded, cert);

            // Tampered parent_id, wrong epoch, and Receipt are rejected.
            let bad_parent =
                Certificate::finalization(Id::new(Sha256Digest::from([88u8; 32])), inner_cert);
            assert!(!cert_verifier.verify_certificate(
                rng,
                Subject::Finalize {
                    proposal: &proposal
                },
                &bad_parent,
                &Sequential,
            ));
            let wrong_epoch_prop = Proposal::new(
                Round::new(Epoch::new(99), proposal.view()),
                proposal.parent,
                proposal.payload,
            );
            assert!(!cert_verifier.verify_certificate(
                rng,
                Subject::Finalize {
                    proposal: &wrong_epoch_prop,
                },
                &cert,
                &Sequential,
            ));
            let receipt = signers[0]
                .receipt([0, 1, 2].map(Participant::new))
                .expect("receipt builds");
            assert!(!cert_verifier.verify_certificate(
                rng,
                Subject::Finalize {
                    proposal: &proposal
                },
                &receipt,
                &Sequential,
            ));
        }

        let mut rng = test_rng();

        let fx_ed = ed25519::fixture(&mut rng, TEST_NS, 4);
        let ed_signers: Vec<_> = fx_ed.schemes.into_iter().map(Scheme::signed).collect();
        check_light_client(
            &mut rng,
            &ed_signers,
            Scheme::certificate_verifier(fx_ed.verifier),
        );

        let fx_secp = secp256r1::fixture(&mut rng, TEST_NS, 4);
        let secp_signers: Vec<_> = fx_secp.schemes.into_iter().map(Scheme::signed).collect();
        check_light_client(
            &mut rng,
            &secp_signers,
            Scheme::certificate_verifier(fx_secp.verifier),
        );

        let fx_mpk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, TEST_NS, 4);
        let mpk_signers: Vec<_> = fx_mpk.schemes.into_iter().map(Scheme::signed).collect();
        check_light_client(
            &mut rng,
            &mpk_signers,
            Scheme::certificate_verifier(fx_mpk.verifier),
        );

        let fx_msig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, TEST_NS, 4);
        let msig_signers: Vec<_> = fx_msig.schemes.into_iter().map(Scheme::signed).collect();
        check_light_client(
            &mut rng,
            &msig_signers,
            Scheme::certificate_verifier(fx_msig.verifier),
        );

        // Threshold light clients use the identity-only certificate_verifier (no participant set).
        let fx_tpk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, TEST_NS, 4);
        let tpk_identity = *fx_tpk.verifier.identity();
        let tpk_signers: Vec<_> = fx_tpk.schemes.into_iter().map(Scheme::signed).collect();
        let tpk_light = bls12381_threshold::Scheme::<PublicKey, MinPk>::certificate_verifier(
            TEST_NS,
            tpk_identity,
        );
        check_light_client(
            &mut rng,
            &tpk_signers,
            Scheme::certificate_verifier(tpk_light),
        );

        let fx_tsig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, TEST_NS, 4);
        let tsig_identity = *fx_tsig.verifier.identity();
        let tsig_signers: Vec<_> = fx_tsig.schemes.into_iter().map(Scheme::signed).collect();
        let tsig_light = bls12381_threshold::Scheme::<PublicKey, MinSig>::certificate_verifier(
            TEST_NS,
            tsig_identity,
        );
        check_light_client(
            &mut rng,
            &tsig_signers,
            Scheme::certificate_verifier(tsig_light),
        );
    }

    #[test]
    fn test_certificate_and_signature_codec_bounds() {
        // Signature encodes to 0 bytes.
        let sig_bytes = Signature.encode();
        assert!(sig_bytes.is_empty());
        assert_eq!(Signature::decode(sig_bytes).unwrap(), Signature);

        // Pure Certificate round-trips without a tag byte and respects participant upper bound.
        let cert: Certificate = Certificate::new(8, [0, 3, 7].map(Participant::new)).unwrap();
        let encoded = cert.encode();
        assert!(encoded.len() <= Scheme::<PublicKey>::max_certificate_size(8));
        assert_eq!(
            Certificate::<Never>::decode_cfg(encoded.clone(), &(8, ())).unwrap(),
            cert
        );
        assert!(Certificate::<Never>::decode_cfg(encoded.clone(), &(10, ())).is_ok());
        assert!(Certificate::<Never>::decode_cfg(encoded, &(7, ())).is_err());

        // Empty signers bitmap is rejected on decode.
        let empty = Signers::new(4, []).unwrap().encode();
        assert!(Certificate::<Never>::decode_cfg(empty, &(4, ())).is_err());
    }

    #[test]
    fn test_finalize_namespace_separation_from_signed_engine_and_other_namespaces() {
        let mut rng = test_rng();
        let base_ns = b"app_ns";
        let other_ns = b"other_app_ns";

        assert_eq!(FINALIZE_NAMESPACE_SUFFIX, b"_UNSIGNED_FINALIZE_ID");

        // Generate one shared Ed25519 committee and key set.
        let associated =
            commonware_cryptography::ed25519::certificate::mocks::participants(&mut rng, 4);
        let participants = associated.keys().clone();
        let priv_keys: Vec<_> = participants
            .iter()
            .map(|pk| associated.get_value(pk).unwrap().clone())
            .collect();

        // Build unsigned signed-finalize schemes under base_ns and other_ns.
        let u_schemes_base: Vec<_> = priv_keys
            .iter()
            .map(|sk| {
                Scheme::signed(
                    ed25519::Scheme::signer(base_ns, participants.clone(), sk.clone()).unwrap(),
                )
            })
            .collect();
        let u_verifier_base =
            Scheme::signed(ed25519::Scheme::verifier(base_ns, participants.clone()));

        let u_schemes_other: Vec<_> = priv_keys
            .iter()
            .map(|sk| {
                Scheme::signed(
                    ed25519::Scheme::signer(other_ns, participants.clone(), sk.clone()).unwrap(),
                )
            })
            .collect();

        // Build signed-Simplex schemes with the SAME keys under base_ns and under
        // union(base_ns, FINALIZE_NAMESPACE_SUFFIX).
        let signed_ns_extended = union(base_ns, FINALIZE_NAMESPACE_SUFFIX);
        let s_verifier_base =
            crate::simplex::scheme::ed25519::Scheme::verifier(base_ns, participants.clone());
        let s_verifier_ext = crate::simplex::scheme::ed25519::Scheme::verifier(
            &signed_ns_extended,
            participants.clone(),
        );
        let s_schemes_base: Vec<_> = priv_keys
            .iter()
            .map(|sk| {
                crate::simplex::scheme::ed25519::Scheme::signer(
                    base_ns,
                    participants.clone(),
                    sk.clone(),
                )
                .unwrap()
            })
            .collect();

        let proposal = sample_proposal();
        let parent_id = Id::new(Sha256Digest::from([12u8; 32]));
        let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
        let id = cand.id();

        // 1. A signature made under another application namespace fails here (vote and cert).
        let other_votes: Vec<_> = (0..3usize)
            .map(|i| {
                let sig = u_schemes_other[i].finalizer().sign(&id).unwrap();
                assert!(!signature_verifies(
                    &u_verifier_base,
                    Participant::from_usize(i),
                    &id,
                    &sig
                ));
                (Participant::from_usize(i), sig)
            })
            .collect();
        let other_inner = u_schemes_other[0]
            .finalizer()
            .assemble(other_votes.into_iter())
            .unwrap();
        let other_cert = Certificate::finalization(parent_id, other_inner);
        assert!(!u_verifier_base.verify_certificate(
            &mut rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &other_cert,
            &Sequential,
        ));

        // 2. A raw signature made over the EXACT SAME 32-byte id under signed Simplex's finalize
        //    namespace (union(base_ns, b"_FINALIZE")) does NOT verify here.
        let signed_finalize_ns = crate::simplex::scheme::finalize_namespace(base_ns);
        let cross_raw_votes: Vec<_> = (0..3usize)
            .map(|i| {
                let sig = priv_keys[i].sign(&signed_finalize_ns, id.as_ref()).into();
                assert!(!signature_verifies(
                    &u_verifier_base,
                    Participant::from_usize(i),
                    &id,
                    &sig
                ));
                (Participant::from_usize(i), sig)
            })
            .collect();
        let cross_raw_inner = u_verifier_base
            .finalizer()
            .assemble(cross_raw_votes.into_iter())
            .unwrap();
        let cross_raw_cert = Certificate::finalization(parent_id, cross_raw_inner);
        assert!(!u_verifier_base.verify_certificate(
            &mut rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &cross_raw_cert,
            &Sequential,
        ));

        // 3. A signed-Simplex Finalize signature/certificate over the same proposal fails here,
        //    and an unsigned signed-finalize certificate fails under signed Simplex (under both
        //    base_ns and union(base_ns, FINALIZE_NAMESPACE_SUFFIX)).
        let s_atts: Vec<_> = s_schemes_base
            .iter()
            .take(3)
            .map(|s| {
                s.sign::<Sha256Digest>(Subject::Finalize {
                    proposal: &proposal,
                })
                .unwrap()
            })
            .collect();
        let s_votes_as_raw: Vec<_> = s_atts
            .iter()
            .map(|a| (a.signer, a.signature.clone()))
            .collect();
        for (signer, sig) in &s_votes_as_raw {
            assert!(!signature_verifies(&u_verifier_base, *signer, &id, sig));
        }
        let s_cert = s_verifier_base
            .assemble(non_empty![@s_atts], &Sequential)
            .unwrap();
        let wrapped_s_cert = Certificate::finalization(parent_id, s_cert);
        assert!(!u_verifier_base.verify_certificate(
            &mut rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &wrapped_s_cert,
            &Sequential,
        ));

        let u_votes: Vec<_> = (0..3usize)
            .map(|i| {
                (
                    Participant::from_usize(i),
                    u_schemes_base[i].finalizer().sign(&id).unwrap(),
                )
            })
            .collect();
        let u_inner = u_verifier_base
            .finalizer()
            .assemble(u_votes.into_iter())
            .unwrap();
        assert!(!s_verifier_base.verify_certificate(
            &mut rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &u_inner,
            &Sequential,
        ));
        assert!(!s_verifier_ext.verify_certificate(
            &mut rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &u_inner,
            &Sequential,
        ));
    }

    #[test]
    fn test_signed_optimistic_assemble_and_handover_check() {
        let mut rng = test_rng();
        let fx = ed25519::fixture(&mut rng, TEST_NS, 4);
        let verifier = Scheme::signed(fx.verifier);
        let schemes: Vec<_> = fx.schemes.into_iter().map(Scheme::signed).collect();
        let proposal = sample_proposal();
        let parent_id = Id::new(Sha256Digest::from([5u8; 32]));
        let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
        let id = cand.id();
        let signatures: Vec<_> = schemes
            .iter()
            .enumerate()
            .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()))
            .collect();
        let signatures: Vec<_> = signatures.iter().map(|(p, s)| (*p, s)).collect();

        // Three valid pending signatures assemble a certificate that a third party accepts.
        let inner = verifier
            .finalizer()
            .optimistic_assemble(&id, &signatures[..3], &[])
            .expect("valid quorum assembles");
        assert!(
            verifier
                .finalizer()
                .verify_handover_certificate(&id, &inner)
        );
        let cert = Certificate::finalization(parent_id, inner.clone());
        assert!(verifier.verify_certificate(
            &mut rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &cert,
            &Sequential,
        ));

        // A quorum of one pending and two verified signatures assembles.
        assert!(
            verifier
                .finalizer()
                .optimistic_assemble(&id, &signatures[2..3], &signatures[..2])
                .is_ok()
        );

        // A signature over another id and a deferred signature of arbitrary bytes each get a
        // verdict of invalid, and the call returns the valid signer as verified.
        let other = Id::new(Sha256Digest::from([6u8; 32]));
        let wrong = schemes[1].finalizer().sign(&other).unwrap();
        let mut garbage = Bytes::from(vec![
            0xFFu8;
            commonware_cryptography::ed25519::Signature::SIZE
        ]);
        let malformed = Lazy::deferred(&mut garbage, ());
        let pending = [
            signatures[0],
            (Participant::new(1), &wrong),
            (Participant::new(2), &malformed),
        ];
        let (verified, invalid) = verifier
            .finalizer()
            .optimistic_assemble(&id, &pending, &[])
            .expect_err("invalid signatures cannot assemble");
        assert_eq!(verified, vec![Participant::new(0)]);
        assert_eq!(invalid, vec![Participant::new(1), Participant::new(2)]);

        // A certificate over another candidate fails the hand-over check.
        assert!(
            !verifier
                .finalizer()
                .verify_handover_certificate(&other, &inner)
        );

        // Through the secp256r1 adapter, a fixed-width signature with zero scalars fails to
        // decode. It gets an invalid verdict, and the two valid signatures verify.
        let fx = secp256r1::fixture(&mut rng, TEST_NS, 4);
        let verifier = Scheme::signed(fx.verifier);
        let secp: Vec<_> = fx.schemes.into_iter().map(Scheme::signed).collect();
        let valid: Vec<_> = secp[..2]
            .iter()
            .map(|s| s.finalizer().sign(&id).unwrap())
            .collect();
        let zero = Lazy::deferred(
            &mut Bytes::from(vec![
                0u8;
                <secp256r1::Scheme<PublicKey> as CertificateScheme>::Signature::SIZE
            ]),
            (),
        );
        assert!(zero.get().is_none());
        let pending = [
            (Participant::new(0), &valid[0]),
            (Participant::new(1), &valid[1]),
            (Participant::new(2), &zero),
        ];
        let (verified, invalid) = verifier
            .finalizer()
            .optimistic_assemble(&id, &pending, &[])
            .expect_err("an undecodable signature cannot assemble");
        assert_eq!(verified, vec![Participant::new(0), Participant::new(1)]);
        assert_eq!(invalid, vec![Participant::new(2)]);
    }

    #[test]
    fn test_signed_checks_seed_their_generators_from_the_statement() {
        let fx = ed25519::fixture(&mut test_rng(), TEST_NS, 4);
        let finalizer = Signed::new(counted::Counted(fx.schemes[0].clone()));
        let proposal = sample_proposal();
        let parent_id = Id::new(Sha256Digest::from([5u8; 32]));
        let id = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload).id();
        let other = Id::new(Sha256Digest::from([6u8; 32]));
        let wire = |bytes: Vec<u8>| Lazy::<counted::Sig>::deferred(&mut Bytes::from(bytes), ());
        let sign = |i: usize| {
            let attestation = fx.schemes[i]
                .sign::<Sha256Digest>(FinalizeSubject { id: &id })
                .unwrap();
            wire(attestation.signature.encode().to_vec())
        };
        let (s0, s1, s2, s3) = (sign(0), sign(1), sign(2), sign(3));
        let mut flipped = s1.encode().to_vec();
        flipped[0] ^= 1;
        let s1_flipped = wire(flipped);
        let p = Participant::new;
        let attempt = |pending: &[(Participant, &Lazy<counted::Sig>)],
                       verified: &[(Participant, &Lazy<counted::Sig>)],
                       id: &Id| {
            let _ = finalizer.optimistic_assemble(id, pending, verified);
            counted::last_draw()
        };

        // A quorum attempt draws the same bytes for the same statement and other bytes when a
        // signature byte, the partition into pending and verified, or the id changes.
        let base = attempt(&[(p(0), &s0), (p(1), &s1)], &[], &id);
        assert_eq!(attempt(&[(p(0), &s0), (p(1), &s1)], &[], &id), base);
        assert_ne!(attempt(&[(p(0), &s0), (p(1), &s1_flipped)], &[], &id), base);
        assert_ne!(attempt(&[(p(0), &s0)], &[(p(1), &s1)], &id), base);
        assert_ne!(attempt(&[(p(0), &s0), (p(1), &s1)], &[], &other), base);

        // The hand-over check and the floor check of one certificate draw other bytes.
        let cert = finalizer
            .assemble([(p(0), s0), (p(1), s1.clone()), (p(2), s2.clone())].into_iter())
            .expect("quorum assembles");
        assert!(finalizer.verify_handover_certificate(&id, &cert));
        let handover = counted::last_draw();
        assert!(finalizer.verify_handover_certificate(&id, &cert));
        assert_eq!(counted::last_draw(), handover);

        // The hand-over check draws other bytes for another id and for another certificate.
        let _ = finalizer.verify_handover_certificate(&other, &cert);
        assert_ne!(counted::last_draw(), handover);
        let second = finalizer
            .assemble([(p(1), s1), (p(2), s2), (p(3), s3)].into_iter())
            .expect("quorum assembles");
        assert!(finalizer.verify_handover_certificate(&id, &second));
        assert_ne!(counted::last_draw(), handover);
        let floor = Finalization::<Scheme<PublicKey, Signed<counted::Counted>>, Sha256Digest> {
            proposal: proposal.clone(),
            certificate: Certificate::finalization(parent_id, cert),
        };
        let _ = finalizer.resolve_floor_anchor::<PublicKey, Sha256Digest>(proposal.epoch(), &floor);
        assert_ne!(counted::last_draw(), handover);
        assert_ne!(counted::last_draw(), base);
    }

    #[test]
    fn test_signed_retry_decodes_each_stored_signature_once() {
        let fx = ed25519::fixture(&mut test_rng(), TEST_NS, 4);
        let finalizer = Signed::new(counted::Counted(fx.schemes[0].clone()));
        let id = Id::new(Sha256Digest::from([1u8; 32]));
        let other = Id::new(Sha256Digest::from([2u8; 32]));
        // Each signature arrives as bytes and stays undecoded until a quorum attempt.
        let wire = |i: usize, id: &Id| {
            let attestation = fx.schemes[i]
                .sign::<Sha256Digest>(FinalizeSubject { id })
                .unwrap();
            let bytes = attestation.signature.encode().to_vec();
            Lazy::<counted::Sig>::deferred(&mut Bytes::from(bytes), ())
        };
        let (s0, s1, bad, s3) = (wire(0, &id), wire(1, &id), wire(2, &other), wire(3, &id));
        let p = Participant::new;
        let start = counted::decodes();

        // The first attempt decodes both pending signatures. One verifies, one does not.
        let verdicts = finalizer
            .optimistic_assemble(&id, &[(p(1), &s1), (p(2), &bad)], &[])
            .expect_err("two signatures cannot assemble");
        assert_eq!(verdicts, (vec![p(1)], vec![p(2)]));
        assert_eq!(counted::decodes() - start, 2);

        // The retry passes the stored verified signature again and decodes only the new ones.
        assert!(
            finalizer
                .optimistic_assemble(&id, &[(p(0), &s0), (p(3), &s3)], &[(p(1), &s1)])
                .is_ok()
        );
        assert_eq!(counted::decodes() - start, 4);
    }

    #[test]
    fn test_signed_attempt_seed_binds_the_complete_statement() {
        let id = Id::new(Sha256Digest::from([1u8; 32]));
        let other_id = Id::new(Sha256Digest::from([2u8; 32]));
        let p = Participant::new;
        let (s1, s2, s3, s4, s9) = (1u64, 2u64, 3u64, 4u64, 9u64);
        let seed = |domain: &[u8],
                    id: &Id,
                    pending: &[(Participant, &u64)],
                    verified: &[(Participant, &u64)]| {
            attempt_seed(domain, id, pending, verified)
        };
        let base = seed(
            ASSEMBLE_RNG_DOMAIN,
            &id,
            &[(p(1), &s1), (p(2), &s2)],
            &[(p(3), &s3), (p(4), &s4)],
        );

        // The order of each list does not matter.
        assert_eq!(
            base,
            seed(
                ASSEMBLE_RNG_DOMAIN,
                &id,
                &[(p(2), &s2), (p(1), &s1)],
                &[(p(3), &s3), (p(4), &s4)]
            )
        );
        assert_eq!(
            base,
            seed(
                ASSEMBLE_RNG_DOMAIN,
                &id,
                &[(p(1), &s1), (p(2), &s2)],
                &[(p(4), &s4), (p(3), &s3)]
            )
        );

        // The partition, a pending or verified signer, the bytes of a pending or verified
        // signature, the id and the domain each change it.
        let changed = [
            seed(
                ASSEMBLE_RNG_DOMAIN,
                &id,
                &[(p(1), &s1)],
                &[(p(2), &s2), (p(3), &s3), (p(4), &s4)],
            ),
            seed(
                ASSEMBLE_RNG_DOMAIN,
                &id,
                &[(p(1), &s1), (p(5), &s2)],
                &[(p(3), &s3), (p(4), &s4)],
            ),
            seed(
                ASSEMBLE_RNG_DOMAIN,
                &id,
                &[(p(1), &s1), (p(2), &s9)],
                &[(p(3), &s3), (p(4), &s4)],
            ),
            seed(
                ASSEMBLE_RNG_DOMAIN,
                &id,
                &[(p(1), &s1), (p(2), &s2)],
                &[(p(3), &s3), (p(5), &s4)],
            ),
            seed(
                ASSEMBLE_RNG_DOMAIN,
                &id,
                &[(p(1), &s1), (p(2), &s2)],
                &[(p(3), &s3), (p(4), &s9)],
            ),
            seed(
                ASSEMBLE_RNG_DOMAIN,
                &other_id,
                &[(p(1), &s1), (p(2), &s2)],
                &[(p(3), &s3), (p(4), &s4)],
            ),
            seed(
                VERIFY_HANDOVER_RNG_DOMAIN,
                &id,
                &[(p(1), &s1), (p(2), &s2)],
                &[(p(3), &s3), (p(4), &s4)],
            ),
        ];
        for other in changed {
            assert_ne!(base, other);
        }

        // The list lengths tell a pending signature from a verified one with the same bytes.
        assert_ne!(
            seed(ASSEMBLE_RNG_DOMAIN, &id, &[], &[(p(1), &s1)]),
            seed(ASSEMBLE_RNG_DOMAIN, &id, &[(p(1), &s1)], &[])
        );

        // The three operations use different domains.
        assert_ne!(ASSEMBLE_RNG_DOMAIN, VERIFY_HANDOVER_RNG_DOMAIN);
        assert_ne!(ASSEMBLE_RNG_DOMAIN, VERIFY_FLOOR_RNG_DOMAIN);
        assert_ne!(VERIFY_HANDOVER_RNG_DOMAIN, VERIFY_FLOOR_RNG_DOMAIN);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        type SignedEd25519Certificate =
            Certificate<commonware_cryptography::ed25519::certificate::Certificate>;

        commonware_conformance::conformance_tests! {
            CodecConformance<Signature>,
            CodecConformance<Certificate>,
            CodecConformance<SignedEd25519Certificate>,
        }
    }
}
