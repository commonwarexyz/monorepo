//! Certificate schemes and finalizers for signature-free Simplex.
//!
//! The consensus scheme type [`Scheme`] takes a finalizer `F`:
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
    Digest, PublicKey,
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
use core::{fmt::Debug, hash::Hash};
use rand::{SeedableRng, rngs::StdRng};
use rand_core::CryptoRng;
use std::collections::BTreeSet;

mod signed;
#[cfg(feature = "mocks")]
pub use signed::signed_ed25519_fixture;
pub use signed::{
    FinalizeNamespace, FinalizeSubject, Signed, bls12381_multisig, bls12381_threshold, ed25519,
    fn_dsa, ml_dsa, secp256r1,
};
#[cfg(test)]
pub(crate) use signed::{counted, drawing};

/// Uninhabited inner certificate type used by [`Unsigned`].
///
/// Makes [`Certificate::Finalization`] unrepresentable in the pure unsigned variant. Its decoder
/// always fails, so a pure decoder rejects a finalization certificate.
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
///   is uninhabited.
///
/// The encoding starts with a tag byte: `0` [`Self::Receipt`] (a signer bitmap), `1`
/// [`Self::Finalization`] (the parent id and the inner certificate).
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

    /// Returns an upper bound on the encoded size of a [`Certificate`] for at most
    /// `participants` participants and an inner certificate bounded by `inner_max_size`.
    pub(crate) fn max_encode_size_with_inner(participants: u32, inner_max_size: usize) -> usize {
        let receipt = BitMap::<1>::max_encode_size(u64::from(participants));
        u8::SIZE + receipt.max(Id::SIZE + inner_max_size)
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

    /// Writes the signer bitmap of this receipt without the certificate tag.
    pub(crate) fn write_bitmap(&self, writer: &mut impl BufMut) {
        self.signers().write(writer);
    }

    /// Returns the encoded size of the signer bitmap of this receipt without the certificate tag.
    pub(crate) fn bitmap_encode_size(&self) -> usize {
        self.signers().encode_size()
    }

    /// Reads a receipt written by [`Self::write_bitmap`]. Rejects an empty signer set.
    pub(crate) fn read_bitmap(
        reader: &mut impl Buf,
        max_participants: &usize,
    ) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(reader, max_participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid(
                "consensus::simplex::unsigned::scheme::Certificate",
                "certificate contains no signers",
            ));
        }
        Ok(Self::Receipt(signers))
    }

    /// Returns an upper bound on the encoded size of a receipt bitmap without the certificate tag
    /// for at most `participants` participants.
    pub(crate) fn max_bitmap_encode_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
    }

    /// Draws a receipt with at least one signer.
    #[cfg(feature = "arbitrary")]
    pub(crate) fn arbitrary_receipt(
        u: &mut arbitrary::Unstructured<'_>,
    ) -> arbitrary::Result<Self> {
        let participants = u.int_in_range(1u32..=10)?;
        let signer_count = u.int_in_range(1u32..=participants)?;
        let signers = (0..signer_count).map(Participant::new);
        Ok(Self::Receipt(
            Signers::new(participants, signers).expect("indices are unique and in range"),
        ))
    }
}

impl<C: Write> Write for Certificate<C> {
    fn write(&self, writer: &mut impl BufMut) {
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

impl<C: EncodeSize> EncodeSize for Certificate<C> {
    fn encode_size(&self) -> usize {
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

impl<C: Read> Read for Certificate<C> {
    type Cfg = (usize, C::Cfg);

    fn read_cfg(
        reader: &mut impl Buf,
        (max_participants, inner_cfg): &Self::Cfg,
    ) -> Result<Self, CodecError> {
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
    C: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        if !u.arbitrary::<bool>()? {
            let parent_id = Id::arbitrary(u)?;
            // The uninhabited inner type of the pure variant has no value, so the pure variant
            // draws a receipt instead.
            match C::arbitrary(u) {
                Ok(certificate) => {
                    return Ok(Self::Finalization {
                        parent_id,
                        certificate,
                    });
                }
                Err(arbitrary::Error::IncorrectFormat) => {}
                Err(err) => return Err(err),
            }
        }
        Certificate::<Never>::arbitrary_receipt(u).map(Certificate::<Never>::into_certificate)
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
/// [`Unsigned`] carries the zero-size [`Signature`].
/// [`Signed`] carries a [`Lazy`] inner signature: decoding reads exactly [`Self::SIZE`] bytes and
/// decodes the signature only when it is first used.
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

/// Variant of the engine: how `Finalize` votes are authenticated and how finalization
/// certificates are assembled and verified.
///
/// Sealed. [`Unsigned`] implements it with zero-size signatures and no certificates.
/// [`Signed`] implements it by delegating to an inner certificate scheme over [`FinalizeSubject`].
pub trait Finalizer: sealed::Sealed + Clone + Debug + Send + Sync + 'static {
    /// Signature carried by `Finalize` votes, statements, and own vote records.
    type WireSignature: FinalizeSignature;

    /// Inner cryptographic certificate carried inside [`Certificate::Finalization`].
    type Certificate: Clone + Debug + Eq + Hash + Send + Sync + Codec + 'static;

    /// Non-genesis starting floor anchor accepted by this variant.
    type FloorAnchor<P: PublicKey, D: Digest>: Clone + Debug + Eq;

    /// Generator of the randomized checks that one engine runs: the check of a configured floor
    /// certificate, each quorum attempt, and the check of each handed-over certificate.
    type Generator: Debug + Send + 'static;

    /// Transferability declared by [`Scheme`].
    const TRANSFER: Transfer;

    /// Seeds the generator of one engine from `rng`.
    fn generator<R: CryptoRng + ?Sized>(rng: &mut R) -> Self::Generator;

    /// Returns the signature field for an own `Finalize` vote on `id`, if available.
    fn sign(&self, id: &Id) -> Option<Self::WireSignature>;

    /// Assembles `(signer, signature)` pairs into an inner certificate.
    ///
    /// Every signature must already have verified for the same candidate id.
    fn assemble<I>(&self, signatures: I) -> Option<Self::Certificate>
    where
        I: Iterator<Item = (Participant, Self::WireSignature)> + Send;

    /// Attempts to assemble a certificate over `id` from unverified `pending` signatures and
    /// already verified `verified` signatures, with signers unique across both. Draws its coins
    /// from `generator`.
    ///
    /// The signatures are borrowed so that each one is decoded in place, once. `Ok`
    /// authenticates the certificate, not each pending signature. `Err` returns the signers of
    /// the pending signatures that verified and of those that did not.
    #[allow(clippy::type_complexity)]
    fn optimistic_assemble(
        &self,
        generator: &mut Self::Generator,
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

    /// Verifies an inner certificate over `id` that a peer handed over, with coins from
    /// `generator`.
    fn verify_handover_certificate(
        &self,
        generator: &mut Self::Generator,
        id: &Id,
        certificate: &Self::Certificate,
    ) -> bool;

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
    /// transferable [`Certificate`]. Verifies a certificate with coins from `generator`.
    ///
    /// # Panics
    ///
    /// Panics if the floor violates epoch, view ordering, or certificate verification invariants.
    fn resolve_floor_anchor<P: PublicKey, D: Digest>(
        &self,
        generator: &mut Self::Generator,
        epoch: Epoch,
        anchor: &Self::FloorAnchor<P, D>,
    ) -> (Candidate<D>, Option<Certificate<Self::Certificate>>);
}

/// Pure unsigned [`Finalizer`]: zero-size signatures, no certificates, `Transfer::Nothing`.
///
/// It runs no randomized check, so its generator is `()`: an engine draws nothing to seed it and
/// holds nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Unsigned;

impl sealed::Sealed for Unsigned {}

impl Finalizer for Unsigned {
    type WireSignature = Signature;
    type Certificate = Never;
    type FloorAnchor<P: PublicKey, D: Digest> = Candidate<D>;
    type Generator = ();

    const TRANSFER: Transfer = Transfer::Nothing;

    fn generator<R: CryptoRng + ?Sized>(_rng: &mut R) -> Self::Generator {}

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
        _generator: &mut Self::Generator,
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

    fn verify_handover_certificate(
        &self,
        _generator: &mut Self::Generator,
        _id: &Id,
        certificate: &Self::Certificate,
    ) -> bool {
        match *certificate {}
    }

    fn max_certificate_size(_participants: u32) -> usize {
        0
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {}

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {}

    fn resolve_floor_anchor<P: PublicKey, D: Digest>(
        &self,
        _generator: &mut Self::Generator,
        epoch: Epoch,
        candidate: &Self::FloorAnchor<P, D>,
    ) -> (Candidate<D>, Option<Certificate<Self::Certificate>>) {
        validate_floor_candidate(epoch, candidate);
        (candidate.clone(), None)
    }
}

/// Consensus scheme for [`crate::simplex::unsigned`], parameterized by [`Finalizer`].
///
/// With `F = Unsigned` (the default), verification rejects every attestation and certificate
/// because another peer cannot authenticate it.
/// With `F = Signed<I>`, [`Verifier::verify_certificate`] and [`Verifier::verify_certificates`]
/// verify [`Certificate::Finalization`] values over [`Subject::Finalize`] by rebuilding the
/// candidate from the public proposal and `parent_id`, and reject everything else.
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

impl<P: PublicKey, F: Finalizer> Scheme<P, F> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::types::{Proposal, Subject},
        types::{Epoch, Round, View},
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Signer as _,
        bls12381::primitives::variant::{MinPk, MinSig},
        certificate::Scoped,
        ed25519::{PrivateKey, PublicKey},
        sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_fn_dsa::FnDsa512;
    use commonware_cryptography_ml_dsa::MlDsa65;
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::{TryCollect as _, non_empty, ordered::BiMap, test_rng};
    use std::sync::Arc;

    mod signed;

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
    fn test_certificate_and_signature_codec_bounds() {
        // Signature encodes to 0 bytes.
        let sig_bytes = Signature.encode();
        assert!(sig_bytes.is_empty());
        assert_eq!(Signature::decode(sig_bytes).unwrap(), Signature);

        // A pure Certificate starts with its tag byte, round-trips, and respects the participant
        // upper bound. Fails if the pure layout drops the tag.
        let cert: Certificate = Certificate::new(8, [0, 3, 7].map(Participant::new)).unwrap();
        let encoded = cert.encode();
        assert_eq!(encoded[0], 0);
        assert_eq!(&encoded[1..], &cert.signers().encode()[..]);
        assert!(encoded.len() <= Scheme::<PublicKey>::max_certificate_size(8));
        // A finalization tag does not decode in the pure variant.
        let mut finalization = vec![1u8];
        finalization.extend_from_slice(&[7u8; 32]);
        finalization.extend_from_slice(&encoded[1..]);
        assert!(Certificate::<Never>::decode_cfg(Bytes::from(finalization), &(8, ())).is_err());
        assert_eq!(
            Certificate::<Never>::decode_cfg(encoded.clone(), &(8, ())).unwrap(),
            cert
        );
        assert!(Certificate::<Never>::decode_cfg(encoded.clone(), &(10, ())).is_ok());
        assert!(Certificate::<Never>::decode_cfg(encoded, &(7, ())).is_err());

        // Empty signers bitmap is rejected on decode.
        let mut empty = vec![0u8];
        empty.extend_from_slice(&Signers::new(4, []).unwrap().encode());
        assert!(Certificate::<Never>::decode_cfg(Bytes::from(empty), &(4, ())).is_err());

        // A finalization over an inhabited inner certificate encodes its tag, its parent id and its
        // inner certificate, and decodes to the same value. Fails if the reader rejects tag 1, or
        // if the writer or the reader takes the two fields in the other order.
        let finalization = Certificate::finalization(Id::new(Sha256Digest::from([7u8; 32])), 9u8);
        let mut bytes = vec![1u8];
        bytes.extend_from_slice(&[7u8; 32]);
        bytes.push(9);
        assert_eq!(finalization.encode().to_vec(), bytes);
        assert_eq!(
            Certificate::<u8>::decode_cfg(Bytes::from(bytes), &(4, ())).unwrap(),
            finalization
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        /// Certificate over an inhabited inner certificate. The entry covers tag 0 (receipts) and
        /// tag 1 (finalizations).
        type Ed25519FinalizationCertificate =
            Certificate<commonware_cryptography::ed25519::certificate::Certificate>;

        commonware_conformance::conformance_tests! {
            CodecConformance<Signature>,
            CodecConformance<Certificate>,
            CodecConformance<Ed25519FinalizationCertificate>,
        }
    }
}
