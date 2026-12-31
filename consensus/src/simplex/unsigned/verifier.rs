//! Certificate verification for signature-free Simplex.
//!
//! [`Unsigned`] records the participants a node counted in a local bitmap. No other node can
//! verify it. [`Signed`] signs only `Finalize` votes. A quorum of signatures over the same
//! candidate [`Id`] proves finality to other nodes. Each verifier rebuilds the candidate from
//! the public proposal and the parent ID in the proof.

use crate::{
    Epochable as _, Viewable as _,
    simplex::{
        scheme::{CertificateVerifier, Transfer},
        types::{Finalization, Subject},
        unsigned::types::{Candidate, Id},
    },
    types::Epoch,
};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Codec, Encode, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read, ReadExt,
    ReadSize, Write, types::lazy::Lazy,
};
use commonware_cryptography::{
    Digest, PublicKey,
    certificate::{
        AssemblyError, Attestation, Membership, Namespace as CertificateNamespace, Roster, Signer,
        Signers, Subject as CertificateSubject, UnboundedCodec, Verifier as CryptoVerifier,
    },
    sha256::Digest as Sha256Digest,
};
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::{
    Array, N3f1, Participant,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
    union,
};
use core::{fmt::Debug, hash::Hash};
use rand::{SeedableRng, rngs::StdRng};
use rand_core::CryptoRng;

mod signed;
#[cfg(test)]
use commonware_cryptography::certificate::{Attester, Verification};
#[cfg(feature = "mocks")]
pub use signed::signed_ed25519_fixture;
pub use signed::{
    FinalizationVerifier, FinalizeNamespace, FinalizeSubject, Signed, bls12381_multisig,
    bls12381_threshold, ed25519, fn_dsa, ml_dsa, secp256r1,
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
            "consensus::simplex::unsigned::verifier::Never",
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

/// Empty signature field of an unsigned `Finalize` vote.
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

/// A local receipt or a transferable finalization proof.
///
/// A receipt encodes as its non-empty signer bitmap. A proof starts with a zero-length bitmap,
/// followed by the parent ID and the inner certificate. [`Never`] rules out proofs in pure mode.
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
        receipt.max((u64::SIZE + Id::SIZE).saturating_add(inner_max_size))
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
    #[cfg(any(not(target_arch = "wasm32"), test, feature = "arbitrary"))]
    pub(crate) fn into_certificate<C>(self) -> Certificate<C> {
        match self {
            Self::Receipt(signers) => Certificate::Receipt(signers),
            Self::Finalization { certificate, .. } => match certificate {},
        }
    }

    /// Reads a bare receipt bitmap and rejects an empty signer set.
    pub(crate) fn read_bitmap(
        reader: &mut impl Buf,
        max_participants: &usize,
    ) -> Result<Self, CodecError> {
        Self::read_cfg(reader, &(*max_participants, ()))
    }

    /// Returns an upper bound on the encoded size of a receipt bitmap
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
            Self::Receipt(signers) => signers.write(writer),
            Self::Finalization {
                parent_id,
                certificate,
            } => {
                BitMap::<1>::new().write(writer);
                parent_id.write(writer);
                certificate.write(writer);
            }
        }
    }
}

impl<C: EncodeSize> EncodeSize for Certificate<C> {
    fn encode_size(&self) -> usize {
        match self {
            Self::Receipt(signers) => signers.encode_size(),
            Self::Finalization {
                parent_id,
                certificate,
            } => u64::SIZE + parent_id.encode_size() + certificate.encode_size(),
        }
    }
}

impl<C: Read> Read for Certificate<C> {
    type Cfg = (usize, C::Cfg);

    fn read_cfg(
        reader: &mut impl Buf,
        (max_participants, inner_cfg): &Self::Cfg,
    ) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(reader, max_participants)?;
        if signers.len() == 0 {
            return Ok(Self::Finalization {
                parent_id: Id::read(reader)?,
                certificate: C::read_cfg(reader, inner_cfg)?,
            });
        }
        if signers.count() == 0 {
            return Err(CodecError::Invalid(
                "consensus::simplex::unsigned::verifier::Certificate",
                "certificate contains no signers",
            ));
        }
        Ok(Self::Receipt(signers))
    }
}

#[cfg(feature = "arbitrary")]
impl<C> arbitrary::Arbitrary<'_> for Certificate<C>
where
    C: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        // `Never` rejects the draw without consuming input. Pure receipts draw only the bitmap.
        match C::arbitrary(u) {
            Ok(certificate) if u.arbitrary::<bool>()? => {
                Ok(Self::finalization(Id::arbitrary(u)?, certificate))
            }
            Ok(_) | Err(arbitrary::Error::IncorrectFormat) => {
                Certificate::<Never>::arbitrary_receipt(u).map(Certificate::into_certificate)
            }
            Err(err) => Err(err),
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
/// [`Unsigned`] carries the zero-size [`Signature`].
/// [`Signed`] decodes a [`Lazy`] inner signature on first use.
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
    /// Maximum encoded size in bytes.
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

/// Authenticates `Finalize` votes and assembles and verifies finalization certificates.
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

    /// One generator per engine supplies randomness for all quorum and certificate checks.
    type Generator: Debug + Send + 'static;

    /// Transferability declared by [`Verifier`].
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

    /// Attempts to assemble a certificate over `id`. Signers must be unique across both inputs.
    /// Each signature in `verified` must be valid for this ID and committee.
    ///
    /// A successful check authenticates the certificate. Individual pending signatures can
    /// still be invalid. On failure the two vectors list the valid and invalid pending signers.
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

    /// Verifies inner certificates in order and returns one result per item.
    fn verify_certificates<R: CryptoRng>(
        &self,
        rng: &mut R,
        certificates: &[(FinalizeSubject<'_>, &Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        certificates
            .iter()
            .map(|(subject, certificate)| {
                self.verify_certificate(rng, subject.id, certificate, strategy)
            })
            .collect()
    }

    /// Verifies a certificate over `id` received from a peer.
    fn verify_handover_certificate(
        &self,
        generator: &mut Self::Generator,
        id: &Id,
        certificate: &Self::Certificate,
    ) -> bool;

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

/// Pure [`Finalizer`]. No vote carries a signature and no certificate transfers.
/// This mode needs no random generator.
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

/// Holds the participant roster and the finalizer for one committee.
///
/// [`Verifier::signed`] takes its roster and local membership from the inner signer.
/// Use [`FinalizationVerifier`] to verify proofs with a group key alone.
#[derive(Clone, Debug)]
pub struct Verifier<N: Array, F: Finalizer = Unsigned> {
    participants: Set<N>,
    me: Option<Membership>,
    finalizer: F,
}

impl<N: Array> Verifier<N> {
    /// Creates a voter for `name` if it is in `participants`.
    ///
    /// [`Membership::Signer`] marks a voter. The verifier holds no signing key.
    pub fn voter(participants: Set<N>, name: &N) -> Option<Self> {
        let index = participants.index(name)?;
        Some(Self {
            participants,
            finalizer: Unsigned,
            me: Some(Membership::Signer(index)),
        })
    }

    /// Creates a committee member instance that knows its index but does not emit votes.
    pub fn member(participants: Set<N>, name: &N) -> Option<Self> {
        let index = participants.index(name)?;
        Some(Self {
            participants,
            finalizer: Unsigned,
            me: Some(Membership::Member(index)),
        })
    }

    /// Creates an observer with no participant identity.
    pub const fn observer(participants: Set<N>) -> Self {
        Self {
            participants,
            finalizer: Unsigned,
            me: None,
        }
    }

    /// Builds a certificate from distinct in-range participant indices meeting quorum.
    pub fn certificate(
        &self,
        signers: impl IntoIterator<Item = Participant>,
    ) -> Result<Certificate, AssemblyError> {
        self.receipt_never(signers)
    }
}

impl<P: Array, F: Finalizer> Verifier<P, F> {
    /// Returns a reference to the configured [`Finalizer`].
    pub const fn finalizer(&self) -> &F {
        &self.finalizer
    }

    /// Builds a local receipt from distinct in-range participant indices meeting quorum.
    #[cfg(any(not(target_arch = "wasm32"), test))]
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

/// Sends only well-formed finalizations to the inner batch verifier. Each result occupies the
/// input position of its proof. Receipts and malformed proposals always fail.
fn verify_batch<D: Digest, C>(
    certificates: &[(Subject<'_, D>, &Certificate<C>)],
    verify: impl FnOnce(&[(FinalizeSubject<'_>, &C)]) -> Vec<bool>,
) -> Vec<bool> {
    let mut valid = vec![false; certificates.len()];
    let items: Vec<_> = certificates
        .iter()
        .enumerate()
        .filter_map(|(index, (subject, certificate))| {
            finalization_id(*subject, certificate).map(|(id, proof)| (index, id, proof))
        })
        .collect();
    if !items.is_empty() {
        let proofs: Vec<_> = items
            .iter()
            .map(|(_, id, proof)| (FinalizeSubject { id }, *proof))
            .collect();
        for ((index, _, _), result) in items.iter().zip(verify(&proofs)) {
            valid[*index] = result;
        }
    }
    valid
}

impl<P: Array, F: Finalizer> CryptoVerifier for Verifier<P, F> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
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

    fn verify_certificates<'a, R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        verify_batch(certificates, |items| {
            self.finalizer.verify_certificates(rng, items, strategy)
        })
    }

    fn max_certificate_size(participants: u32) -> usize {
        if !F::TRANSFER.finalizations() {
            return Certificate::<Never>::max_bitmap_encode_size(participants);
        }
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
}

impl<P: Array, F: Finalizer> UnboundedCodec for Verifier<P, F> {
    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        (u32::MAX as usize, F::certificate_codec_config_unbounded())
    }
}

impl<N: Array, F: Finalizer> Roster for Verifier<N, F> {
    type Name = N;

    fn me(&self) -> Option<Membership> {
        self.me
    }

    fn participants(&self) -> &Set<Self::Name> {
        &self.participants
    }
}

impl<D: Digest, N: Array, F: Finalizer> CertificateVerifier<D> for Verifier<N, F> {
    const TRANSFER: Transfer = F::TRANSFER;
}

/// Generates a test fixture with Ed25519 identities, a voter for each, and an observer.
#[cfg(feature = "mocks")]
pub fn fixture<R>(
    rng: &mut R,
    n: u32,
) -> commonware_cryptography::certificate::mocks::Fixture<
    Verifier<commonware_cryptography::ed25519::PublicKey>,
>
where
    R: CryptoRng,
{
    assert!(n > 0, "committee must be non-empty");

    let associated = commonware_cryptography::ed25519::certificate::mocks::participants(rng, n);
    let participants = associated.keys().clone();
    let (participants_vec, private_keys): (Vec<_>, Vec<_>) = associated.into_iter().unzip();
    let schemes = participants_vec
        .iter()
        .map(|pk| {
            Verifier::voter(participants.clone(), pk).expect("participant must be in committee")
        })
        .collect();
    let verifier = Verifier::observer(participants);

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
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Signer as _,
        certificate::Scoped,
        ed25519::{PrivateKey, PublicKey},
        sha256::Digest as Sha256Digest,
    };
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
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
    fn test_membership() {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, 4);

        // A voter knows its participant index.
        for (i, scheme) in fx.schemes.iter().enumerate() {
            assert_eq!(
                scheme.me(),
                Some(Membership::Signer(Participant::from_usize(i)))
            );
        }

        // An observer has no index. A member knows its index but does not vote.
        assert_eq!(fx.verifier.me(), None);
        let member = Verifier::member(fx.verifier.participants().clone(), &fx.participants[0])
            .expect("participant is in set");
        assert_eq!(member.me(), Some(Membership::Member(Participant::new(0))));

        // Non-participant returns None.
        let outsider = PrivateKey::random(&mut rng).public_key();
        assert!(Verifier::voter(fx.verifier.participants().clone(), &outsider).is_none());
        assert!(Verifier::member(fx.verifier.participants().clone(), &outsider).is_none());
    }

    #[test]
    fn test_certificate_quorum_duplicates_and_bounds() {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, 4); // Q = 3

        // Below quorum fails.
        let err = fx
            .verifier
            .certificate([0, 1].map(Participant::new))
            .unwrap_err();
        assert_eq!(err, AssemblyError::InsufficientAttestations(3, 2));

        // Duplicate signer fails.
        let err = fx
            .verifier
            .certificate([0, 0, 1].map(Participant::new))
            .unwrap_err();
        assert_eq!(err, AssemblyError::DuplicateSigner(Participant::new(0)));

        // Out-of-range signer fails.
        let err = fx
            .verifier
            .certificate([0, 1, 4].map(Participant::new))
            .unwrap_err();
        assert_eq!(err, AssemblyError::UnknownSigner(Participant::new(4)));

        // An empty committee returns an error before quorum calculation.
        assert_eq!(
            Verifier::<PublicKey>::observer(Set::default()).certificate([]),
            Err(AssemblyError::InsufficientAttestations(1, 0))
        );

        // Quorum of distinct in-range signers succeeds.
        let cert = fx
            .verifier
            .certificate([2, 0, 1].map(Participant::new))
            .expect("quorum assembles");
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
        let cert = fx
            .verifier
            .certificate([0, 1, 2].map(Participant::new))
            .unwrap();

        // Single and batch certificate verification always return false.
        assert!(
            !fx.verifier
                .verify_certificate(&mut rng, subject, &cert, &Sequential)
        );
        assert_eq!(
            fx.verifier
                .verify_certificates(&mut rng, &[(subject, &cert)], &Sequential),
            vec![false]
        );

        // Scoped wrapper also fails closed on verification.
        let scoped = Scoped::verifier(Arc::new(fx.verifier.clone()));
        assert!(!scoped.verify_certificate(&mut rng, subject, &cert, &Sequential));
    }

    #[test]
    fn test_certificate_codec_bounds() {
        let signature = Signature.encode();
        assert!(signature.is_empty());
        assert_eq!(Signature::decode(signature).unwrap(), Signature);

        // A certificate encodes as its signer bitmap, round-trips, and respects the participant
        // upper bound.
        let cert: Certificate = Certificate::new(8, [0, 3, 7].map(Participant::new)).unwrap();
        let encoded = cert.encode();
        assert_eq!(encoded, cert.signers().encode());
        assert!(encoded.len() <= Verifier::<PublicKey>::max_certificate_size(8));
        assert_eq!(
            Certificate::<Never>::decode_cfg(encoded.clone(), &(8, ())).unwrap(),
            cert
        );
        assert!(Certificate::<Never>::decode_cfg(encoded.clone(), &(10, ())).is_ok());
        assert!(Certificate::<Never>::decode_cfg(encoded, &(7, ())).is_err());

        // An empty signer set is rejected on construction and on decode.
        assert_eq!(
            Certificate::<Never>::new(4, []),
            Err(AssemblyError::InsufficientAttestations(1, 0))
        );
        let empty = Signers::new(4, []).unwrap().encode();
        assert!(Certificate::<Never>::decode_cfg(empty, &(4, ())).is_err());

        // Only a proof may start with a zero-length bitmap. A pure verifier rejects it.
        let proof = Certificate::finalization(Id::new(Sha256Digest::from([7; 32])), 9u8);
        let encoded = proof.encode();
        let mut expected = vec![0; u64::SIZE];
        expected.extend_from_slice(&[7; 32]);
        expected.push(9);
        assert_eq!(encoded.as_ref(), expected.as_slice());
        assert!(Certificate::<Never>::decode_cfg(encoded.clone(), &(4, ())).is_err());
        assert_eq!(
            Certificate::<u8>::decode_cfg(encoded, &(0, ())).unwrap(),
            proof
        );
        assert_eq!(
            Certificate::<u8>::max_encode_size_with_inner(4, usize::MAX),
            usize::MAX
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        type Ed25519FinalizationCertificate =
            Certificate<commonware_cryptography::ed25519::certificate::Certificate>;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate>,
            CodecConformance<Signature>,
            CodecConformance<Ed25519FinalizationCertificate>,
        }
    }
}
