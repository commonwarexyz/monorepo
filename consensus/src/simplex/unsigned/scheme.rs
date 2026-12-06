//! Unsigned certificate scheme for signature-free Simplex.
//!
//! Votes in the unsigned engine are authenticated solely by the peer connection they arrive on,
//! never by cryptographic signatures. This scheme lets the engine emit standard
//! [`crate::simplex::types::Activity`] values (and interoperate with Marshal, electors, and
//! reporters) while failing closed on every cryptographic verification call.

use crate::simplex::{
    scheme::{Scheme as SimplexScheme, Transfer},
    types::Subject,
};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error as CodecError, FixedSize, Read, Write};
use commonware_cryptography::{
    Digest, PublicKey,
    certificate::{
        AssemblyError, Attestation, Membership, Scheme as CertificateScheme, Signers, Verification,
        Verifier,
    },
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1, Participant,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
};
use rand_core::CryptoRng;
use std::collections::BTreeSet;

/// Zero-size signature placeholder used by [`Scheme`].
///
/// Unsigned votes carry no signature bytes on the wire. An [`Attestation`] over this scheme
/// encodes only the [`Participant`] index.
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

/// Non-transferable local quorum receipt recording which participants were counted.
///
/// A `Certificate` holds only a [`Signers`] bitmap. It cannot convince a third party that did not
/// directly receive the votes over authenticated peer connections.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate {
    /// Bitmap of participant indices that were counted locally.
    signers: Signers,
}

impl Certificate {
    /// Builds a certificate from a participant count and distinct in-range signers.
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
        Ok(Self { signers })
    }

    /// Wraps a non-empty [`Signers`] bitmap as a certificate.
    pub fn from_signers(signers: Signers) -> Option<Self> {
        (signers.count() > 0).then_some(Self { signers })
    }

    /// Returns the non-empty bitmap of locally counted participant indices.
    pub const fn signers(&self) -> &Signers {
        &self.signers
    }

    /// Returns an upper bound on the encoded size of a certificate for at most `participants`
    /// participants.
    pub fn max_encode_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
    }
}

impl Write for Certificate {
    fn write(&self, writer: &mut impl BufMut) {
        self.signers.write(writer);
    }
}

impl EncodeSize for Certificate {
    fn encode_size(&self) -> usize {
        self.signers.encode_size()
    }
}

impl Read for Certificate {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(reader, max_participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid(
                "consensus::simplex::unsigned::scheme::Certificate",
                "certificate contains no signers",
            ));
        }
        Ok(Self { signers })
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for Certificate {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let participants = u.int_in_range(1u32..=10)?;
        let signer_count = u.int_in_range(1u32..=participants)?;
        let signers = (0..signer_count).map(Participant::new);
        Ok(Self {
            signers: Signers::new(participants, signers).expect("indices are unique and in range"),
        })
    }
}

/// Unsigned certificate scheme for [`crate::simplex::unsigned`].
///
/// Every verification method fails closed (`false` or `Err`) because unsigned attestations and
/// certificates are never transferable across peers.
#[derive(Clone, Debug)]
pub struct Scheme<P: PublicKey> {
    participants: Set<P>,
    me: Option<Membership>,
}

impl<P: PublicKey> Scheme<P> {
    /// Creates a participating signer instance for `public_key` if it is in `participants`.
    pub fn signer(participants: Set<P>, public_key: &P) -> Option<Self> {
        let index = participants.index(public_key)?;
        Some(Self {
            participants,
            me: Some(Membership::Signer(index)),
        })
    }

    /// Creates a committee member instance that knows its index but does not emit votes.
    pub fn member(participants: Set<P>, public_key: &P) -> Option<Self> {
        let index = participants.index(public_key)?;
        Some(Self {
            participants,
            me: Some(Membership::Member(index)),
        })
    }

    /// Creates an observer instance with no participant identity.
    pub const fn verifier(participants: Set<P>) -> Self {
        Self {
            participants,
            me: None,
        }
    }

    /// Builds a certificate directly from distinct in-range participant indices meeting quorum.
    pub fn certificate(
        &self,
        signers: impl IntoIterator<Item = Participant>,
    ) -> Result<Certificate, AssemblyError> {
        let signers = Signers::try_from((&self.participants, signers))?;
        let required = self.participants.quorum::<N3f1>();
        let found = u32::try_from(signers.count()).expect("signer count exceeds u32::MAX");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }
        Ok(Certificate { signers })
    }
}

impl<P: PublicKey> Verifier for Scheme<P> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = P;
    type Certificate = Certificate;

    fn verify_certificate<R, D>(
        &self,
        _rng: &mut R,
        _subject: Self::Subject<'_, D>,
        _certificate: &Self::Certificate,
        _strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        false
    }

    fn verify_certificates<'a, R, D, I>(
        &self,
        _rng: &mut R,
        _certificates: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
        I: Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
    {
        false
    }

    fn is_batchable() -> bool {
        false
    }

    fn max_certificate_size(participants: u32) -> usize {
        Certificate::max_encode_size(participants)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.participants.len()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        u32::MAX as usize
    }
}

impl<P: PublicKey> CertificateScheme for Scheme<P> {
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
        // Always fail closed: unsigned attestations cannot be cryptographically authenticated.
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

        let signers = Signers::try_from((&self.participants, signers))?;
        let required = self.participants.quorum::<N3f1>();
        let found = u32::try_from(signers.count()).expect("signer count exceeds u32::MAX");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }

        Ok(Certificate { signers })
    }

    fn is_attributable() -> bool {
        false
    }
}

impl<D: Digest, P: PublicKey> SimplexScheme<D> for Scheme<P> {
    const TRANSFER: Transfer = Transfer::Nothing;
}

/// Generates a test fixture with Ed25519 identities and unsigned [`Scheme`] instances.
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
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Signer as _,
        certificate::Scoped,
        ed25519::{PrivateKey, PublicKey},
        sha256::Digest as Sha256Digest,
    };
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};
    use std::sync::Arc;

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

        // Certificate round-trips and respects participant upper bound.
        let cert = Certificate::new(8, [0, 3, 7].map(Participant::new)).unwrap();
        let encoded = cert.encode();
        assert!(encoded.len() <= Scheme::<PublicKey>::max_certificate_size(8));
        assert_eq!(Certificate::decode_cfg(encoded.clone(), &8).unwrap(), cert);
        assert!(Certificate::decode_cfg(encoded.clone(), &10).is_ok());
        assert!(Certificate::decode_cfg(encoded, &7).is_err());

        // Empty signers bitmap is rejected on decode.
        let empty = Signers::new(4, []).unwrap().encode();
        assert!(Certificate::decode_cfg(empty, &4).is_err());
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Signature>,
            CodecConformance<Certificate>,
        }
    }
}
