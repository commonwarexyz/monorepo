//! Mock schemes whose certificates transfer less than [`Transfer::All`].
//!
//! [`Scheme`] fails closed on the generic certificate path, as a scheme does whose votes a third
//! party cannot authenticate: [`CertificateScheme::sign`] returns an attestation without a
//! signature, no attestation verifies, and [`CertificateScheme::assemble`] builds a
//! [`Certificate::Receipt`] that never verifies. Under [`Finalizations`],
//! [`Scheme::sign_finalization`] and [`Scheme::assemble_finalization`] build a
//! [`Certificate::Finalization`] that verifies through the Ed25519 scheme.

use crate::simplex::{
    scheme::{Scheme as SimplexScheme, Transfer, ed25519},
    types::{Proposal, Subject},
};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, Read, ReadExt, Write, types::lazy::Lazy,
};
use commonware_cryptography::{
    Digest,
    certificate::{
        AssemblyError, Attestation, Membership, Scheme as CertificateScheme, Signers, Verification,
        Verifier, mocks::Fixture,
    },
};
use commonware_parallel::Sequential;
use commonware_utils::{
    N3f1, Participant,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
};
use core::{fmt::Debug, marker::PhantomData};
use rand_core::CryptoRng;
use std::collections::BTreeSet;

/// Transferability that a [`Scheme`] declares.
pub trait Kind: Clone + Debug + Send + Sync + 'static {
    /// The declared transferability.
    const TRANSFER: Transfer;
}

/// No certificate transfers.
#[derive(Clone, Debug)]
pub struct Nothing;

impl Kind for Nothing {
    const TRANSFER: Transfer = Transfer::Nothing;
}

/// Finalization certificates transfer. Notarization and nullification certificates do not.
#[derive(Clone, Debug)]
pub struct Finalizations;

impl Kind for Finalizations {
    const TRANSFER: Transfer = Transfer::Finalizations;
}

/// Certificate of a [`Scheme`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Certificate {
    /// Signer bitmap built on the generic certificate path. It never verifies.
    Receipt(Signers),
    /// Ed25519 finalization certificate built by [`Scheme::assemble_finalization`].
    Finalization(<ed25519::Scheme as Verifier>::Certificate),
}

impl Write for Certificate {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Receipt(signers) => {
                0u8.write(writer);
                signers.write(writer);
            }
            Self::Finalization(certificate) => {
                1u8.write(writer);
                certificate.write(writer);
            }
        }
    }
}

impl EncodeSize for Certificate {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Receipt(signers) => signers.encode_size(),
            Self::Finalization(certificate) => certificate.encode_size(),
        }
    }
}

impl Read for Certificate {
    type Cfg = (
        usize,
        <<ed25519::Scheme as Verifier>::Certificate as Read>::Cfg,
    );

    fn read_cfg(
        reader: &mut impl Buf,
        (participants, inner): &Self::Cfg,
    ) -> Result<Self, CodecError> {
        match u8::read(reader)? {
            0 => {
                let signers = Signers::read_cfg(reader, participants)?;
                if signers.count() == 0 {
                    return Err(CodecError::Invalid(
                        "consensus::simplex::mocks::transfer::Certificate",
                        "receipt without signers",
                    ));
                }
                Ok(Self::Receipt(signers))
            }
            1 => Ok(Self::Finalization(Read::read_cfg(reader, inner)?)),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

/// Ed25519 scheme that declares the transferability of `K` and fails closed on everything that
/// does not transfer.
#[derive(Clone, Debug)]
pub struct Scheme<K: Kind> {
    inner: ed25519::Scheme,
    _kind: PhantomData<K>,
}

impl<K: Kind> Scheme<K> {
    /// Wraps an Ed25519 scheme.
    pub const fn new(inner: ed25519::Scheme) -> Self {
        Self {
            inner,
            _kind: PhantomData,
        }
    }
}

impl Scheme<Finalizations> {
    /// Signs the finalization of `proposal`, or returns `None` if this instance cannot sign.
    pub fn sign_finalization<D: Digest>(
        &self,
        proposal: &Proposal<D>,
    ) -> Option<Attestation<ed25519::Scheme>> {
        self.inner.sign::<D>(Subject::Finalize { proposal })
    }

    /// Assembles a finalization certificate from attestations of [`Self::sign_finalization`]
    /// over one proposal.
    pub fn assemble_finalization<I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<ed25519::Scheme>> + Send,
    {
        self.inner
            .assemble(attestations, &Sequential)
            .map(Certificate::Finalization)
    }
}

/// Returns a fixture of Ed25519 identities and [`Scheme`] instances of kind `K`.
pub fn fixture<K: Kind, R: CryptoRng>(rng: &mut R, namespace: &[u8], n: u32) -> Fixture<Scheme<K>> {
    let fx = ed25519::fixture(rng, namespace, n);
    Fixture {
        participants: fx.participants,
        private_keys: fx.private_keys,
        schemes: fx.schemes.into_iter().map(Scheme::new).collect(),
        verifier: Scheme::new(fx.verifier),
    }
}

impl<K: Kind> Verifier for Scheme<K> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = <ed25519::Scheme as Verifier>::PublicKey;
    type Certificate = Certificate;

    /// Verifies only a [`Certificate::Finalization`] over a finalize subject, and only if
    /// finalizations transfer under `K`.
    fn verify_certificate<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl commonware_parallel::Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        match (certificate, subject) {
            (Certificate::Finalization(certificate), Subject::Finalize { .. }) => {
                K::TRANSFER.finalizations()
                    && self
                        .inner
                        .verify_certificate(rng, subject, certificate, strategy)
            }
            _ => false,
        }
    }

    fn is_batchable() -> bool {
        false
    }

    fn max_certificate_size(participants: u32) -> usize {
        1 + BitMap::<1>::max_encode_size(u64::from(participants))
            .max(ed25519::Scheme::max_certificate_size(participants))
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        (
            self.inner.participants().len(),
            self.inner.certificate_codec_config(),
        )
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        (
            usize::MAX,
            ed25519::Scheme::certificate_codec_config_unbounded(),
        )
    }
}

impl<K: Kind> CertificateScheme for Scheme<K> {
    /// Attestations on the generic path carry no signature.
    type Signature = [u8; 0];

    fn me(&self) -> Option<Membership> {
        self.inner.me()
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        self.inner.participants()
    }

    fn sign<D: Digest>(&self, _subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let signer = self.me()?.signer()?;
        Some(Attestation {
            signer,
            signature: Lazy::new([]),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        _rng: &mut R,
        _subject: Self::Subject<'_, D>,
        _attestation: &Attestation<Self>,
        _strategy: &impl commonware_parallel::Strategy,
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
        _strategy: &impl commonware_parallel::Strategy,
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
        strategy: &impl commonware_parallel::Strategy,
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

    /// Builds a [`Certificate::Receipt`] from a quorum of distinct participants.
    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl commonware_parallel::Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let signers = Signers::try_from((
            self.participants(),
            attestations.into_iter().map(|a| a.signer),
        ))?;
        let required = self.participants().quorum::<N3f1>();
        let found = u32::try_from(signers.count()).expect("signer count exceeds u32::MAX");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }
        Ok(Certificate::Receipt(signers))
    }

    fn is_attributable() -> bool {
        false
    }
}

impl<D: Digest, K: Kind> SimplexScheme<D> for Scheme<K> {
    const TRANSFER: Transfer = K::TRANSFER;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Epoch, Round, View};
    use commonware_codec::{Decode as _, Encode as _};
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_utils::{non_empty, test_rng};

    const NAMESPACE: &[u8] = b"transfer_mock";

    fn sample_proposal(byte: u8) -> Proposal<Sha256Digest> {
        Proposal::new(
            Round::new(Epoch::new(1), View::new(2)),
            View::new(1),
            Sha256Digest::from([byte; 32]),
        )
    }

    /// Checks that `verifier` rejects every attestation and every certificate built on the
    /// generic path, singly, in a batch and by bisection, and that the certificates round-trip.
    fn assert_generic_path_fails_closed<K: Kind>(schemes: &[Scheme<K>], verifier: &Scheme<K>) {
        let mut rng = test_rng();
        let proposal = sample_proposal(3);
        for subject in [
            Subject::Notarize {
                proposal: &proposal,
            },
            Subject::Nullify {
                round: proposal.round,
            },
            Subject::Finalize {
                proposal: &proposal,
            },
        ] {
            let attestations: Vec<_> = schemes
                .iter()
                .take(3)
                .map(|s| s.sign::<Sha256Digest>(subject).unwrap())
                .collect();
            assert!(!verifier.verify_attestation(&mut rng, subject, &attestations[0], &Sequential));
            let verification =
                verifier.verify_attestations(&mut rng, subject, attestations.clone(), &Sequential);
            assert!(verification.verified.is_empty());
            assert_eq!(verification.invalid.len(), 3);
            assert!(
                verifier
                    .optimistic_assemble(&mut rng, subject, attestations.clone(), [], &Sequential)
                    .is_err()
            );
            let certificate = verifier
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();
            assert!(matches!(certificate, Certificate::Receipt(_)));
            assert!(!verifier.verify_certificate(&mut rng, subject, &certificate, &Sequential));
            assert!(!verifier.verify_certificates(
                &mut rng,
                non_empty![(subject, &certificate)],
                &Sequential
            ));
            assert_eq!(
                verifier.verify_certificates_bisect(
                    &mut rng,
                    &[(subject, &certificate)],
                    &Sequential
                ),
                vec![false]
            );
            let cfg = verifier.certificate_codec_config();
            assert_eq!(
                Certificate::decode_cfg(certificate.encode(), &cfg).unwrap(),
                certificate
            );
        }
    }

    /// Returns a finalization certificate of `schemes` over `proposal`.
    fn finalization(
        schemes: &[Scheme<Finalizations>],
        proposal: &Proposal<Sha256Digest>,
    ) -> Certificate {
        let attestations: Vec<_> = schemes
            .iter()
            .take(3)
            .map(|s| s.sign_finalization(proposal).unwrap())
            .collect();
        schemes[0]
            .assemble_finalization(non_empty![@attestations])
            .unwrap()
    }

    #[test]
    fn test_nothing_fails_closed() {
        let mut rng = test_rng();
        let fx = fixture::<Nothing, _>(&mut rng, NAMESPACE, 4);
        assert_generic_path_fails_closed(&fx.schemes, &fx.verifier);

        // A receipt without signers does not decode, as the receipts of the real schemes do not.
        let empty = Certificate::Receipt(Signers::new(4, []).unwrap());
        let cfg = fx.verifier.certificate_codec_config();
        assert!(Certificate::decode_cfg(empty.encode(), &cfg).is_err());

        // A finalization certificate that verifies under Finalizations does not verify here.
        let signers = fixture::<Finalizations, _>(&mut test_rng(), NAMESPACE, 4);
        let proposal = sample_proposal(3);
        let certificate = finalization(&signers.schemes, &proposal);
        let subject = Subject::Finalize {
            proposal: &proposal,
        };
        assert!(
            signers
                .verifier
                .verify_certificate(&mut rng, subject, &certificate, &Sequential)
        );
        let nothing = Scheme::<Nothing>::new(signers.verifier.inner);
        assert!(!nothing.verify_certificate(&mut rng, subject, &certificate, &Sequential));
    }

    #[test]
    fn test_finalizations_fails_closed_except_for_finalizations() {
        let mut rng = test_rng();
        let fx = fixture::<Finalizations, _>(&mut rng, NAMESPACE, 4);
        assert_generic_path_fails_closed(&fx.schemes, &fx.verifier);

        // A finalization certificate verifies for its finalize subject only, singly, in a batch
        // and by bisection, and round-trips.
        let proposal = sample_proposal(3);
        let other = sample_proposal(4);
        let certificate = finalization(&fx.schemes, &proposal);
        let finalize = Subject::Finalize {
            proposal: &proposal,
        };
        assert!(
            fx.verifier
                .verify_certificate(&mut rng, finalize, &certificate, &Sequential)
        );
        assert!(fx.verifier.verify_certificates(
            &mut rng,
            non_empty![(finalize, &certificate)],
            &Sequential
        ));
        assert_eq!(
            fx.verifier.verify_certificates_bisect(
                &mut rng,
                &[(finalize, &certificate)],
                &Sequential
            ),
            vec![true]
        );
        for subject in [
            Subject::Finalize { proposal: &other },
            Subject::Notarize {
                proposal: &proposal,
            },
            Subject::Nullify {
                round: proposal.round,
            },
        ] {
            assert!(
                !fx.verifier
                    .verify_certificate(&mut rng, subject, &certificate, &Sequential)
            );
        }
        let cfg = fx.verifier.certificate_codec_config();
        assert_eq!(
            Certificate::decode_cfg(certificate.encode(), &cfg).unwrap(),
            certificate
        );
    }
}
