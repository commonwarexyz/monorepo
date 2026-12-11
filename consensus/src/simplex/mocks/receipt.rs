//! Non-transferable mock scheme whose certificates are signer-bitmap receipts.
//!
//! [`Scheme`] fails closed, as a scheme does whose votes a third party cannot authenticate:
//! [`CertificateScheme::sign`] returns an attestation without a signature, no attestation
//! verifies, and [`CertificateScheme::assemble`] builds a signer bitmap that never verifies.

use crate::simplex::{
    scheme::{Scheme as SimplexScheme, ed25519},
    types::Subject,
};
use commonware_codec::{Read, types::lazy::Lazy};
use commonware_cryptography::{
    Digest,
    certificate::{
        AssemblyError, Attestation, Membership, Scheme as CertificateScheme, Signers, Verification,
        Verifier, mocks::Fixture,
    },
};
use commonware_utils::{
    N3f1,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
};
use rand_core::CryptoRng;

/// Non-transferable scheme over Ed25519 identities.
#[derive(Clone, Debug)]
pub struct Scheme {
    inner: ed25519::Scheme,
}

/// Returns a fixture of Ed25519 identities and [`Scheme`] instances.
pub fn fixture<R: CryptoRng>(rng: &mut R, namespace: &[u8], n: u32) -> Fixture<Scheme> {
    let fx = ed25519::fixture(rng, namespace, n);
    Fixture {
        participants: fx.participants,
        private_keys: fx.private_keys,
        schemes: fx
            .schemes
            .into_iter()
            .map(|inner| Scheme { inner })
            .collect(),
        verifier: Scheme { inner: fx.verifier },
    }
}

impl Verifier for Scheme {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = <ed25519::Scheme as Verifier>::PublicKey;
    type Certificate = Signers;

    fn verify_certificate<R, D>(
        &self,
        _rng: &mut R,
        _subject: Self::Subject<'_, D>,
        _certificate: &Self::Certificate,
        _strategy: &impl commonware_parallel::Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        false
    }

    fn is_batchable() -> bool {
        false
    }

    fn max_certificate_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.inner.participants().len()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        usize::MAX
    }
}

impl CertificateScheme for Scheme {
    /// Attestations carry no signature.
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

    /// Builds a signer bitmap from a quorum of distinct participants.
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
        Ok(signers)
    }

    fn is_attributable() -> bool {
        false
    }
}

impl<D: Digest> SimplexScheme<D> for Scheme {
    const TRANSFERABLE: bool = false;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::types::Proposal,
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};

    const NAMESPACE: &[u8] = b"receipt_mock";

    /// Checks that the verifier rejects every attestation and every certificate, singly, in a
    /// batch and by bisection.
    #[test]
    fn test_fails_closed() {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, NAMESPACE, 4);
        let verifier = &fx.verifier;
        let proposal = Proposal::new(
            Round::new(Epoch::new(1), View::new(2)),
            View::new(1),
            Sha256Digest::from([3; 32]),
        );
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
            let attestations: Vec<_> = fx
                .schemes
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
        }
    }
}
