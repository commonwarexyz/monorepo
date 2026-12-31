//! Certificate verifier of signature-free Simplex.
//!
//! No vote carries a signature, and every certificate is a local [`Certificate`] with the bitmap of the
//! participants that a node counted itself. Verification fails closed, and no certificate
//! transfers.

use crate::simplex::{scheme::CertificateVerifier, types::Subject};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error as CodecError, Read, Write};
use commonware_cryptography::{
    Digest,
    certificate::{self, AssemblyError, Membership, Roster, Signers, UnboundedCodec},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Array, N3f1, Participant,
    bitmap::BitMap,
    ordered::{Quorum, Set},
};
use rand_core::CryptoRng;

/// Non-empty bitmap of the participants this node counted. It never transfers.
///
/// It encodes as the signer bitmap.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate {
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

    /// Returns the non-empty bitmap of locally counted participant indices.
    pub const fn signers(&self) -> &Signers {
        &self.signers
    }

    /// Returns an upper bound on the encoded size of a [`Certificate`] for at most
    /// `participants` participants.
    pub(crate) fn max_encode_size(participants: u32) -> usize {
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
                "consensus::simplex::unsigned::verifier::Certificate",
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

/// The verifier for [`crate::simplex::unsigned`] holds the ordered participant set and the local
/// membership role.
///
/// Verification rejects every certificate, because no other node can check the count of a local
/// [`Certificate`].
#[derive(Clone, Debug)]
pub struct Verifier<N: Array> {
    participants: Set<N>,
    me: Option<Membership>,
}

impl<N: Array> Verifier<N> {
    /// Creates a voter for `name` if it is in `participants`.
    ///
    /// [`Membership::Signer`] marks a voter. The verifier holds no signing key.
    pub fn voter(participants: Set<N>, name: &N) -> Option<Self> {
        let index = participants.index(name)?;
        Some(Self {
            participants,
            me: Some(Membership::Signer(index)),
        })
    }

    /// Creates a committee member instance that knows its index but does not emit votes.
    pub fn member(participants: Set<N>, name: &N) -> Option<Self> {
        let index = participants.index(name)?;
        Some(Self {
            participants,
            me: Some(Membership::Member(index)),
        })
    }

    /// Creates an observer with no participant identity.
    pub const fn observer(participants: Set<N>) -> Self {
        Self {
            participants,
            me: None,
        }
    }

    /// Builds a certificate from distinct in-range participant indices meeting quorum.
    pub fn certificate(
        &self,
        signers: impl IntoIterator<Item = Participant>,
    ) -> Result<Certificate, AssemblyError> {
        let signers = Signers::try_from((&self.participants, signers))?;
        if self.participants.is_empty() {
            return Err(AssemblyError::InsufficientAttestations(1, 0));
        }
        let required = self.participants.quorum::<N3f1>();
        let found = u32::try_from(signers.count()).expect("signer count exceeds u32::MAX");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }
        Ok(Certificate { signers })
    }
}

impl<N: Array> certificate::Verifier for Verifier<N> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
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

    fn max_certificate_size(participants: u32) -> usize {
        Certificate::max_encode_size(participants)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.participants.len()
    }
}

impl<N: Array> UnboundedCodec for Verifier<N> {
    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        u32::MAX as usize
    }
}

impl<N: Array> Roster for Verifier<N> {
    type Name = N;

    fn me(&self) -> Option<Membership> {
        self.me
    }

    fn participants(&self) -> &Set<Self::Name> {
        &self.participants
    }
}

impl<D: Digest, N: Array> CertificateVerifier<D> for Verifier<N> {
    const TRANSFER: crate::simplex::scheme::Transfer = crate::simplex::scheme::Transfer::Nothing;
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
    use commonware_codec::{Decode, Encode};
    use commonware_cryptography::{
        Signer as _,
        certificate::{Scoped, Verifier as _},
        ed25519::{PrivateKey, PublicKey},
        sha256::Digest as Sha256Digest,
    };
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use std::sync::Arc;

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
        // A certificate encodes as its signer bitmap, round-trips, and respects the participant
        // upper bound.
        let cert = Certificate::new(8, [0, 3, 7].map(Participant::new)).unwrap();
        let encoded = cert.encode();
        assert_eq!(encoded, cert.signers().encode());
        assert!(encoded.len() <= Verifier::<PublicKey>::max_certificate_size(8));
        assert_eq!(Certificate::decode_cfg(encoded.clone(), &8).unwrap(), cert);
        assert!(Certificate::decode_cfg(encoded.clone(), &10).is_ok());
        assert!(Certificate::decode_cfg(encoded, &7).is_err());

        // An empty signer set is rejected on construction and on decode.
        assert_eq!(
            Certificate::new(4, []),
            Err(AssemblyError::InsufficientAttestations(1, 0))
        );
        let empty = Signers::new(4, []).unwrap().encode();
        assert!(Certificate::decode_cfg(empty, &4).is_err());
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate>,
        }
    }
}
