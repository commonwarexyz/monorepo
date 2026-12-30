//! The checkpoint binds both sets of keys in the same identity order. A light proof carries
//! the fallback roster exactly when it includes a fallback signature.

use super::{Certificate, Part, Policy, Route, Scheme, namespaces, roster_commitment};
use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{Buf, Encode, EncodeSize, Error, MaxEncodeSize, Read, Write, varint::UInt};
use commonware_cryptography::{
    Digest, Hasher, PublicKey, Signer,
    certificate::{UnboundedCodec, Verifier, individual},
};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochCommitment, EpochConfig, EpochSuperTree},
};
use commonware_parallel::Strategy;
use commonware_utils::{N3f1, ordered::BiMap};
use rand_core::CryptoRng;
use std::marker::PhantomData;

/// Fallback votes and the ordered keys authenticated by the checkpoint.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct FallbackProof<P: PublicKey, F: PublicKey> {
    roster: BiMap<P, F>,
    certificate: individual::Certificate<F::Signature>,
}

impl<P: PublicKey, F: PublicKey> FallbackProof<P, F> {
    pub(crate) const fn new(
        roster: BiMap<P, F>,
        certificate: individual::Certificate<F::Signature>,
    ) -> Self {
        Self {
            roster,
            certificate,
        }
    }

    pub(crate) const fn certificate(&self) -> &individual::Certificate<F::Signature> {
        &self.certificate
    }

    pub(crate) fn max_encode_size(participants: u32) -> usize {
        let n = participants as usize;
        let prefix = UInt::<u32>::MAX_ENCODE_SIZE;
        let keys = prefix.saturating_add(n.saturating_mul(P::SIZE));
        let values = prefix.saturating_add(n.saturating_mul(F::SIZE));
        keys.saturating_add(values).saturating_add(
            individual::Certificate::<F::Signature>::max_encode_size(participants),
        )
    }

    pub(crate) fn verify_with<H: Hasher, D: Digest>(
        &self,
        expected_participants: usize,
        roster_domain: &[u8],
        roster_digest: &H::Digest,
        fallback_ns: &Namespace,
        subject: Subject<'_, D>,
    ) -> bool {
        self.roster.len() == expected_participants
            && H::hash(&[roster_domain, &self.roster.encode()]) == *roster_digest
            && self
                .certificate
                .verify::<Part, _>(&self.roster, fallback_ns, subject)
    }
}

impl<P: PublicKey, F: PublicKey> Write for FallbackProof<P, F> {
    fn write(&self, buf: &mut impl BufMut) {
        self.roster.write(buf);
        self.certificate.write(buf);
    }
}

impl<P: PublicKey, F: PublicKey> EncodeSize for FallbackProof<P, F> {
    fn encode_size(&self) -> usize {
        self.roster.encode_size() + self.certificate.encode_size()
    }
}

impl<P: PublicKey, F: PublicKey> Read for FallbackProof<P, F> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        let roster = BiMap::read_cfg(buf, &((..=*max).into(), (), ()))?;
        let certificate = individual::Certificate::read_cfg(buf, max)?;
        Ok(Self {
            roster,
            certificate,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<P: PublicKey, F: PublicKey> arbitrary::Arbitrary<'_> for FallbackProof<P, F>
where
    P: for<'a> arbitrary::Arbitrary<'a>,
    F: for<'a> arbitrary::Arbitrary<'a>,
    F::Signature: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            roster: u.arbitrary()?,
            certificate: u.arbitrary()?,
        })
    }
}

type LightCertificate<P, V, E, F> =
    Certificate<consensus::LightCertificate<P, V, E>, FallbackProof<P, F>>;

/// Produces light proofs for both parts of the same epoch.
pub struct Prover<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> {
    wots: EpochSuperTree<P, V, E>,
    roster: BiMap<P, F>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> Scheme<P, V, E, K> {
    /// Builds the upper Merkle trees only when light proofs are needed.
    pub fn prover(&self, strategy: &impl Strategy) -> Option<Prover<P, V, E, K::PublicKey>> {
        Some(Prover {
            wots: self.wots.epoch_super_tree(strategy)?,
            roster: self.fallback.roster().clone(),
        })
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> Prover<P, V, E, F> {
    /// Authenticate both commitments with the epoch, allocation policy and suites.
    pub fn checkpoint(&self) -> (EpochCommitment<V::Digest>, V::Digest) {
        (
            self.wots.commitment(),
            roster_commitment::<V::Hasher>(&self.roster),
        )
    }

    /// Attaches membership evidence without checking signatures or quorum.
    pub fn prove(
        &self,
        certificate: Certificate<
            consensus::Certificate<V, E>,
            individual::Certificate<F::Signature>,
        >,
    ) -> Option<LightCertificate<P, V, E, F>> {
        let wots = match certificate.wots {
            Some(c) => Some(self.wots.prove_certificate(c)?),
            None => None,
        };
        let fallback = certificate.fallback.map(|certificate| FallbackProof {
            roster: self.roster.clone(),
            certificate,
        });
        Some(Certificate { wots, fallback })
    }
}

/// A verifier that retains only the two commitments and the epoch configuration.
#[derive(Clone, Debug)]
pub struct LightVerifier<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> {
    epoch: Epoch,
    policy: Policy,
    wots: super::super::LightVerifier<P, V, E>,
    roster_digest: V::Digest,
    fallback_ns: Namespace,
    _key: PhantomData<F>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> LightVerifier<P, V, E, F> {
    fn verify_fallback<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        proof: &FallbackProof<P, F>,
    ) -> bool {
        proof.verify_with::<V::Hasher, _>(
            self.certificate_codec_config(),
            super::ROSTER_DOMAIN,
            &self.roster_digest,
            &self.fallback_ns,
            subject,
        )
    }

    /// Opens a trusted checkpoint produced by [Prover::checkpoint].
    /// Returns `None` if the tree has fewer than two slots.
    pub fn new(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        checkpoint: (EpochCommitment<V::Digest>, V::Digest),
    ) -> Option<Self> {
        if E::SLOTS < 2 {
            return None;
        }
        let (commitment, roster_digest) = checkpoint;
        let (wots_ns, fallback_ns) = namespaces::<V, E>(base, epoch, policy, &roster_digest);
        Some(Self {
            epoch,
            policy,
            wots: super::super::LightVerifier::new(&wots_ns, commitment),
            roster_digest,
            fallback_ns: Namespace::new(&fallback_ns),
            _key: PhantomData,
        })
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> UnboundedCodec
    for LightVerifier<P, V, E, F>
{
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> Verifier
    for LightVerifier<P, V, E, F>
{
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = LightCertificate<P, V, E, F>;

    fn verify_certificate<R: CryptoRng, D: Digest>(
        &self,
        _rng: &mut R,
        subject: Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        let Some(route) = Route::new::<E, _>(self.policy, self.epoch, subject) else {
            return false;
        };
        let wots = certificate.wots.as_ref();
        let fallback = certificate.fallback.as_ref();
        if !route.accepts_certificate(
            self.wots.commitment().participants,
            wots.map(|c| &c.certificate),
            fallback.map(|f| f.certificate.signers()),
        ) {
            return false;
        }

        // Check each part against the same committee and signed subject.
        if let Some(proof) = fallback
            && !self.verify_fallback(subject, proof)
        {
            return false;
        }
        wots.is_none_or(|c| {
            self.wots.generic.verify_certificate::<Part>(
                subject,
                &c.certificate,
                &c.proof,
                strategy,
            )
        })
    }

    fn max_certificate_size(participants: u32) -> usize {
        let wots = super::super::LightVerifier::<P, V, E>::max_certificate_size(participants);
        2usize
            .saturating_add(wots)
            .saturating_add(FallbackProof::<P, F>::max_encode_size(participants))
    }

    fn certificate_codec_config(&self) -> usize {
        self.wots.certificate_codec_config()
    }
}
