//! Light-client prover and verifier for the pure QUASI (Salted Sugar-QUASI + Deterministic QUASI)
//! Simplex scheme.
//!
//! A [Checkpoint] commits to all three authenticated registrations in identical identity order:
//! the Salted Sugar-QUASI chunk-major [EpochCommitment], the Deterministic QUASI chunk-major
//! [EpochCommitment], and the fallback roster digest.

use super::{
    Certificate, QuorumLightVerifier, Route, Scheme, layouts_compatible, namespaces,
    roster_commitment,
};
use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{
    Digest, PublicKey, Signer,
    certificate::{UnboundedCodec, Verifier, individual},
};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{self as quasi_consensus, EpochCommitment, EpochConfig, EpochSuperTree},
    sugar::Variant as SugarVariant,
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1, max,
    ordered::{BiMap, Map},
};
use rand_core::CryptoRng;
use std::marker::PhantomData;

/// Authenticated epoch checkpoint committing the Sugar-QUASI tree, Deterministic QUASI tree, and
/// fallback roster.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Checkpoint<DS: Digest, DQ: Digest> {
    /// Chunk-major commitment to all validators' Salted Sugar-QUASI roots.
    pub sugar: EpochCommitment<DS>,
    /// Chunk-major commitment to all validators' Deterministic QUASI roots.
    pub quasi: EpochCommitment<DQ>,
    /// Digest committing to the ordered `(identity, fallback_key)` roster.
    pub roster: DS,
}

impl<DS: Digest, DQ: Digest> Write for Checkpoint<DS, DQ> {
    fn write(&self, buf: &mut impl BufMut) {
        self.sugar.write(buf);
        self.quasi.write(buf);
        self.roster.write(buf);
    }
}

impl<DS: Digest, DQ: Digest> Read for Checkpoint<DS, DQ> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self {
            sugar: EpochCommitment::read(buf)?,
            quasi: EpochCommitment::read(buf)?,
            roster: DS::read(buf)?,
        })
    }
}

impl<DS: Digest, DQ: Digest> FixedSize for Checkpoint<DS, DQ> {
    const SIZE: usize = EpochCommitment::<DS>::SIZE + EpochCommitment::<DQ>::SIZE + DS::SIZE;
}

/// Fallback votes and the ordered keys authenticated by the checkpoint.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct FallbackProof<P: PublicKey, F: PublicKey> {
    roster: BiMap<P, F>,
    certificate: individual::Certificate<F::Signature>,
}

impl<P: PublicKey, F: PublicKey> FallbackProof<P, F> {
    fn max_encode_size(participants: u32) -> usize {
        Map::<P, F>::max_encode_size(participants as usize, F::SIZE)
            + individual::Certificate::<F::Signature>::max_encode_size(participants)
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

type FullCertificate<S, ES, Q, EQ, Sig> = Certificate<
    quasi_consensus::Certificate<S, ES>,
    quasi_consensus::Certificate<Q, EQ>,
    individual::Certificate<Sig>,
>;

type LightCertificate<P, S, ES, Q, EQ, F> = Certificate<
    quasi_consensus::LightCertificate<P, S, ES>,
    quasi_consensus::LightCertificate<P, Q, EQ>,
    FallbackProof<P, F>,
>;

/// Produces chunk-major light proofs for Salted Sugar-QUASI, Deterministic QUASI, and fallback
/// certificates.
pub struct Prover<
    P: PublicKey,
    S: SugarVariant,
    ES: EpochConfig,
    Q: QuasiVariant,
    EQ: EpochConfig,
    F: PublicKey,
> {
    sugar: EpochSuperTree<P, S, ES>,
    quasi: EpochSuperTree<P, Q, EQ>,
    roster: BiMap<P, F>,
}

impl<P: PublicKey, S: SugarVariant, ES: EpochConfig, Q: QuasiVariant, EQ: EpochConfig, K: Signer>
    Scheme<P, S, ES, Q, EQ, K>
{
    /// Builds both chunk-major super-trees on demand when light proofs are needed.
    pub fn prover(
        &self,
        strategy: &impl Strategy,
    ) -> Option<Prover<P, S, ES, Q, EQ, K::PublicKey>> {
        Some(Prover {
            sugar: self.sugar.epoch_super_tree(strategy)?,
            quasi: self.quasi.epoch_super_tree(strategy)?,
            roster: self.fallback.roster().clone(),
        })
    }
}

impl<P: PublicKey, S: SugarVariant, ES: EpochConfig, Q: QuasiVariant, EQ: EpochConfig, F: PublicKey>
    Prover<P, S, ES, Q, EQ, F>
{
    /// Returns the compact checkpoint to authenticate at the epoch boundary.
    pub fn checkpoint(&self) -> Checkpoint<S::Digest, Q::Digest> {
        Checkpoint {
            sugar: self.sugar.commitment(),
            quasi: self.quasi.commitment(),
            roster: roster_commitment::<S::Hasher>(&self.roster),
        }
    }

    /// Attaches membership evidence to a consensus certificate without verifying signatures.
    pub fn prove(
        &self,
        certificate: FullCertificate<S, ES, Q, EQ, F::Signature>,
    ) -> Option<LightCertificate<P, S, ES, Q, EQ, F>> {
        match certificate {
            Certificate::Sugar(cert) => {
                Some(Certificate::Sugar(self.sugar.prove_certificate(cert)?))
            }
            Certificate::Quasi(cert) => {
                Some(Certificate::Quasi(self.quasi.prove_certificate(cert)?))
            }
            Certificate::Fallback(cert) => Some(Certificate::Fallback(FallbackProof {
                roster: self.roster.clone(),
                certificate: cert,
            })),
        }
    }
}

/// Verifies light certificates against a trusted [Checkpoint] and epoch configuration.
#[derive(Clone, Debug)]
pub struct LightVerifier<
    P: PublicKey,
    S: SugarVariant,
    ES: EpochConfig,
    Q: QuasiVariant,
    EQ: EpochConfig,
    F: PublicKey,
> {
    epoch: Epoch,
    sugar: QuorumLightVerifier<P, S, ES>,
    quasi: QuorumLightVerifier<P, Q, EQ>,
    roster_digest: S::Digest,
    fallback_ns: Namespace,
    _key: PhantomData<F>,
}

impl<P: PublicKey, S: SugarVariant, ES: EpochConfig, Q: QuasiVariant, EQ: EpochConfig, F: PublicKey>
    LightVerifier<P, S, ES, Q, EQ, F>
{
    fn verify_fallback<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        proof: &FallbackProof<P, F>,
    ) -> bool {
        proof.roster.len() == self.certificate_codec_config()
            && roster_commitment::<S::Hasher>(&proof.roster) == self.roster_digest
            && proof
                .certificate
                .verify::<N3f1, _>(&proof.roster, &self.fallback_ns, subject)
    }

    /// Opens a trusted [Checkpoint] produced by [Prover::checkpoint].
    ///
    /// Returns `None` if the layouts are incompatible, the two commitments disagree on committee
    /// size, or the committee size fails `S::supports_committee` or `Q::supports_committee`.
    pub fn new(
        base: &[u8],
        epoch: Epoch,
        checkpoint: Checkpoint<S::Digest, Q::Digest>,
    ) -> Option<Self> {
        if !layouts_compatible::<ES, EQ>()
            || checkpoint.sugar.participants != checkpoint.quasi.participants
        {
            return None;
        }
        let (sugar_ns, quasi_ns, fallback_ns) =
            namespaces::<S, ES, Q, EQ>(base, epoch, &checkpoint.roster);
        let sugar = QuorumLightVerifier::new(&sugar_ns, checkpoint.sugar)?;
        let quasi = QuorumLightVerifier::new(&quasi_ns, checkpoint.quasi)?;
        Some(Self {
            epoch,
            sugar,
            quasi,
            roster_digest: checkpoint.roster,
            fallback_ns: Namespace::new(&fallback_ns),
            _key: PhantomData,
        })
    }
}

impl<P: PublicKey, S: SugarVariant, ES: EpochConfig, Q: QuasiVariant, EQ: EpochConfig, F: PublicKey>
    UnboundedCodec for LightVerifier<P, S, ES, Q, EQ, F>
{
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl<P: PublicKey, S: SugarVariant, ES: EpochConfig, Q: QuasiVariant, EQ: EpochConfig, F: PublicKey>
    Verifier for LightVerifier<P, S, ES, Q, EQ, F>
{
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = LightCertificate<P, S, ES, Q, EQ, F>;

    fn verify_certificate<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        self.verify_certificates(rng, &[(subject, certificate)], strategy)[0]
    }

    fn verify_certificates<'a, R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        certificates: &[(Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        let participants = self.sugar.commitment().participants;
        let mut valid = vec![false; certificates.len()];
        let mut sugar_indices = Vec::new();
        let mut sugar_batch = Vec::new();
        let mut quasi_indices = Vec::new();
        let mut quasi_batch = Vec::new();

        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<ES, EQ, _>(self.epoch, *subject) else {
                continue;
            };
            match certificate {
                Certificate::Sugar(cert)
                    if route.accepts_sugar_certificate(participants, &cert.certificate) =>
                {
                    sugar_indices.push(i);
                    sugar_batch.push((*subject, cert));
                }
                Certificate::Quasi(cert)
                    if route.accepts_quasi_certificate(participants, &cert.certificate) =>
                {
                    quasi_indices.push(i);
                    quasi_batch.push((*subject, cert));
                }
                Certificate::Fallback(proof)
                    if route.accepts_fallback_certificate(
                        participants,
                        proof.certificate.signers().len(),
                    ) =>
                {
                    valid[i] = self.verify_fallback(*subject, proof);
                }
                _ => {}
            }
        }

        if !sugar_batch.is_empty() {
            let results = self.sugar.verify_certificates(rng, &sugar_batch, strategy);
            for (index, ok) in sugar_indices.into_iter().zip(results) {
                valid[index] = ok;
            }
        }
        if !quasi_batch.is_empty() {
            let results = self.quasi.verify_certificates(rng, &quasi_batch, strategy);
            for (index, ok) in quasi_indices.into_iter().zip(results) {
                valid[index] = ok;
            }
        }
        valid
    }

    fn max_certificate_size(participants: u32) -> usize {
        let sugar = QuorumLightVerifier::<P, S, ES>::max_certificate_size(participants);
        let quasi = QuorumLightVerifier::<P, Q, EQ>::max_certificate_size(participants);
        let fallback = FallbackProof::<P, F>::max_encode_size(participants);
        1 + max(sugar, max(quasi, fallback))
    }

    fn certificate_codec_config(&self) -> usize {
        self.sugar.certificate_codec_config()
    }
}
