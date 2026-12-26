//! Light-client prover and verifier for the slot-major WOTS+C + Deterministic QUASI scheme.
//!
//! A [Checkpoint] commits to all three authenticated registrations in identical identity order:
//! the WOTS+C chunk-major [wots_consensus::EpochCommitment], the Deterministic QUASI chunk-major
//! [quasi_consensus::EpochCommitment], and the fallback roster digest.

use super::{
    Certificate, QuasiLightVerifier, Route, Scheme, layouts_compatible, namespaces,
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
    consensus::{
        self as quasi_consensus, EpochCommitment as QuasiEpochCommitment,
        EpochConfig as QuasiEpochConfig, EpochSuperTree as QuasiEpochSuperTree,
    },
};
use commonware_cryptography_wots_c::{
    Variant as WotsVariant,
    consensus::{
        self as wots_consensus, EpochCommitment as WotsEpochCommitment,
        EpochConfig as WotsEpochConfig, EpochSuperTree as WotsEpochSuperTree,
    },
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1, max,
    ordered::{BiMap, Map},
};
use rand_core::CryptoRng;
use std::marker::PhantomData;

/// Authenticated epoch checkpoint committing the WOTS+C tree, QUASI tree, and fallback roster.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Checkpoint<DW: Digest, DQ: Digest> {
    /// Chunk-major commitment to all validators' WOTS+C roots.
    pub wots: WotsEpochCommitment<DW>,
    /// Chunk-major commitment to all validators' Deterministic QUASI roots.
    pub quasi: QuasiEpochCommitment<DQ>,
    /// Digest committing to the ordered `(identity, fallback_key)` roster.
    pub roster: DW,
}

impl<DW: Digest, DQ: Digest> Write for Checkpoint<DW, DQ> {
    fn write(&self, buf: &mut impl BufMut) {
        self.wots.write(buf);
        self.quasi.write(buf);
        self.roster.write(buf);
    }
}

impl<DW: Digest, DQ: Digest> Read for Checkpoint<DW, DQ> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self {
            wots: WotsEpochCommitment::read(buf)?,
            quasi: QuasiEpochCommitment::read(buf)?,
            roster: DW::read(buf)?,
        })
    }
}

impl<DW: Digest, DQ: Digest> FixedSize for Checkpoint<DW, DQ> {
    const SIZE: usize =
        WotsEpochCommitment::<DW>::SIZE + QuasiEpochCommitment::<DQ>::SIZE + DW::SIZE;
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

type FullCertificate<V, EW, Q, EQ, S> = Certificate<
    wots_consensus::Certificate<V, EW>,
    quasi_consensus::Certificate<Q, EQ>,
    individual::Certificate<S>,
>;

type LightCertificate<P, V, EW, Q, EQ, F> = Certificate<
    wots_consensus::LightCertificate<P, V, EW>,
    quasi_consensus::LightCertificate<P, Q, EQ>,
    FallbackProof<P, F>,
>;

/// Produces chunk-major light proofs for WOTS+C, Deterministic QUASI, and fallback certificates.
pub struct Prover<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    F: PublicKey,
> {
    wots: WotsEpochSuperTree<P, V, EW>,
    quasi: QuasiEpochSuperTree<P, Q, EQ>,
    roster: BiMap<P, F>,
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> Scheme<P, V, EW, Q, EQ, K>
{
    /// Builds both chunk-major super-trees on demand when light proofs are needed.
    pub fn prover(
        &self,
        strategy: &impl Strategy,
    ) -> Option<Prover<P, V, EW, Q, EQ, K::PublicKey>> {
        Some(Prover {
            wots: self.wots.epoch_super_tree(strategy)?,
            quasi: self.quasi.epoch_super_tree(strategy)?,
            roster: self.fallback.roster().clone(),
        })
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    F: PublicKey,
> Prover<P, V, EW, Q, EQ, F>
{
    /// Returns the compact checkpoint to authenticate at the epoch boundary.
    pub fn checkpoint(&self) -> Checkpoint<V::Digest, Q::Digest> {
        Checkpoint {
            wots: self.wots.commitment(),
            quasi: self.quasi.commitment(),
            roster: roster_commitment::<V::Hasher>(&self.roster),
        }
    }

    /// Attaches membership evidence to a consensus certificate without verifying signatures.
    pub fn prove(
        &self,
        certificate: FullCertificate<V, EW, Q, EQ, F::Signature>,
    ) -> Option<LightCertificate<P, V, EW, Q, EQ, F>> {
        match certificate {
            Certificate::Wots(cert) => Some(Certificate::Wots(self.wots.prove_certificate(cert)?)),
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
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    F: PublicKey,
> {
    epoch: Epoch,
    wots: super::super::LightVerifier<P, V, EW>,
    quasi: QuasiLightVerifier<P, Q, EQ>,
    roster_digest: V::Digest,
    fallback_ns: Namespace,
    _key: PhantomData<F>,
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    F: PublicKey,
> LightVerifier<P, V, EW, Q, EQ, F>
{
    fn verify_fallback<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        proof: &FallbackProof<P, F>,
    ) -> bool {
        proof.roster.len() == self.certificate_codec_config()
            && roster_commitment::<V::Hasher>(&proof.roster) == self.roster_digest
            && proof
                .certificate
                .verify::<N3f1, _>(&proof.roster, &self.fallback_ns, subject)
    }

    /// Opens a trusted [Checkpoint] produced by [Prover::checkpoint].
    ///
    /// Returns `None` if the layouts are incompatible, the two commitments disagree on committee
    /// size, or the committee size fails `Q::supports_committee`.
    pub fn new(
        base: &[u8],
        epoch: Epoch,
        checkpoint: Checkpoint<V::Digest, Q::Digest>,
    ) -> Option<Self> {
        if !layouts_compatible::<EW, EQ>()
            || checkpoint.wots.participants != checkpoint.quasi.participants
        {
            return None;
        }
        let (wots_ns, quasi_ns, fallback_ns) =
            namespaces::<V, EW, Q, EQ>(base, epoch, &checkpoint.roster);
        let quasi = QuasiLightVerifier::new(&quasi_ns, checkpoint.quasi)?;
        let wots = super::super::LightVerifier::new(&wots_ns, checkpoint.wots);
        Some(Self {
            epoch,
            wots,
            quasi,
            roster_digest: checkpoint.roster,
            fallback_ns: Namespace::new(&fallback_ns),
            _key: PhantomData,
        })
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    F: PublicKey,
> UnboundedCodec for LightVerifier<P, V, EW, Q, EQ, F>
{
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    F: PublicKey,
> Verifier for LightVerifier<P, V, EW, Q, EQ, F>
{
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = LightCertificate<P, V, EW, Q, EQ, F>;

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
        let participants = self.wots.commitment().participants;
        let mut valid = vec![false; certificates.len()];
        let mut wots_indices = Vec::new();
        let mut wots_batch = Vec::new();
        let mut quasi_indices = Vec::new();
        let mut quasi_batch = Vec::new();

        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<EW, EQ, _>(self.epoch, *subject) else {
                continue;
            };
            match certificate {
                Certificate::Wots(cert)
                    if route.accepts_wots_certificate(participants, &cert.certificate) =>
                {
                    wots_indices.push(i);
                    wots_batch.push((*subject, cert));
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

        if !wots_batch.is_empty() {
            let results = self.wots.verify_certificates(rng, &wots_batch, strategy);
            for (index, ok) in wots_indices.into_iter().zip(results) {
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
        let wots = super::super::LightVerifier::<P, V, EW>::max_certificate_size(participants);
        let quasi = QuasiLightVerifier::<P, Q, EQ>::max_certificate_size(participants);
        let fallback = FallbackProof::<P, F>::max_encode_size(participants);
        1 + max(wots, max(quasi, fallback))
    }

    fn certificate_codec_config(&self) -> usize {
        self.wots.certificate_codec_config()
    }
}
