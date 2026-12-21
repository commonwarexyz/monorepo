//! A checkpoint authenticates the WOTS+C tree and the fallback keys in the same order.
//! Only a fallback certificate carries the fallback roster.

use super::{Certificate, Part, Policy, Route, Scheme, key_commitment, namespace};
use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, Read, Write};
use commonware_cryptography::{
    Digest, PublicKey, Signer,
    certificate::{UnboundedCodec, Verifier, individual},
};
use commonware_cryptography_slh_dsa::{PublicKey as SlhDsaPublicKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochCommitment, EpochConfig, EpochSuperTree},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1,
    ordered::{BiMap, Map},
    union_unique,
};
use rand_core::CryptoRng;
use std::{fmt::Debug, marker::PhantomData};

/// Fallback votes and the ordered keys authenticated by the checkpoint.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct FallbackProof<P: PublicKey, F: PublicKey> {
    pub(in super::super) keys: BiMap<P, F>,
    pub(in super::super) certificate: individual::Certificate<F::Signature>,
}

impl<P: PublicKey, F: PublicKey> FallbackProof<P, F> {
    pub(in super::super) fn max_encode_size(participants: u32) -> usize {
        Map::<P, F>::max_encode_size(participants as usize, F::SIZE)
            + individual::Certificate::<F::Signature>::max_encode_size(participants)
    }
}

impl<P: PublicKey, F: PublicKey> Write for FallbackProof<P, F> {
    fn write(&self, buf: &mut impl BufMut) {
        self.keys.write(buf);
        self.certificate.write(buf);
    }
}

impl<P: PublicKey, F: PublicKey> EncodeSize for FallbackProof<P, F> {
    fn encode_size(&self) -> usize {
        self.keys.encode_size() + self.certificate.encode_size()
    }
}

impl<P: PublicKey, F: PublicKey> Read for FallbackProof<P, F> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        let keys = BiMap::read_cfg(buf, &((..=*max).into(), (), ()))?;
        let certificate = individual::Certificate::read_cfg(buf, max)?;
        Ok(Self { keys, certificate })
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
            keys: u.arbitrary()?,
            certificate: u.arbitrary()?,
        })
    }
}

type LightCertificate<P, V, E, F> =
    Certificate<consensus::LightCertificate<P, V, E>, FallbackProof<P, F>>;

/// Produces light proofs for both parts of the same epoch.
pub struct Prover<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> {
    wots: EpochSuperTree<P, V, E>,
    keys: BiMap<P, F>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer + Debug> Scheme<P, V, E, K> {
    /// Builds the upper Merkle trees only when light proofs are needed.
    pub fn prover(&self, strategy: &impl Strategy) -> Option<Prover<P, V, E, K::PublicKey>> {
        Some(Prover {
            wots: self.wots.epoch_super_tree(strategy)?,
            keys: self.fallback.keys().clone(),
        })
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> Prover<P, V, E, F> {
    /// Authenticate both commitments with the epoch, allocation policy and suites.
    pub fn checkpoint(&self) -> (EpochCommitment, [u8; 32]) {
        (self.wots.commitment(), key_commitment(&self.keys))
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
            keys: self.keys.clone(),
            certificate,
        });
        Some(Certificate { wots, fallback })
    }
}

/// A verifier that retains only the two commitments and the epoch configuration.
#[derive(Clone, Debug)]
pub struct LightVerifier<
    P: PublicKey,
    V: Variant,
    E: EpochConfig,
    F: PublicKey = SlhDsaPublicKey<SlhDsaSha2_128s>,
> {
    epoch: Epoch,
    policy: Policy,
    pub(in super::super) wots: super::super::LightVerifier<P, V, E>,
    keys: [u8; 32],
    fallback_ns: Namespace,
    _key: PhantomData<F>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> LightVerifier<P, V, E, F> {
    pub(in super::super) fn verify_fallback<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        proof: &FallbackProof<P, F>,
    ) -> bool {
        proof.keys.len() == self.certificate_codec_config()
            && key_commitment(&proof.keys) == self.keys
            && proof
                .certificate
                .verify::<Part, _>(&proof.keys, &self.fallback_ns, subject)
    }

    /// Opens a trusted checkpoint produced by [Prover::checkpoint].
    /// Returns `None` if the tree has fewer than two slots.
    pub fn new(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        checkpoint: (EpochCommitment, [u8; 32]),
    ) -> Option<Self> {
        if E::SLOTS < 2 {
            return None;
        }
        let (commitment, keys) = checkpoint;
        let ns = namespace::<V, E>(base, epoch, policy, &keys);
        Some(Self {
            epoch,
            policy,
            wots: super::super::LightVerifier::new(&ns, commitment),
            keys,
            fallback_ns: Namespace::new(&union_unique(&ns, b"fallback")),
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

        // The trusted checkpoint fixes both committees in the same identity order.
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
        2 + wots + FallbackProof::<P, F>::max_encode_size(participants)
    }

    fn certificate_codec_config(&self) -> usize {
        self.wots.certificate_codec_config()
    }
}
