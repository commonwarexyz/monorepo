//! The checkpoint binds both sets of keys in the same identity order. A light proof carries
//! the fallback roster exactly when it includes a fallback signature.

use super::{
    Certificate, Part, Policy, ROSTER_DOMAIN, Registration, Route, Scheme, namespaces,
    roster_commitment, shared,
};
use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use commonware_cryptography::{
    Digest, PublicKey, Signer, Verifier as CryptoVerifier,
    certificate::{UnboundedCodec, Verifier, individual},
};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochCommitment, EpochConfig, EpochSuperTree},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1, Widen,
    ordered::{BiMap, Map},
};
use rand_core::CryptoRng;
use std::marker::PhantomData;

/// Full consensus certificate consumed by [Prover::prove].
pub type FullCertificate<V, E, F> = Certificate<
    consensus::Certificate<V, E>,
    individual::Certificate<<F as CryptoVerifier>::Signature>,
>;

/// Self-contained light certificate combining WOTS+C and optional fallback proofs.
pub type LightCertificate<P, V, E, F> =
    Certificate<consensus::LightCertificate<P, V, E>, shared::Proof<P, F>>;

/// Produces light proofs for both parts of the same epoch.
#[derive(Clone, Debug)]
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
    /// Builds a prover directly from public epoch registrations without requiring a signing key.
    ///
    /// Returns `None` if the committee is empty, exceeds `u32::MAX`, or contains duplicate
    /// WOTS+C root sets or fallback keys.
    pub fn new(
        participants: Map<P, Registration<V, E, F>>,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        const {
            assert!(
                E::SLOTS >= 2,
                "fallback scheme must have at least two slots"
            );
        }

        let roster = BiMap::try_from(participants.map_values(|_, r| r.fallback.clone())).ok()?;
        let wots_roots = participants.map_values_into(|_, r| r.wots);
        let wots = EpochSuperTree::build(&wots_roots, strategy)?;
        Some(Self { wots, roster })
    }

    /// Returns the underlying WOTS+C epoch super-tree.
    pub const fn wots(&self) -> &EpochSuperTree<P, V, E> {
        &self.wots
    }

    /// Returns the ordered `(identity, fallback key)` roster.
    pub const fn roster(&self) -> &BiMap<P, F> {
        &self.roster
    }

    /// Authenticate both commitments with the epoch, allocation policy and suites.
    pub fn checkpoint(&self) -> (EpochCommitment<V::Digest>, V::Digest) {
        (self.wots.commitment(), roster_commitment::<V>(&self.roster))
    }

    /// Attaches membership evidence without checking signatures or quorum.
    ///
    /// Returns `None` if the WOTS+C part cannot open the super-tree or the fallback part is
    /// empty, has the wrong committee width, or has a mismatched signature count.
    pub fn prove(
        &self,
        certificate: FullCertificate<V, E, F>,
    ) -> Option<LightCertificate<P, V, E, F>> {
        // Open registered roots only for the WOTS+C part.
        let (wots, fallback) = certificate.into_parts();
        let wots = match wots {
            Some(c) => Some(self.wots.prove_certificate(c)?),
            None => None,
        };

        // Include the fallback roster only when a fallback signature is present.
        let fallback = match fallback {
            Some(c) => Some(shared::Proof::new(self.roster.clone(), c)?),
            None => None,
        };
        Some(Certificate::from_parts(wots, fallback))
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
    /// Verifies a fallback proof against the checkpoint's roster commitment.
    fn verify_fallback<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        proof: &shared::Proof<P, F>,
    ) -> bool {
        proof.verify::<V::Hasher, _>(
            ROSTER_DOMAIN,
            &self.roster_digest,
            &self.fallback_ns,
            subject,
        )
    }

    /// Opens a trusted checkpoint produced by [Prover::checkpoint].
    pub fn new(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        checkpoint: (EpochCommitment<V::Digest>, V::Digest),
    ) -> Self {
        const {
            assert!(
                E::SLOTS >= 2,
                "fallback scheme must have at least two slots"
            );
        }
        let (commitment, roster_digest) = checkpoint;
        let (wots_ns, fallback_ns) = namespaces::<V, E>(base, epoch, policy, &roster_digest);
        Self {
            epoch,
            policy,
            wots: super::super::LightVerifier::new(&wots_ns, commitment),
            roster_digest,
            fallback_ns: Namespace::new(&fallback_ns),
            _key: PhantomData,
        }
    }

    /// Returns the epoch authenticated by this verifier.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Returns the slot allocation policy authenticated by this verifier.
    pub const fn policy(&self) -> Policy {
        self.policy
    }

    /// Returns the trusted WOTS+C commitment and fallback roster digest.
    pub const fn checkpoint(&self) -> (EpochCommitment<V::Digest>, V::Digest) {
        (self.wots.commitment(), self.roster_digest)
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, F: PublicKey> UnboundedCodec
    for LightVerifier<P, V, E, F>
{
    fn certificate_codec_config_unbounded() -> usize {
        Widen::widen(u32::MAX)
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
        rng: &mut R,
        subject: Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        self.verify_certificates(rng, &[(subject, certificate)], strategy)[0]
    }

    fn verify_certificates<'a, R: CryptoRng, D: Digest>(
        &self,
        _rng: &mut R,
        certificates: &[(Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        let participants = self.wots.commitment().participants;
        let mut valid = vec![false; certificates.len()];
        let mut indices = Vec::new();
        let mut batch = Vec::new();

        // Check each certificate's route, slots, quorum and fallback part, then batch WOTS+C.
        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<E, _>(self.policy, self.epoch, *subject) else {
                continue;
            };
            let (wots, fallback) = certificate.parts();
            if !route.accepts_certificate(
                participants,
                wots.map(|c| &c.certificate),
                fallback.map(|f| f.certificate().signers()),
            ) {
                continue;
            }
            if let Some(proof) = fallback
                && !self.verify_fallback(*subject, proof)
            {
                continue;
            }
            if let Some(c) = wots {
                indices.push(i);
                batch.push((*subject, &c.certificate, &c.proof));
            } else {
                valid[i] = true;
            }
        }

        // Verify all queued WOTS+C light proofs in one batch.
        if !batch.is_empty() {
            let results = self
                .wots
                .generic
                .verify_certificates::<Part, _, _>(batch, strategy);
            for (index, ok) in indices.into_iter().zip(results) {
                valid[index] = ok;
            }
        }
        valid
    }

    fn max_certificate_size(participants: u32) -> usize {
        let wots = super::super::LightVerifier::<P, V, E>::max_certificate_size(participants);
        1usize
            .saturating_add(wots)
            .saturating_add(shared::Proof::<P, F>::max_encode_size(participants))
    }

    fn certificate_codec_config(&self) -> usize {
        self.wots.certificate_codec_config()
    }
}
