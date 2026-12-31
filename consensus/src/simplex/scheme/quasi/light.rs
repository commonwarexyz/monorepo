//! Light-client checkpoints, provers, and verifiers for three-tier Simplex QUASI schemes.
//!
//! A [Checkpoint] binds all three tiers and the stateless fallback roster in 136 bytes (for
//! 32-byte digests):
//!
//! ```text
//!   Checkpoint<D> = (horizon, participants, notarize_root, quasi_root, counter_root, roster_digest)
//!                    4 B      4 B           32 B           32 B        32 B          32 B
//! ```
//!
//! - Tier-1 `Notarize` and Deterministic QUASI certificates use single-chunk `k = 1` aligned
//!   chunk-major super-trees. Unregistered validators hash to empty chunk leaves.
//! - Tier-2 Counter WOTS+C certificates use validator-major [EpochSuperTree]. Unregistered
//!   validators hash to empty validator leaves.
//! - Tier-3 stateless fallback certificates carry the authenticated [FallbackProof] roster only
//!   when at least one fallback signature is present.

use super::{
    Certificate, Error, FallbackProof, Notarizer, Part, Route, Scheme, Suite, ViewHorizon,
    check_config, counter, namespaces,
    private::{NotarizeEngine as _, SealedNotarizer},
    proof::quorum_three,
    quorum, roster_commitment,
};
use crate::{
    simplex::{
        scheme::{Namespace, wots_c::fallback},
        types::Subject,
    },
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{
    Digest, PublicKey, Signer,
    certificate::{UnboundedCodec, Verifier, individual},
};
use commonware_cryptography_quasi::consensus::{
    self as quasi_consensus, AlignedEpochCommitment, EpochConfig as _,
};
use commonware_cryptography_wots_c::consensus::{
    self as wots_consensus, EpochCommitment, EpochSuperTree,
};
use commonware_parallel::Strategy;
use commonware_utils::{N3f1, max, ordered::BiMap};
use rand_core::CryptoRng;
use std::{marker::PhantomData, num::NonZeroU32};

type NotarizeEngineOf<S> = <<S as Suite>::Notarize as SealedNotarizer>::Engine;

/// Epoch-boundary light-client checkpoint binding all three tiers of a Simplex QUASI [Suite].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Checkpoint<D: Digest> {
    /// Number of aligned Tier-1 views (`H1`).
    pub horizon: ViewHorizon,
    /// Number of validators in the committee (shared across all tiers).
    pub participants: NonZeroU32,
    /// Tier-1 `Notarize` aligned chunk-major super-root.
    pub notarize: D,
    /// Tier-1 Deterministic QUASI aligned chunk-major super-root.
    pub quasi: D,
    /// Tier-2 Counter WOTS+C validator-major super-root.
    pub counter: D,
    /// Commitment to the ordered `(identity, fallback_key)` roster.
    pub roster: D,
}

impl<D: Digest> Write for Checkpoint<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.horizon.write(buf);
        self.participants.get().write(buf);
        self.notarize.write(buf);
        self.quasi.write(buf);
        self.counter.write(buf);
        self.roster.write(buf);
    }
}

impl<D: Digest> Read for Checkpoint<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let horizon = ViewHorizon::read(buf)?;
        let participants = NonZeroU32::new(u32::read(buf)?).ok_or(CodecError::Invalid(
            "simplex::scheme::quasi::Checkpoint",
            "zero participants",
        ))?;
        let notarize = D::read(buf)?;
        let quasi = D::read(buf)?;
        let counter = D::read(buf)?;
        let roster = D::read(buf)?;
        Ok(Self {
            horizon,
            participants,
            notarize,
            quasi,
            counter,
            roster,
        })
    }
}

impl<D: Digest> FixedSize for Checkpoint<D> {
    const SIZE: usize = ViewHorizon::SIZE + u32::SIZE + 4 * D::SIZE;
}

/// Self-contained light certificate for one three-tier Simplex QUASI [Suite].
pub type LightCertificate<P, S, F> = Certificate<
    <<S as Suite>::Notarize as Notarizer>::LightCert<P>,
    quasi_consensus::AlignedLightCertificate<P, <S as Suite>::Quasi, <S as Suite>::QuasiLayout>,
    fallback::Certificate<
        wots_consensus::LightCertificate<P, <S as Suite>::Counter, <S as Suite>::CounterLayout>,
        FallbackProof<P, F>,
    >,
>;

/// Full-node light-proof prover for all three tiers of one epoch.
pub struct Prover<P: PublicKey, S: Suite, F: PublicKey> {
    horizon: ViewHorizon,
    notarize: <NotarizeEngineOf<S> as super::private::NotarizeEngine<S::Notarize>>::SuperTree<P>,
    quasi: quasi_consensus::AlignedEpochSuperTree<P, S::Quasi, S::QuasiLayout>,
    counter: EpochSuperTree<P, S::Counter, S::CounterLayout>,
    roster: BiMap<P, F>,
}

impl<P: PublicKey, S: Suite, K: Signer> Scheme<P, S, K> {
    /// Builds all three epoch super-trees only when light proofs are needed.
    pub fn prover(&self, strategy: &impl Strategy) -> Option<Prover<P, S, K::PublicKey>> {
        Some(Prover {
            horizon: self.horizon(),
            notarize: NotarizeEngineOf::<S>::aligned_super_tree(&self.notarize, strategy)?,
            quasi: self.quasi.aligned_epoch_super_tree(strategy)?,
            counter: self.counter.epoch_super_tree(strategy)?,
            roster: self.fallback.roster().clone(),
        })
    }
}

impl<P: PublicKey, S: Suite, F: PublicKey> Prover<P, S, F> {
    /// Returns the compact epoch-boundary [Checkpoint] to authenticate on light clients.
    pub fn checkpoint(&self) -> Checkpoint<S::Digest> {
        let notarize = NotarizeEngineOf::<S>::super_tree_commitment(&self.notarize);
        let quasi = self.quasi.commitment();
        let counter = self.counter.commitment();
        debug_assert_eq!(notarize.participants, quasi.participants);
        debug_assert_eq!(notarize.participants, counter.participants);
        Checkpoint {
            horizon: self.horizon,
            participants: notarize.participants,
            notarize: notarize.root,
            quasi: quasi.root,
            counter: counter.root,
            roster: roster_commitment::<S>(&self.roster),
        }
    }

    fn prove_overflow(
        &self,
        overflow: fallback::Certificate<
            wots_consensus::Certificate<S::Counter, S::CounterLayout>,
            individual::Certificate<F::Signature>,
        >,
    ) -> Option<
        fallback::Certificate<
            wots_consensus::LightCertificate<P, S::Counter, S::CounterLayout>,
            FallbackProof<P, F>,
        >,
    > {
        if overflow.wots.is_none() && overflow.fallback.is_none() {
            return None;
        }
        let wots = match overflow.wots {
            Some(c) => Some(self.counter.prove_certificate(c)?),
            None => None,
        };
        let fallback = overflow
            .fallback
            .map(|certificate| FallbackProof::new(self.roster.clone(), certificate));
        Some(fallback::Certificate { wots, fallback })
    }

    /// Attaches membership evidence to a full consensus certificate without verifying signatures.
    pub fn prove(
        &self,
        certificate: Certificate<
            <S::Notarize as Notarizer>::Cert,
            quasi_consensus::Certificate<S::Quasi, S::QuasiLayout>,
            fallback::Certificate<
                wots_consensus::Certificate<S::Counter, S::CounterLayout>,
                individual::Certificate<F::Signature>,
            >,
        >,
    ) -> Option<LightCertificate<P, S, F>> {
        match certificate {
            Certificate::Notarize(cert) => {
                NotarizeEngineOf::<S>::prove_certificate(&self.notarize, cert)
                    .map(Certificate::Notarize)
            }
            Certificate::Quasi(cert) => self.quasi.prove_certificate(cert).map(Certificate::Quasi),
            Certificate::Overflow(overflow) => {
                self.prove_overflow(overflow).map(Certificate::Overflow)
            }
            Certificate::HybridNotarize(notarize, overflow) => Some(Certificate::HybridNotarize(
                NotarizeEngineOf::<S>::prove_certificate(&self.notarize, notarize)?,
                self.prove_overflow(overflow)?,
            )),
            Certificate::HybridQuasi(quasi, overflow) => Some(Certificate::HybridQuasi(
                self.quasi.prove_certificate(quasi)?,
                self.prove_overflow(overflow)?,
            )),
        }
    }
}

/// Verifies light certificates against an authenticated [Checkpoint] and application namespace.
pub struct LightVerifier<P: PublicKey, S: Suite, F: PublicKey> {
    epoch: Epoch,
    horizon: ViewHorizon,
    participants: NonZeroU32,
    notarize:
        <NotarizeEngineOf<S> as super::private::NotarizeEngine<S::Notarize>>::LightVerifier<P>,
    quasi: quorum::AlignedLightVerifier<P, S::Quasi, S::QuasiLayout>,
    counter: counter::LightVerifier<P, S::Counter, S::CounterLayout>,
    roster_digest: S::Digest,
    fallback_ns: Namespace,
    _key: PhantomData<F>,
}

impl<P: PublicKey, S: Suite, F: PublicKey> Clone for LightVerifier<P, S, F> {
    fn clone(&self) -> Self {
        Self {
            epoch: self.epoch,
            horizon: self.horizon,
            participants: self.participants,
            notarize: self.notarize.clone(),
            quasi: self.quasi.clone(),
            counter: self.counter.clone(),
            roster_digest: self.roster_digest,
            fallback_ns: self.fallback_ns.clone(),
            _key: PhantomData,
        }
    }
}

impl<P: PublicKey, S: Suite, F: PublicKey> core::fmt::Debug for LightVerifier<P, S, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LightVerifier")
            .field("epoch", &self.epoch)
            .field("horizon", &self.horizon)
            .field("participants", &self.participants)
            .finish_non_exhaustive()
    }
}

impl<P: PublicKey, S: Suite, F: PublicKey> LightVerifier<P, S, F> {
    /// Opens a trusted [Checkpoint] produced by [Prover::checkpoint].
    pub fn new(
        base: &[u8],
        epoch: Epoch,
        checkpoint: Checkpoint<S::Digest>,
    ) -> Result<Self, Error> {
        let n = checkpoint.participants.get();
        check_config::<S>(checkpoint.participants, checkpoint.horizon)?;

        let (notarize_ns, quasi_ns, counter_ns, fallback_ns) =
            namespaces::<S>(base, epoch, checkpoint.horizon, &checkpoint.roster);
        let notarize = NotarizeEngineOf::<S>::new_light_verifier(
            notarize_ns.as_ref(),
            AlignedEpochCommitment {
                participants: checkpoint.participants,
                root: checkpoint.notarize,
            },
        )
        .ok_or(Error::UnsupportedNotarizeCommittee {
            participants: n,
            slots: <S::Notarize as Notarizer>::Layout::SLOTS,
        })?;
        let quasi = quorum::AlignedLightVerifier::new(
            quasi_ns.as_ref(),
            AlignedEpochCommitment {
                participants: checkpoint.participants,
                root: checkpoint.quasi,
            },
        )
        .ok_or(Error::UnsupportedQuasiCommittee {
            participants: n,
            slots: S::QuasiLayout::SLOTS,
        })?;
        let counter = counter::LightVerifier::new(
            counter_ns.as_ref(),
            EpochCommitment {
                participants: checkpoint.participants,
                root: checkpoint.counter,
            },
        );
        Ok(Self {
            epoch,
            horizon: checkpoint.horizon,
            participants: checkpoint.participants,
            notarize,
            quasi,
            counter,
            roster_digest: checkpoint.roster,
            fallback_ns: Namespace::new(fallback_ns.as_ref()),
            _key: PhantomData,
        })
    }

    /// Returns the authenticated Tier-1 aligned view horizon (`H1`).
    pub const fn horizon(&self) -> ViewHorizon {
        self.horizon
    }
}

impl<P: PublicKey, S: Suite, F: PublicKey> UnboundedCodec for LightVerifier<P, S, F> {
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl<P: PublicKey, S: Suite, F: PublicKey> Verifier for LightVerifier<P, S, F> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = LightCertificate<P, S, F>;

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
        let n = self.participants.get() as usize;
        let roster_domain = NotarizeEngineOf::<S>::ROSTER_DOMAIN;
        let mut valid = vec![false; certificates.len()];
        let mut notarize_indices = Vec::new();
        let mut notarize_batch = Vec::new();
        let mut quasi_indices = Vec::new();
        let mut quasi_batch = Vec::new();
        let mut counter_indices = Vec::new();
        let mut counter_batch = Vec::new();

        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new(self.epoch, self.horizon, *subject) else {
                continue;
            };
            match (route, certificate) {
                (Route::Notarize(slot), Certificate::Notarize(cert)) => {
                    if !NotarizeEngineOf::<S>::light_cert_slots_match(cert, slot)
                        || quorum_three(
                            self.participants,
                            Some(NotarizeEngineOf::<S>::light_cert_signers(cert)),
                            None,
                            None,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    valid[i] = true;
                    notarize_indices.push(i);
                    notarize_batch.push((*subject, cert));
                }
                (Route::Quasi(slot), Certificate::Quasi(cert)) => {
                    if !cert.certificate.signatures().iter().all(|s| s.slot == slot)
                        || quorum_three(
                            self.participants,
                            Some(cert.certificate.signers()),
                            None,
                            None,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    valid[i] = true;
                    quasi_indices.push(i);
                    quasi_batch.push((*subject, cert));
                }
                (_, Certificate::Overflow(cert)) => {
                    let wots = cert.wots.as_ref();
                    let fb = cert.fallback.as_ref();
                    if quorum_three(
                        self.participants,
                        None,
                        wots.map(|c| c.certificate.signers()),
                        fb.map(|c| c.certificate().signers()),
                    )
                    .is_err()
                    {
                        continue;
                    }
                    if let Some(proof) = fb
                        && !proof.verify_with::<S::Hasher, _>(
                            n,
                            roster_domain,
                            &self.roster_digest,
                            &self.fallback_ns,
                            *subject,
                        )
                    {
                        continue;
                    }
                    valid[i] = true;
                    if let Some(c) = wots {
                        counter_indices.push(i);
                        counter_batch.push((*subject, c));
                    }
                }
                (Route::Notarize(slot), Certificate::HybridNotarize(notarize, overflow)) => {
                    let wots = overflow.wots.as_ref();
                    let fb = overflow.fallback.as_ref();
                    if (wots.is_none() && fb.is_none())
                        || !NotarizeEngineOf::<S>::light_cert_slots_match(notarize, slot)
                        || quorum_three(
                            self.participants,
                            Some(NotarizeEngineOf::<S>::light_cert_signers(notarize)),
                            wots.map(|c| c.certificate.signers()),
                            fb.map(|c| c.certificate().signers()),
                        )
                        .is_err()
                    {
                        continue;
                    }
                    if let Some(proof) = fb
                        && !proof.verify_with::<S::Hasher, _>(
                            n,
                            roster_domain,
                            &self.roster_digest,
                            &self.fallback_ns,
                            *subject,
                        )
                    {
                        continue;
                    }
                    valid[i] = true;
                    notarize_indices.push(i);
                    notarize_batch.push((*subject, notarize));
                    if let Some(c) = wots {
                        counter_indices.push(i);
                        counter_batch.push((*subject, c));
                    }
                }
                (Route::Quasi(slot), Certificate::HybridQuasi(quasi, overflow)) => {
                    let wots = overflow.wots.as_ref();
                    let fb = overflow.fallback.as_ref();
                    if (wots.is_none() && fb.is_none())
                        || !quasi
                            .certificate
                            .signatures()
                            .iter()
                            .all(|s| s.slot == slot)
                        || quorum_three(
                            self.participants,
                            Some(quasi.certificate.signers()),
                            wots.map(|c| c.certificate.signers()),
                            fb.map(|c| c.certificate().signers()),
                        )
                        .is_err()
                    {
                        continue;
                    }
                    if let Some(proof) = fb
                        && !proof.verify_with::<S::Hasher, _>(
                            n,
                            roster_domain,
                            &self.roster_digest,
                            &self.fallback_ns,
                            *subject,
                        )
                    {
                        continue;
                    }
                    valid[i] = true;
                    quasi_indices.push(i);
                    quasi_batch.push((*subject, quasi));
                    if let Some(c) = wots {
                        counter_indices.push(i);
                        counter_batch.push((*subject, c));
                    }
                }
                _ => {}
            }
        }

        if !notarize_batch.is_empty() {
            let results = NotarizeEngineOf::<S>::verify_light_certificates_partial(
                &self.notarize,
                rng,
                &notarize_batch,
                strategy,
            );
            for (idx, ok) in notarize_indices.into_iter().zip(results) {
                valid[idx] &= ok;
            }
        }
        if !quasi_batch.is_empty() {
            let results = self
                .quasi
                .verify_certificates_with::<Part, _>(&quasi_batch, strategy);
            for (idx, ok) in quasi_indices.into_iter().zip(results) {
                valid[idx] &= ok;
            }
        }
        if !counter_batch.is_empty() {
            let results = self
                .counter
                .verify_certificates(rng, &counter_batch, strategy);
            for (idx, ok) in counter_indices.into_iter().zip(results) {
                valid[idx] &= ok;
            }
        }
        valid
    }

    fn max_certificate_size(participants: u32) -> usize {
        let notarize = NotarizeEngineOf::<S>::max_light_certificate_size::<P>(participants);
        let quasi =
            quorum::AlignedLightVerifier::<P, S::Quasi, S::QuasiLayout>::max_certificate_size(
                participants,
            );
        let counter =
            counter::LightVerifier::<P, S::Counter, S::CounterLayout>::max_certificate_size(
                participants,
            );
        let fallback = FallbackProof::<P, F>::max_encode_size(participants);
        let overflow = 2usize.saturating_add(counter.saturating_add(fallback));
        1usize.saturating_add(max(notarize, quasi).saturating_add(overflow))
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants.get() as usize
    }
}
