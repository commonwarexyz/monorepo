//! Light-client checkpoints, provers, and verifiers for Simplex QUASI suites.
//!
//! A [Checkpoint] commits to both one-time super-trees and the fallback roster in 100 bytes:
//!
//! ```text
//! Checkpoint<D> = (participants, notarize, decision, roster)
//!                  4 B           32 B      32 B      32 B
//! ```
//!
//! - One-time certificates open a chunk-major super-tree at one chunk because every vote shares
//!   one slot. Unregistered validators hash to empty chunk leaves.
//! - Certificates with a fallback signature carry the full roster in a [fallback::Proof].
//! - Authenticate a [Checkpoint] together with the epoch, application namespace, suite, and
//!   fallback algorithm before calling [LightVerifier::new].

use super::{
    Certificate, Error, ROSTER_DOMAIN, Registration, Scheme, Suite,
    proof::OneTime,
    roster_commitment,
    route::{Namespaces, Route, SplitRegistrations, namespaces, split_registrations},
    suite::{EngineOf, cert, private::Engine},
};
use crate::{
    simplex::{
        scheme::{Namespace, fallback},
        types::Subject,
    },
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{
    Digest, PublicKey, Signer, Verifier as CryptoVerifier,
    certificate::{UnboundedCodec, Verifier, individual},
};
use commonware_cryptography_quasi::consensus::{self as quasi_consensus, EpochConfig as _};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1, Widen, max,
    ordered::{BiMap, Map},
};
use rand_core::CryptoRng;
use std::{marker::PhantomData, num::NonZeroU32};

/// Full certificate for a Simplex QUASI [Suite] with fallback key `F`.
pub type FullCertificate<S, F> = Certificate<
    <S as Suite>::NotarizeCertificate,
    quasi_consensus::Certificate<<S as Suite>::Decision, <S as Suite>::DecisionLayout>,
    individual::Certificate<<F as CryptoVerifier>::Signature>,
>;

/// Epoch-boundary light-client checkpoint for a Simplex QUASI [Suite].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Checkpoint<D: Digest> {
    /// Number of validators in the committee.
    pub participants: NonZeroU32,
    /// `Notarize` aligned chunk-major super-root (WOTS+C or Salted Sugar-QUASI).
    pub notarize: D,
    /// Deterministic QUASI aligned chunk-major super-root.
    pub decision: D,
    /// Commitment to the ordered `(identity, fallback_key)` roster.
    pub roster: D,
}

impl<D: Digest> Write for Checkpoint<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.participants.write(buf);
        self.notarize.write(buf);
        self.decision.write(buf);
        self.roster.write(buf);
    }
}

impl<D: Digest> Read for Checkpoint<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let participants = NonZeroU32::read(buf)?;
        let notarize = D::read(buf)?;
        let decision = D::read(buf)?;
        let roster = D::read(buf)?;
        Ok(Self {
            participants,
            notarize,
            decision,
            roster,
        })
    }
}

impl<D: Digest> FixedSize for Checkpoint<D> {
    const SIZE: usize = NonZeroU32::SIZE + 3 * D::SIZE;
}

/// Self-contained light certificate for a Simplex QUASI [Suite].
pub type LightCertificate<P, S, F> = Certificate<
    <S as Suite>::NotarizeLightCertificate<P>,
    quasi_consensus::LightCertificate<P, <S as Suite>::Decision, <S as Suite>::DecisionLayout>,
    fallback::Proof<P, F>,
>;

/// Attaches light-client proofs to the full certificates of one epoch.
#[derive(Clone, Debug)]
pub struct Prover<P: PublicKey, S: Suite, F: PublicKey> {
    notarize: <EngineOf<S> as Engine<S>>::SuperTree<P>,
    decision: quasi_consensus::EpochSuperTree<P, S::Decision, S::DecisionLayout>,
    roster: BiMap<P, F>,
}

impl<P: PublicKey, S: Suite, K: Signer> Scheme<P, S, K> {
    /// Builds the epoch super-trees that back light-client proofs.
    pub fn prover(&self, strategy: &impl Strategy) -> Option<Prover<P, S, K::PublicKey>> {
        Some(Prover {
            notarize: EngineOf::<S>::super_tree(&self.notarize, strategy)?,
            decision: self.decision.epoch_super_tree(strategy)?,
            roster: self.fallback.roster().clone(),
        })
    }
}

impl<P: PublicKey, S: Suite, F: PublicKey> Prover<P, S, F> {
    /// Builds a prover directly from public epoch registrations without requiring a signing key.
    ///
    /// Returns the same committee and duplicate-registration errors as [Scheme::verifier].
    pub fn new(
        participants: Map<P, Registration<S, F>>,
        strategy: &impl Strategy,
    ) -> Result<Self, Error> {
        // Validate committee soundness and split registrations by role.
        let SplitRegistrations {
            notarize_roots,
            decision_roots,
            fallback_keys,
            ..
        } = split_registrations::<P, S, F>(participants)?;

        // Committee soundness is already checked, so a failed build means duplicate roots or
        // allocation limits.
        let notarize = EngineOf::<S>::build_super_tree(&notarize_roots, strategy)
            .ok_or(Error::DuplicateRegistration)?;
        let decision = quasi_consensus::EpochSuperTree::build(&decision_roots, strategy)
            .ok_or(Error::DuplicateRegistration)?;
        Ok(Self {
            notarize,
            decision,
            roster: fallback_keys,
        })
    }

    /// Returns the ordered `(identity, fallback key)` roster.
    pub const fn roster(&self) -> &BiMap<P, F> {
        &self.roster
    }

    /// Returns the 100-byte epoch-boundary [Checkpoint] for light clients.
    ///
    /// Authenticate the checkpoint together with the epoch, application namespace, suite, and
    /// fallback algorithm.
    pub fn checkpoint(&self) -> Checkpoint<S::Digest> {
        let notarize = EngineOf::<S>::super_tree_commitment(&self.notarize);
        let decision = self.decision.commitment();
        assert_eq!(
            notarize.participants, decision.participants,
            "super-tree participant counts must match"
        );
        Checkpoint {
            participants: notarize.participants,
            notarize: notarize.root,
            decision: decision.root,
            roster: roster_commitment::<S>(&self.roster),
        }
    }

    /// Attaches membership evidence without checking signatures or quorum.
    ///
    /// Returns `None` if a one-time part cannot open the super-tree or a fallback part is
    /// empty, has the wrong committee width, or has a mismatched signature count.
    pub fn prove(&self, certificate: FullCertificate<S, F>) -> Option<LightCertificate<P, S, F>> {
        // Open registered roots for the one-time part if present.
        let (one_time, fallback) = certificate.into_parts();
        let one_time = match one_time {
            Some(OneTime::Notarize(cert)) => Some(OneTime::Notarize(
                EngineOf::<S>::prove_certificate(&self.notarize, cert)?,
            )),
            Some(OneTime::Decision(cert)) => {
                Some(OneTime::Decision(self.decision.prove_certificate(cert)?))
            }
            None => None,
        };

        // Include the fallback roster only when a fallback part is present.
        let fallback = match fallback {
            Some(cert) => Some(fallback::Proof::new(self.roster.clone(), cert)?),
            None => None,
        };
        Some(Certificate::from_parts(one_time, fallback))
    }
}

/// Verifies light certificates against a trusted [Checkpoint] and namespace.
#[derive(Clone, Debug)]
pub struct LightVerifier<P: PublicKey, S: Suite, F: PublicKey> {
    epoch: Epoch,
    checkpoint: Checkpoint<S::Digest>,
    notarize: <EngineOf<S> as Engine<S>>::LightVerifier<P>,
    decision: cert::LightVerifier<P, S::Decision, S::DecisionLayout>,
    fallback_ns: Namespace,
    _key: PhantomData<F>,
}

impl<P: PublicKey, S: Suite, F: PublicKey> LightVerifier<P, S, F> {
    /// Opens a trusted [Checkpoint] produced by [Prover::checkpoint].
    ///
    /// Returns [Error::UnsupportedNotarizeCommittee] or [Error::UnsupportedDecisionCommittee] if
    /// `checkpoint.participants` is not sound for the suite.
    pub fn new(
        base: &[u8],
        epoch: Epoch,
        checkpoint: Checkpoint<S::Digest>,
    ) -> Result<Self, Error> {
        const {
            assert!(
                S::DecisionLayout::SLOTS >= 2,
                "decision layout must have at least two slots"
            );
        }

        // Bind each role to the epoch, suite parameters, and fallback roster.
        let n = checkpoint.participants.get();
        let Namespaces {
            notarize: notarize_ns,
            decision: decision_ns,
            fallback: fallback_ns,
        } = namespaces::<S>(base, epoch, &checkpoint.roster);

        // Open one light verifier per one-time role against its super-root.
        let notarize = EngineOf::<S>::new_light_verifier(
            notarize_ns.as_ref(),
            quasi_consensus::EpochCommitment {
                participants: checkpoint.participants,
                root: checkpoint.notarize,
            },
        )
        .ok_or(Error::UnsupportedNotarizeCommittee {
            participants: n,
            slots: S::NotarizeLayout::SLOTS,
        })?;
        let decision = cert::LightVerifier::new(
            decision_ns.as_ref(),
            quasi_consensus::EpochCommitment {
                participants: checkpoint.participants,
                root: checkpoint.decision,
            },
        )
        .ok_or(Error::UnsupportedDecisionCommittee {
            participants: n,
            slots: S::DecisionLayout::SLOTS,
        })?;
        Ok(Self {
            epoch,
            checkpoint,
            notarize,
            decision,
            fallback_ns: Namespace::new(fallback_ns.as_ref()),
            _key: PhantomData,
        })
    }

    /// Returns the epoch authenticated by this verifier.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Returns the trusted epoch-boundary [Checkpoint].
    pub const fn checkpoint(&self) -> Checkpoint<S::Digest> {
        self.checkpoint
    }
}

impl<P: PublicKey, S: Suite, F: PublicKey> UnboundedCodec for LightVerifier<P, S, F> {
    fn certificate_codec_config_unbounded() -> usize {
        Widen::widen(u32::MAX)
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
        let participants = self.checkpoint.participants;
        let mut valid = vec![false; certificates.len()];
        let mut notarize_indices = Vec::new();
        let mut notarize_batch = Vec::new();
        let mut decision_indices = Vec::new();
        let mut decision_batch = Vec::new();

        // Check each certificate's route, slots, quorum, and fallback part, and queue its
        // one-time part by role.
        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<S, _>(self.epoch, *subject) else {
                continue;
            };
            let Some((one_time, fb)) = route.accepts_certificate::<S, _, _, _>(
                participants,
                certificate,
                EngineOf::<S>::inner_certificate::<P>,
                |d| &d.certificate,
                |f| f.certificate().signers(),
            ) else {
                continue;
            };
            if let Some(proof) = fb
                && !proof.verify::<S::Hasher, _>(
                    ROSTER_DOMAIN,
                    &self.checkpoint.roster,
                    &self.fallback_ns,
                    *subject,
                )
            {
                continue;
            }

            valid[i] = true;
            match one_time {
                Some(OneTime::Notarize(c)) => {
                    notarize_indices.push(i);
                    notarize_batch.push((*subject, c));
                }
                Some(OneTime::Decision(c)) => {
                    decision_indices.push(i);
                    decision_batch.push((*subject, c));
                }
                None => {}
            }
        }

        // Verify each one-time role as one batch. A certificate is valid only if every part
        // verifies.
        if !notarize_batch.is_empty() {
            let results = EngineOf::<S>::verify_light_certificates(
                &self.notarize,
                rng,
                &notarize_batch,
                strategy,
            );
            for (idx, ok) in notarize_indices.into_iter().zip(results) {
                valid[idx] &= ok;
            }
        }
        if !decision_batch.is_empty() {
            let results = self
                .decision
                .verify_certificates(rng, &decision_batch, strategy);
            for (idx, ok) in decision_indices.into_iter().zip(results) {
                valid[idx] &= ok;
            }
        }
        valid
    }

    fn max_certificate_size(participants: u32) -> usize {
        let notarize = EngineOf::<S>::max_light_certificate_size::<P>(participants);
        let decision =
            cert::LightVerifier::<P, S::Decision, S::DecisionLayout>::max_certificate_size(
                participants,
            );
        let fallback = fallback::Proof::<P, F>::max_encode_size(participants);
        1usize.saturating_add(max(notarize, decision).saturating_add(fallback))
    }

    fn certificate_codec_config(&self) -> usize {
        self.decision.certificate_codec_config()
    }
}
