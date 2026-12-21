//! Sign and verify Simplex votes under the schedule for one epoch.

use super::{Certificate, Fallback, Proof, Route, namespaces, roster_commitment};
use crate::{
    simplex::{
        scheme::{Namespace, wots_c::Scheme as Wots},
        types::Subject,
    },
    types::Epoch,
};
use commonware_codec::types::lazy::Lazy;
use commonware_cryptography::{
    Digest, PublicKey, Signer,
    certificate::{
        AssemblyError, Attestation, Attester, Membership, Roster, Signer as _, StatefulSigner,
        UnboundedCodec, Verification, Verifier, individual, verify_then_assemble,
    },
};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig, EpochRoots, EpochTree, SlotSigner, VoteSignature},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1,
    iter::NonEmpty,
    ordered::{BiMap, Set},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{collections::BTreeSet, fmt, sync::Arc};

type SharedSigner<P, V, E> = Arc<Mutex<SlotSigner<P, V, E, Namespace>>>;

/// A Simplex committee with one fallback key per member. Use the public key type of
/// the fallback signer `K` for [super::LightVerifier].
#[derive(Clone)]
pub struct Scheme<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> {
    epoch: Epoch,
    pub(super) wots: Wots<P, V, E>,
    pub(super) fallback: Arc<Fallback<P, K>>,
    pub(super) assigned: Option<SharedSigner<P, V, E>>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> fmt::Debug for Scheme<P, V, E, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scheme")
            .field("epoch", &self.epoch)
            .field("committee_size", &self.participants().len())
            .field("me", &self.me())
            .finish_non_exhaustive()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> Scheme<P, V, E, K> {
    /// Builds a signer only if both keys belong to the same registered participant.
    pub fn signer(
        base: &[u8],
        epoch: Epoch,
        roots: BiMap<P, EpochRoots<V, E>>,
        roster: BiMap<P, K::PublicKey>,
        tree: EpochTree<V, E>,
        key: K,
    ) -> Option<Self> {
        Self::new(base, epoch, roots, roster, Some((tree, key)))
    }

    /// Builds a verifier from two authenticated registrations for the same committee.
    pub fn verifier(
        base: &[u8],
        epoch: Epoch,
        roots: BiMap<P, EpochRoots<V, E>>,
        roster: BiMap<P, K::PublicKey>,
    ) -> Option<Self> {
        Self::new(base, epoch, roots, roster, None)
    }

    fn new(
        base: &[u8],
        epoch: Epoch,
        roots: BiMap<P, EpochRoots<V, E>>,
        roster: BiMap<P, K::PublicKey>,
        local: Option<(EpochTree<V, E>, K)>,
    ) -> Option<Self> {
        // Both schemes must give every signer index the same meaning.
        if E::SLOTS < 2 || roots.is_empty() || roots.keys() != roster.keys() {
            return None;
        }
        let digest = roster_commitment::<V::Hasher>(&roster);
        let (wots_ns, fallback_ns) = namespaces::<V, E>(base, epoch, &digest);

        // Both local keys must identify the same validator.
        let (assigned, fallback) = if let Some((tree, key)) = local {
            let signer = SlotSigner::new(&wots_ns, &roots, tree)?;
            let fallback = Fallback::signer(&fallback_ns, roster, key)?;
            if signer.index() != fallback.me()?.signer()? {
                return None;
            }
            (Some(Arc::new(Mutex::new(signer))), fallback)
        } else {
            (None, Fallback::verifier(&fallback_ns, roster))
        };
        Some(Self {
            epoch,
            wots: Wots::verifier(&wots_ns, roots),
            fallback: Arc::new(fallback),
            assigned,
        })
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> Roster for Scheme<P, V, E, K> {
    type Name = P;

    fn me(&self) -> Option<Membership> {
        self.fallback.me()
    }

    fn participants(&self) -> &Set<P> {
        self.wots.participants()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> UnboundedCodec for Scheme<P, V, E, K> {
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> Verifier for Scheme<P, V, E, K> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate =
        Certificate<consensus::Certificate<V, E>, individual::Certificate<K::Signature>>;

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
        // The signed view fixes the scheme and the exact slot for every signer.
        let mut valid = vec![false; certificates.len()];
        let mut indices = Vec::new();
        let mut batch = Vec::new();
        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let route = Route::new::<E, _>(self.epoch, *subject);
            match (route, certificate.proof()) {
                (Some(Route::Wots(slot)), Some(Proof::Wots(c)))
                    if c.signatures.iter().all(|s| s.slot == slot) =>
                {
                    indices.push(i);
                    batch.push((*subject, c));
                }
                (Some(Route::Fallback), Some(Proof::Fallback(c))) => {
                    valid[i] = self.fallback.verify_certificate(rng, *subject, c, strategy);
                }
                _ => {}
            }
        }

        // Pool all remaining WOTS+C chains and restore the original input order.
        let results = self.wots.verify_certificates(rng, &batch, strategy);
        for (index, ok) in indices.into_iter().zip(results) {
            valid[index] = ok;
        }
        valid
    }

    fn max_certificate_size(participants: u32) -> usize {
        2 + Wots::<P, V, E>::max_certificate_size(participants)
            + Fallback::<P, K>::max_certificate_size(participants)
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants().len()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> StatefulSigner for Scheme<P, V, E, K> {
    fn sign_after<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        _finalized: u64,
    ) -> Option<Attestation<Self>> {
        match Route::new::<E, _>(self.epoch, subject)? {
            Route::Wots(slot) => {
                let mut signer = self.assigned.as_ref()?.lock();
                Some(Attestation {
                    signer: signer.index(),
                    signature: Proof::Wots(signer.sign(slot, subject)?).into(),
                })
            }
            Route::Fallback => {
                let att = self.fallback.sign(subject)?;
                Some(Attestation {
                    signer: att.signer,
                    signature: Proof::Fallback(att.signature.get()?.clone()).into(),
                })
            }
        }
    }

    fn apply_signature(&self, signature: &Lazy<Self::Signature>) -> Option<u64> {
        // Retired views cannot request their slots again, so no journal section needs pinning.
        let signer = self.assigned.as_ref()?;
        if let Proof::Wots(vote) = signature
            .get()
            .expect("the journaled signature must decode")
        {
            signer.lock().mark_spent(vote.slot);
        }
        None
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> Attester for Scheme<P, V, E, K> {
    type Signature = Proof<VoteSignature<V, E>, K::Signature>;

    fn verify_attestation<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool {
        let signer = attestation.signer;
        match (
            Route::new::<E, _>(self.epoch, subject),
            attestation.signature.get(),
        ) {
            (Some(Route::Wots(slot)), Some(Proof::Wots(s))) if s.slot == slot => {
                self.wots.verify_attestation(
                    rng,
                    subject,
                    &Attestation {
                        signer,
                        signature: s.clone().into(),
                    },
                    strategy,
                )
            }
            (Some(Route::Fallback), Some(Proof::Fallback(s))) => self.fallback.verify_attestation(
                rng,
                subject,
                &Attestation {
                    signer,
                    signature: s.clone().into(),
                },
                strategy,
            ),
            _ => false,
        }
    }

    fn verify_attestations<R, D, I>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
    {
        let mut invalid = BTreeSet::new();
        let mut batch = Vec::new();
        let mut verified = Vec::new();
        let route = Route::new::<E, _>(self.epoch, subject);
        for att in attestations {
            match (route, att.signature.get()) {
                (Some(Route::Wots(slot)), Some(Proof::Wots(s))) if s.slot == slot => {
                    batch.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (Some(Route::Fallback), Some(Proof::Fallback(_)))
                    if self.verify_attestation(rng, subject, &att, strategy) =>
                {
                    verified.push(att);
                }
                _ => {
                    invalid.insert(att.signer);
                }
            }
        }

        // Only WOTS+C votes allowed by the schedule can contribute to the batch.
        if !batch.is_empty() {
            let result = self.wots.verify_attestations(rng, subject, batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("a verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Wots(vote.clone()).into(),
                }
            }));
        }
        Verification::new(verified, invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator,
        J: IntoIterator<Item = &'a Attestation<Self>>,
    {
        verify_then_assemble(self, rng, subject, pending, verified, strategy)
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        // Assembly has no subject. Verification checks the schedule for every signer.
        let mut wots = Vec::new();
        let mut fallback = Vec::new();
        for att in attestations {
            match att.signature.get() {
                Some(Proof::Wots(s)) => {
                    wots.push(Attestation::<Wots<P, V, E>> {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                Some(Proof::Fallback(s)) => {
                    fallback.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                None => return Err(AssemblyError::MalformedSignature(att.signer)),
            }
        }

        // A mixture cannot certify one subject. Without the subject we cannot blame a signer.
        if !wots.is_empty() && !fallback.is_empty() {
            return Err(AssemblyError::RecoveryFailed);
        }
        let wots = NonEmpty::try_new(wots.into_iter())
            .map(|items| self.wots.assemble(items, strategy))
            .transpose()?;
        let fallback = NonEmpty::try_new(fallback.into_iter())
            .map(|items| self.fallback.assemble(items, strategy))
            .transpose()?;
        Ok(Certificate { wots, fallback })
    }

    fn is_attributable() -> bool {
        true
    }

    fn is_batchable() -> bool {
        true
    }
}
