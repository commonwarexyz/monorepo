//! Sign and verify Simplex votes under the schedule for one epoch.

use super::{
    Certificate, Fallback, Part, Policy, Proof, Route, namespaces, proof::quorum, roster_commitment,
};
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
use std::{collections::BTreeSet, fmt, num::NonZeroU32, sync::Arc};

type SharedSigner<P, V, E> = Arc<Mutex<SlotSigner<P, V, E, Namespace>>>;

/// A Simplex committee with one fallback key per member. Use the public key type of
/// the fallback signer `K` for [super::LightVerifier].
#[derive(Clone)]
pub struct Scheme<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> {
    epoch: Epoch,
    policy: Policy,
    committee_size: NonZeroU32,
    pub(super) wots: Wots<P, V, E>,
    pub(super) fallback: Arc<Fallback<P, K>>,
    pub(super) assigned: Option<SharedSigner<P, V, E>>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> fmt::Debug for Scheme<P, V, E, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scheme")
            .field("epoch", &self.epoch)
            .field("policy", &self.policy)
            .field("committee_size", &self.committee_size)
            .field("me", &self.me())
            .finish_non_exhaustive()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> Scheme<P, V, E, K> {
    /// Builds a signer only if both keys belong to the same registered participant.
    pub fn signer(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        roots: BiMap<P, EpochRoots<V, E>>,
        roster: BiMap<P, K::PublicKey>,
        tree: EpochTree<V, E>,
        key: K,
    ) -> Option<Self> {
        Self::new(base, epoch, policy, roots, roster, Some((tree, key)))
    }

    /// Builds a verifier from two authenticated registrations for the same committee.
    pub fn verifier(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        roots: BiMap<P, EpochRoots<V, E>>,
        roster: BiMap<P, K::PublicKey>,
    ) -> Option<Self> {
        Self::new(base, epoch, policy, roots, roster, None)
    }

    /// The next counter slot, including after exhaustion. Fixed schedules and
    /// verification-only instances have no signing counter.
    pub fn next_slot(&self) -> Option<u64> {
        self.wots.next_slot()
    }

    fn new(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        roots: BiMap<P, EpochRoots<V, E>>,
        roster: BiMap<P, K::PublicKey>,
        local: Option<(EpochTree<V, E>, K)>,
    ) -> Option<Self> {
        // Both schemes must give every signer index the same meaning.
        let committee_size = NonZeroU32::new(roots.len().try_into().ok()?)?;
        if E::SLOTS < 2 || roots.keys() != roster.keys() {
            return None;
        }
        let digest = roster_commitment::<V::Hasher>(&roster);
        let (wots_ns, fallback_ns) = namespaces::<V, E>(base, epoch, policy, &digest);

        // The policy gives exactly one signer ownership of the tree.
        let (wots, assigned, fallback) = if let Some((tree, key)) = local {
            if tree.max_slots() != E::SLOTS {
                return None;
            }
            let fallback = Fallback::signer(&fallback_ns, roster, key)?;
            let index = fallback.me()?.signer()?;
            match policy {
                Policy::Assigned => {
                    let signer = SlotSigner::new(&wots_ns, &roots, tree)?;
                    if signer.index() != index {
                        return None;
                    }
                    (
                        Wots::verifier(&wots_ns, roots),
                        Some(Arc::new(Mutex::new(signer))),
                        fallback,
                    )
                }
                Policy::Counter => {
                    let wots = Wots::signer(&wots_ns, roots, tree)?;
                    if wots.me()?.signer()? != index {
                        return None;
                    }
                    (wots, None, fallback)
                }
            }
        } else {
            (
                Wots::verifier(&wots_ns, roots),
                None,
                Fallback::verifier(&fallback_ns, roster),
            )
        };
        Some(Self {
            epoch,
            policy,
            committee_size,
            wots,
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

    fn prefers_certificate_batches(&self) -> bool {
        // Pool WOTS+C chains across certificates even when some votes use fallback keys.
        self.wots.prefers_certificate_batches()
    }

    fn verify_certificates<'a, R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        certificates: &[(Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        // Check the schedule and count distinct signers before verifying signatures.
        let mut valid = vec![false; certificates.len()];
        let mut indices = Vec::new();
        let mut batch = Vec::new();
        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<E, _>(self.policy, self.epoch, *subject) else {
                continue;
            };
            let fallback = certificate.fallback.as_ref();
            if !route.accepts_certificate(
                self.committee_size,
                certificate.wots.as_ref(),
                fallback.map(individual::Certificate::signers),
            ) {
                continue;
            }
            if let Some(c) = fallback
                && !self.fallback.verify_certificate(rng, *subject, c, strategy)
            {
                continue;
            }
            if let Some(c) = &certificate.wots {
                indices.push(i);
                batch.push((*subject, c));
            } else {
                valid[i] = true;
            }
        }

        // Pool all remaining WOTS+C chains and restore the original input order.
        let results = self
            .wots
            .generic
            .verify_certificates::<Part, _, _>(batch, strategy);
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
        finalized: u64,
    ) -> Option<Attestation<Self>> {
        let route = Route::new::<E, _>(self.policy, self.epoch, subject)?;

        // Finalize and Nullify share one slot, so signing either excludes the other.
        if self.policy == Policy::Assigned
            && let Some(slot) = route.assigned
        {
            let mut signer = self.assigned.as_ref()?.lock();
            return Some(Attestation {
                signer: signer.index(),
                signature: Proof::Wots(signer.sign(slot, subject)?).into(),
            });
        }

        // A jump can leave earlier certifications pending. Only finalization
        // retires every vote that still requires a one-time key.
        //
        //   16 slots, last finalized    vote           signing key
        //              7                Nullify(10)    fallback
        //              7                Finalize(8)    WOTS+C
        //              8                Nullify(10)    WOTS+C if available, else fallback
        if self.policy == Policy::Counter
            && (!route.accepts_fallback() || finalized >= (E::SLOTS / 2) as u64)
            && let Some(att) = self.wots.sign_after(subject, finalized)
        {
            return Some(Attestation {
                signer: att.signer,
                signature: Proof::Wots(att.signature.get()?.clone()).into(),
            });
        }

        // Exhaustion alone never authorizes fallback for an earlier subject.
        if !route.accepts_fallback() {
            return None;
        }
        let att = self.fallback.sign(subject)?;
        Some(Attestation {
            signer: att.signer,
            signature: Proof::Fallback(att.signature.get()?.clone()).into(),
        })
    }

    fn apply_signature(&self, signature: &Lazy<Self::Signature>) -> Option<u64> {
        // Verifiers have no local slots. A fallback vote leaves the counter unchanged.
        self.me()?.signer()?;
        let proof = signature
            .get()
            .expect("the journaled signature must decode");
        let Proof::Wots(vote) = proof else {
            return None;
        };

        // Only a counter needs to pin a journal section after its view retires.
        if let Some(signer) = &self.assigned {
            signer.lock().mark_spent(vote.slot);
            return None;
        }
        let slot = u64::from(vote.slot);
        self.wots.recover_slot(slot);
        Some(slot)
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
            Route::new::<E, _>(self.policy, self.epoch, subject),
            attestation.signature.get(),
        ) {
            (Some(route), Some(Proof::Wots(s))) if route.accepts_wots(s.slot) => {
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
            (Some(route), Some(Proof::Fallback(s))) if route.accepts_fallback() => {
                self.fallback.verify_attestation(
                    rng,
                    subject,
                    &Attestation {
                        signer,
                        signature: s.clone().into(),
                    },
                    strategy,
                )
            }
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
        let route = Route::new::<E, _>(self.policy, self.epoch, subject);
        for att in attestations {
            match (route, att.signature.get()) {
                (Some(route), Some(Proof::Wots(s))) if route.accepts_wots(s.slot) => {
                    batch.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (Some(route), Some(Proof::Fallback(_)))
                    if route.accepts_fallback()
                        && self.verify_attestation(rng, subject, &att, strategy) =>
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

        // The parts sort their own signatures and reject unknown or repeated indices.
        let wots = NonEmpty::try_new(wots.into_iter())
            .map(|items| self.wots.generic.assemble::<_, Part, _>(items))
            .transpose()?;
        let fallback = NonEmpty::try_new(fallback.into_iter())
            .map(|items| self.fallback.assemble(items, strategy))
            .transpose()?;
        quorum(
            self.committee_size,
            wots.as_ref().map(|c| &c.signers),
            fallback.as_ref().map(individual::Certificate::signers),
        )?;
        Ok(Certificate { wots, fallback })
    }

    fn is_attributable() -> bool {
        true
    }

    fn is_batchable() -> bool {
        true
    }
}
