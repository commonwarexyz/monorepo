//! Signing, verification, quorum assembly, certificate shrinking, and replay.

use super::{
    Certificate, EngineOf, Error, Fallback, Keys, Namespaces, OneTime, Proof, ROSTER_DOMAIN,
    Registration, Route, Suite, cert, fallback, namespaces, private::Engine,
};
use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use commonware_codec::types::lazy::Lazy;
use commonware_cryptography::{
    Digest, PublicKey, Signer,
    certificate::{
        AssemblyError, Attestation, Attester, Membership, Roster, Signer as _, Signers,
        StatefulSigner, UnboundedCodec, Verification, Verifier, individual,
    },
};
use commonware_cryptography_quasi::consensus::{self as quasi_consensus, EpochConfig as _};
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults, N3f1, Participant, Widen,
    iter::NonEmpty,
    max,
    ordered::{BiMap, Map, Set},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    num::NonZeroU32,
    sync::Arc,
};

/// Shared slot-assigned `Notarize` signer.
type NotarizeSlotSigner<P, S> = Arc<Mutex<<EngineOf<S> as Engine<S>>::SlotSigner<P>>>;

/// Shared slot-assigned Deterministic QUASI signer.
type DecisionSlotSigner<P, S> = Arc<
    Mutex<
        quasi_consensus::SlotSigner<
            P,
            <S as Suite>::Decision,
            <S as Suite>::DecisionLayout,
            Namespace,
        >,
    >,
>;

/// Deterministic QUASI vote signature type for suite `S`.
type DecisionVote<S> =
    quasi_consensus::VoteSignature<<S as Suite>::Decision, <S as Suite>::DecisionLayout>;

/// Batch of verified or assembled one-time votes for one subject.
type OneTimeVotes<S> =
    OneTime<Vec<(Participant, <S as Suite>::NotarizeVote)>, Vec<(Participant, DecisionVote<S>)>>;

/// Simplex consensus scheme for suite `S` with identity keys `P` and stateless
/// fallback signer `K`.
#[derive(Clone)]
pub struct Scheme<P: PublicKey, S: Suite, K: Signer> {
    epoch: Epoch,
    committee_size: NonZeroU32,
    registered_notarize: usize,
    registered_decision: usize,
    pub(super) notarize: <EngineOf<S> as Engine<S>>::Verifier<P>,
    pub(super) decision: cert::QuorumVerifier<P, S::Decision, S::DecisionLayout>,
    pub(super) fallback: Arc<Fallback<P, K>>,
    notarize_signer: Option<NotarizeSlotSigner<P, S>>,
    decision_signer: Option<DecisionSlotSigner<P, S>>,
}

impl<P: PublicKey, S: Suite, K: Signer> fmt::Debug for Scheme<P, S, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scheme")
            .field("epoch", &self.epoch)
            .field("committee_size", &self.committee_size)
            .field("me", &self.me())
            .finish_non_exhaustive()
    }
}

impl<P: PublicKey, S: Suite, K: Signer> Scheme<P, S, K> {
    /// Builds a signing scheme for one registered participant.
    ///
    /// Pass full trees matching the participant's registered roots, or `None` to sign that role
    /// with the stateless fallback key. Returns any error from [Self::verifier], or
    /// [Error::InvalidKeys] if a tree is a prefix tree or the local keys do not match one
    /// registered participant.
    pub fn signer(
        base: &[u8],
        epoch: Epoch,
        participants: Map<P, Registration<S, K::PublicKey>>,
        keys: Keys<S, K>,
    ) -> Result<Self, Error> {
        Self::new(base, epoch, participants, Some(keys))
    }

    /// Builds a read-only verifier scheme for the registered committee.
    ///
    /// Returns [Error::InvalidCommitteeSize] if `participants` is empty or exceeds `u32::MAX`,
    /// [Error::UnsupportedNotarizeCommittee] or [Error::UnsupportedDecisionCommittee] if the
    /// committee is not sound for the suite, or [Error::DuplicateRegistration] if two validators
    /// share a root set or fallback key.
    pub fn verifier(
        base: &[u8],
        epoch: Epoch,
        participants: Map<P, Registration<S, K::PublicKey>>,
    ) -> Result<Self, Error> {
        Self::new(base, epoch, participants, None)
    }

    /// Opens a verifier or participant signer from epoch registrations.
    fn new(
        base: &[u8],
        epoch: Epoch,
        participants: Map<P, Registration<S, K::PublicKey>>,
        local: Option<Keys<S, K>>,
    ) -> Result<Self, Error> {
        let n_u32 = u32::try_from(participants.len()).map_err(|_| Error::InvalidCommitteeSize)?;
        let committee_size = NonZeroU32::new(n_u32).ok_or(Error::InvalidCommitteeSize)?;
        S::validate(committee_size)?;

        // Split the ordered registrations into per-role maps without re-sorting keys.
        let keys = participants.keys().clone();
        let mut registered_notarize = 0usize;
        let mut registered_decision = 0usize;
        let mut notarize_vals = Vec::with_capacity(keys.len());
        let mut decision_vals = Vec::with_capacity(keys.len());
        let mut fallback_vals = Vec::with_capacity(keys.len());
        for (_, reg) in participants {
            registered_notarize += usize::from(reg.notarize.is_some());
            registered_decision += usize::from(reg.decision.is_some());
            notarize_vals.push(reg.notarize);
            decision_vals.push(reg.decision);
            fallback_vals.push(reg.fallback);
        }
        let notarize_roots =
            Map::from_parts(keys.clone(), notarize_vals).expect("values must match key count");
        let decision_roots =
            Map::from_parts(keys.clone(), decision_vals).expect("values must match key count");
        let fallback_map =
            Map::from_parts(keys, fallback_vals).expect("values must match key count");
        let fallback_keys =
            BiMap::try_from(fallback_map).map_err(|_| Error::DuplicateRegistration)?;

        // Bind each role to the epoch, suite parameters, and fallback roster.
        let digest = fallback::roster_commitment::<S::Hasher>(ROSTER_DOMAIN, &fallback_keys);
        let Namespaces {
            notarize: notarize_ns,
            decision: decision_ns,
            fallback: fallback_ns,
        } = namespaces::<S>(base, epoch, &digest);

        let notarize = EngineOf::<S>::new_verifier(notarize_ns.as_ref(), notarize_roots)
            .ok_or(Error::DuplicateRegistration)?;
        let decision = cert::QuorumVerifier::new(decision_ns.as_ref(), decision_roots)
            .ok_or(Error::DuplicateRegistration)?;

        // Open the local keys. Each tree must be full and belong to the
        // participant that registered the fallback key.
        let (notarize_signer, decision_signer, fallback_scheme) = if let Some(keys) = local {
            let fb = Fallback::signer(fallback_ns.as_ref(), fallback_keys, keys.fallback)
                .ok_or(Error::InvalidKeys)?;
            let index = fb.me().and_then(|m| m.signer()).ok_or(Error::InvalidKeys)?;

            let notarize_signer = if let Some(tree) = keys.notarize {
                let signer = EngineOf::<S>::new_slot_signer(&notarize, tree, index)
                    .ok_or(Error::InvalidKeys)?;
                Some(Arc::new(Mutex::new(signer)))
            } else {
                None
            };

            let decision_signer = if let Some(tree) = keys.decision {
                if tree.max_slots() != S::DecisionLayout::SLOTS {
                    return Err(Error::InvalidKeys);
                }
                let signer = decision.slot_signer(tree).ok_or(Error::InvalidKeys)?;
                if signer.index() != index {
                    return Err(Error::InvalidKeys);
                }
                Some(Arc::new(Mutex::new(signer)))
            } else {
                None
            };

            (notarize_signer, decision_signer, fb)
        } else {
            (
                None,
                None,
                Fallback::verifier(fallback_ns.as_ref(), fallback_keys),
            )
        };

        Ok(Self {
            epoch,
            committee_size,
            registered_notarize,
            registered_decision,
            notarize,
            decision,
            fallback: Arc::new(fallback_scheme),
            notarize_signer,
            decision_signer,
        })
    }

    /// Signs `subject` with the stateless fallback key.
    fn sign_fallback<D: Digest>(&self, subject: Subject<'_, D>) -> Option<Attestation<Self>> {
        let att = self.fallback.sign(subject)?;
        Some(Attestation {
            signer: att.signer,
            signature: Proof::Fallback(att.signature.get()?.clone()).into(),
        })
    }

    /// Packs validated, disjoint votes into an exact-quorum certificate.
    ///
    /// One-time votes are preferred over fallback votes. Within each part, the
    /// lowest signer indices are kept.
    fn pack_quorum(
        &self,
        one_time: Option<OneTimeVotes<S>>,
        mut fallback: Vec<(Participant, Lazy<K::Signature>)>,
    ) -> Result<<Self as Verifier>::Certificate, AssemblyError> {
        let quorum_u32 = N3f1::quorum(self.committee_size);
        let quorum: usize = Widen::widen(quorum_u32);
        let one_time_avail = match &one_time {
            None => 0,
            Some(OneTime::Notarize(v)) => v.len(),
            Some(OneTime::Decision(v)) => v.len(),
        };
        let found = one_time_avail + fallback.len();
        if found < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum_u32,
                u32::try_from(found).expect("vote count below quorum must fit in u32"),
            ));
        }

        // Take one-time votes up to quorum, then only the fallback votes needed.
        let one_time_take = one_time_avail.min(quorum);
        let fallback_take = quorum - one_time_take;
        if fallback_take == 0 {
            fallback.clear();
        } else {
            fallback.sort_by_key(|(signer, _)| *signer);
            fallback.truncate(fallback_take);
        }

        let one_time = one_time.map(|votes| match votes {
            OneTime::Notarize(mut v) => {
                v.sort_by_key(|(signer, _)| *signer);
                v.truncate(one_time_take);
                OneTime::Notarize(v)
            }
            OneTime::Decision(mut v) => {
                v.sort_by_key(|(signer, _)| *signer);
                v.truncate(one_time_take);
                OneTime::Decision(v)
            }
        });
        self.build_certificate(one_time, fallback)
    }

    /// Encodes ordered, disjoint one-time and fallback entries into a certificate.
    fn build_certificate(
        &self,
        one_time: Option<OneTimeVotes<S>>,
        fallback: Vec<(Participant, Lazy<K::Signature>)>,
    ) -> Result<<Self as Verifier>::Certificate, AssemblyError> {
        let n = self.committee_size.get();
        let one_time_cert = match one_time {
            Some(OneTime::Notarize(votes)) if !votes.is_empty() => {
                let signers = Signers::new(n, votes.iter().map(|(s, _)| *s))?;
                let sigs = votes.into_iter().map(|(_, v)| v).collect();
                Some(OneTime::Notarize(EngineOf::<S>::new_certificate(
                    signers, sigs,
                )))
            }
            Some(OneTime::Decision(votes)) if !votes.is_empty() => {
                let signers = Signers::new(n, votes.iter().map(|(s, _)| *s))?;
                let sigs = votes.into_iter().map(|(_, v)| v).collect();
                let cert = quasi_consensus::Certificate::new(signers, sigs)
                    .expect("signers must be non-empty and match the signatures");
                Some(OneTime::Decision(cert))
            }
            _ => None,
        };
        let fallback_cert = (!fallback.is_empty())
            .then(|| {
                let signers = Signers::new(n, fallback.iter().map(|(s, _)| *s))?;
                let sigs = fallback.into_iter().map(|(_, s)| s).collect();
                Ok(individual::Certificate::new(signers, sigs))
            })
            .transpose()?;

        Ok(Certificate::from_parts(one_time_cert, fallback_cert)
            .expect("quorum certificate must have at least one part"))
    }
}

impl<P: PublicKey, S: Suite, K: Signer> Roster for Scheme<P, S, K> {
    type Name = P;

    fn me(&self) -> Option<Membership> {
        self.fallback.me()
    }

    fn participants(&self) -> &Set<P> {
        self.decision.participants()
    }
}

impl<P: PublicKey, S: Suite, K: Signer> UnboundedCodec for Scheme<P, S, K> {
    fn certificate_codec_config_unbounded() -> usize {
        Widen::widen(u32::MAX)
    }
}

impl<P: PublicKey, S: Suite, K: Signer> Verifier for Scheme<P, S, K> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = Certificate<
        S::NotarizeCertificate,
        quasi_consensus::Certificate<S::Decision, S::DecisionLayout>,
        individual::Certificate<K::Signature>,
    >;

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
        let mut valid = vec![false; certificates.len()];
        let mut notarize_indices = Vec::new();
        let mut notarize_batch = Vec::new();
        let mut decision_indices = Vec::new();
        let mut decision_batch = Vec::new();

        // Check each certificate's route, slots, quorum, and fallback part,
        // and queue its one-time part by role.
        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<S, _>(self.epoch, *subject) else {
                continue;
            };
            let Some((one_time, fb)) = route.accepts_certificate::<S, _, _, _>(
                self.committee_size,
                certificate,
                |n| n,
                |d| d,
                individual::Certificate::signers,
            ) else {
                continue;
            };
            if let Some(c) = fb
                && !self.fallback.verify_certificate(rng, *subject, c, strategy)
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

        // Verify each one-time role as one batch. A certificate is valid only
        // if every part verifies.
        if !notarize_batch.is_empty() {
            let results =
                EngineOf::<S>::verify_certificates(&self.notarize, rng, &notarize_batch, strategy);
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
        let notarize = EngineOf::<S>::max_certificate_size::<P>(participants);
        let decision =
            cert::QuorumVerifier::<P, S::Decision, S::DecisionLayout>::max_certificate_size(
                participants,
            );
        let fallback = Fallback::<P, K>::max_certificate_size(participants);
        1usize.saturating_add(max(notarize, decision).saturating_add(fallback))
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants().len()
    }
}

impl<P: PublicKey, S: Suite, K: Signer> StatefulSigner for Scheme<P, S, K> {
    fn sign_after<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        _finalized: u64,
    ) -> Option<Attestation<Self>> {
        let route = Route::new::<S, _>(self.epoch, subject)?;
        match route {
            Route::Notarize(slot) => {
                // When a Notarize tree is held, signing uses it exclusively. A
                // spent slot returns None instead of falling back.
                if let Some(signer) = &self.notarize_signer {
                    let me = self.me()?.signer()?;
                    let mut signer = signer.lock();
                    let sig = EngineOf::<S>::sign(&mut *signer, slot, subject)?;
                    return Some(Attestation {
                        signer: me,
                        signature: Proof::Notarize(sig).into(),
                    });
                }
                self.sign_fallback(subject)
            }
            Route::Decision(slot) => {
                // Finalize (2*(v - 1)) and Nullify (2*(v - 1) + 1) share a slot
                // pair. When a QUASI tree is held, spending either slot returns
                // None for the pair instead of falling back.
                if let Some(signer) = &self.decision_signer {
                    let exclude = slot ^ 1;
                    let mut signer = signer.lock();
                    let sig = signer.sign_exclusive(slot, exclude, subject)?;
                    return Some(Attestation {
                        signer: signer.index(),
                        signature: Proof::Decision(sig).into(),
                    });
                }
                self.sign_fallback(subject)
            }
            Route::Fallback => self.sign_fallback(subject),
        }
    }

    fn apply_signature(&self, signature: &Lazy<Self::Signature>) -> Option<u64> {
        self.me()?.signer()?;
        let proof = signature
            .get()
            .expect("the journaled signature must decode");
        match proof {
            Proof::Notarize(vote) => {
                if let Some(signer) = &self.notarize_signer {
                    let mut guard = signer.lock();
                    EngineOf::<S>::mark_spent(&mut *guard, EngineOf::<S>::vote_slot(vote));
                }
            }
            Proof::Decision(vote) => {
                // Spend both slots of the pair so neither Finalize nor Nullify
                // can be signed again with the local tree.
                if let Some(signer) = &self.decision_signer {
                    let mut guard = signer.lock();
                    guard.mark_spent(vote.slot);
                    guard.mark_spent(vote.slot ^ 1);
                }
            }
            Proof::Fallback(_) => {}
        }
        None
    }
}

impl<P: PublicKey, S: Suite, K: Signer> Attester for Scheme<P, S, K> {
    type Signature = Proof<S::NotarizeVote, DecisionVote<S>, K::Signature>;

    fn verify_attestation<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool {
        let signer = attestation.signer;
        match (
            Route::new::<S, _>(self.epoch, subject),
            attestation.signature.get(),
        ) {
            (Some(Route::Notarize(slot)), Some(Proof::Notarize(s)))
                if EngineOf::<S>::vote_slot(s) == slot =>
            {
                let (ok, bad) = EngineOf::<S>::verify_attestations(
                    &self.notarize,
                    rng,
                    subject,
                    vec![(signer, s.clone())],
                    strategy,
                );
                bad.is_empty() && ok.len() == 1
            }
            (Some(Route::Decision(slot)), Some(Proof::Decision(s))) if s.slot == slot => {
                self.decision.verify_attestation(
                    rng,
                    subject,
                    &Attestation {
                        signer,
                        signature: s.clone().into(),
                    },
                    strategy,
                )
            }
            (Some(_), Some(Proof::Fallback(s))) => self.fallback.verify_attestation(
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
        let mut notarize_batch = Vec::new();
        let mut decision_batch = Vec::new();
        let mut fallback_batch = Vec::new();
        let mut verified = Vec::new();
        let route = Route::new::<S, _>(self.epoch, subject);

        // Group votes by signing path. A vote with the wrong variant or slot
        // for the subject is invalid.
        for att in attestations {
            match (route, att.signature.get()) {
                (Some(Route::Notarize(slot)), Some(Proof::Notarize(s)))
                    if EngineOf::<S>::vote_slot(s) == slot =>
                {
                    notarize_batch.push((att.signer, s.clone()));
                }
                (Some(Route::Decision(slot)), Some(Proof::Decision(s))) if s.slot == slot => {
                    decision_batch.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (Some(_), Some(Proof::Fallback(s))) => {
                    fallback_batch.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                _ => {
                    invalid.insert(att.signer);
                }
            }
        }

        // Verify each signing path as one batch.
        if !notarize_batch.is_empty() {
            let (ok, bad) = EngineOf::<S>::verify_attestations(
                &self.notarize,
                rng,
                subject,
                notarize_batch,
                strategy,
            );
            invalid.extend(bad);
            verified.extend(ok.into_iter().map(|(signer, vote)| Attestation {
                signer,
                signature: Proof::Notarize(vote).into(),
            }));
        }
        if !decision_batch.is_empty() {
            let result = self
                .decision
                .verify_attestations(rng, subject, decision_batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Decision(vote.clone()).into(),
                }
            }));
        }
        if !fallback_batch.is_empty() {
            let result = self
                .fallback
                .verify_attestations(rng, subject, fallback_batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let sig = att.signature.get().expect("verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Fallback(sig.clone()).into(),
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
        if Route::new::<S, _>(self.epoch, subject).is_none() {
            let invalid: BTreeSet<_> = pending.into_iter().map(|a| a.signer).collect();
            return Err(Verification::new(Vec::new(), invalid.into_iter().collect()));
        }
        fallback::optimistic_assemble(
            self,
            rng,
            subject,
            self.committee_size,
            pending,
            verified,
            |sig| matches!(sig, Proof::Fallback(_)),
            strategy,
        )
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        let n: usize = Widen::widen(self.committee_size.get());
        let decision_bound = (S::DecisionLayout::SLOTS / 2) * 2;
        let mut seen = BTreeSet::new();
        let mut notarize_votes = Vec::new();
        let mut decision_votes = Vec::new();
        let mut fallback_votes = Vec::new();
        let mut notarize_slot: Option<u32> = None;
        let mut decision_slot: Option<u32> = None;

        // Group votes by signing path. One-time votes must share one in-range
        // slot.
        for att in attestations {
            if usize::from(att.signer) >= n {
                return Err(AssemblyError::UnknownSigner(att.signer));
            }
            if !seen.insert(att.signer) {
                return Err(AssemblyError::DuplicateSigner(att.signer));
            }
            let Some(proof) = att.signature.get() else {
                return Err(AssemblyError::MalformedSignature(att.signer));
            };
            match proof {
                Proof::Notarize(vote) => {
                    if !EngineOf::<S>::has_roots(&self.notarize, att.signer) {
                        return Err(AssemblyError::MalformedSignature(att.signer));
                    }
                    let slot = EngineOf::<S>::vote_slot(vote);
                    if Widen::widen(slot) >= S::NotarizeLayout::SLOTS {
                        return Err(AssemblyError::MalformedSignature(att.signer));
                    }
                    match notarize_slot {
                        Some(expected) if expected != slot => {
                            return Err(AssemblyError::RecoveryFailed);
                        }
                        None => notarize_slot = Some(slot),
                        _ => {}
                    }
                    notarize_votes.push((att.signer, vote.clone()));
                }
                Proof::Decision(vote) => {
                    if !self.decision.has_roots(att.signer)
                        || Widen::widen(vote.slot) >= decision_bound
                    {
                        return Err(AssemblyError::MalformedSignature(att.signer));
                    }
                    match decision_slot {
                        Some(expected) if expected != vote.slot => {
                            return Err(AssemblyError::RecoveryFailed);
                        }
                        None => decision_slot = Some(vote.slot),
                        _ => {}
                    }
                    decision_votes.push((att.signer, vote.clone()));
                }
                Proof::Fallback(sig) => {
                    fallback_votes.push((att.signer, sig.clone().into()));
                }
            }
        }

        // Notarize and Decision votes sign different subjects and cannot mix.
        if !notarize_votes.is_empty() && !decision_votes.is_empty() {
            return Err(AssemblyError::MalformedSignature(decision_votes[0].0));
        }

        let one_time = if !notarize_votes.is_empty() {
            Some(OneTime::Notarize(notarize_votes))
        } else if !decision_votes.is_empty() {
            Some(OneTime::Decision(decision_votes))
        } else {
            None
        };

        self.pack_quorum(one_time, fallback_votes)
    }

    fn is_attributable() -> bool {
        false
    }

    fn is_batchable() -> bool {
        true
    }

    fn is_shrinkable<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        certificate: &Self::Certificate,
    ) -> bool {
        let quorum: usize = Widen::widen(N3f1::quorum(self.committee_size));
        let Some(route) = Route::new::<S, _>(self.epoch, subject) else {
            return false;
        };
        let (one_time, fb) = certificate.parts();
        let one_time_count = match one_time {
            Some(OneTime::Notarize(c)) => EngineOf::<S>::certificate_parts(c).0.count(),
            Some(OneTime::Decision(c)) => c.signers().count(),
            None => 0,
        };
        let Some(fb) = fb else {
            return one_time_count > quorum;
        };
        if one_time_count + fb.signers().count() > quorum {
            return true;
        }
        let registered = match (route, one_time) {
            (Route::Notarize(_), None | Some(OneTime::Notarize(_))) => self.registered_notarize,
            (Route::Decision(_), None | Some(OneTime::Decision(_))) => self.registered_decision,
            _ => 0,
        };
        one_time_count < quorum && registered > one_time_count
    }

    fn shrink<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        certificate: Self::Certificate,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> (Self::Certificate, Vec<Participant>)
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        J: IntoIterator<Item = &'a Attestation<Self>>,
    {
        let quorum: usize = Widen::widen(N3f1::quorum(self.committee_size));
        let Some(route) = Route::new::<S, _>(self.epoch, subject) else {
            return (certificate, Vec::new());
        };

        // Start from the certificate's verified one-time and fallback parts.
        let (cert_one_time, cert_fb) = certificate.parts();
        let mut notarize_map: BTreeMap<Participant, S::NotarizeVote> = BTreeMap::new();
        let mut decision_map: BTreeMap<Participant, DecisionVote<S>> = BTreeMap::new();
        match (route, cert_one_time) {
            (Route::Notarize(_), Some(OneTime::Notarize(c))) => {
                let (signers, sigs) = EngineOf::<S>::certificate_parts(c);
                for (signer, sig) in signers.iter().zip(sigs.iter()) {
                    notarize_map.insert(signer, sig.clone());
                }
            }
            (Route::Decision(_), Some(OneTime::Decision(c))) => {
                for (signer, sig) in c.signers().iter().zip(c.signatures().iter()) {
                    decision_map.insert(signer, sig.clone());
                }
            }
            (_, None) => {}
            _ => return (certificate, Vec::new()),
        }

        let old_one_time = match route {
            Route::Notarize(_) => notarize_map.len(),
            Route::Decision(_) => decision_map.len(),
            Route::Fallback => 0,
        };
        let old_fb = cert_fb.map_or(0, |fb| fb.signers().count());

        // Merge verified local one-time votes up to quorum.
        for att in verified {
            match (route, att.signature.get()) {
                (Route::Notarize(slot), Some(Proof::Notarize(sig)))
                    if notarize_map.len() < quorum
                        && EngineOf::<S>::vote_slot(sig) == slot
                        && EngineOf::<S>::has_roots(&self.notarize, att.signer)
                        && !notarize_map.contains_key(&att.signer) =>
                {
                    notarize_map.insert(att.signer, sig.clone());
                }
                (Route::Decision(slot), Some(Proof::Decision(sig)))
                    if decision_map.len() < quorum
                        && sig.slot == slot
                        && self.decision.has_roots(att.signer)
                        && !decision_map.contains_key(&att.signer) =>
                {
                    decision_map.insert(att.signer, sig.clone());
                }
                _ => {}
            }
        }

        // Verify pending one-time votes only if they can still replace fallback
        // votes. Pending fallback votes cannot improve the certificate.
        let mut invalid = BTreeSet::new();
        let need_one_time = match route {
            Route::Notarize(_) => notarize_map.len() < quorum,
            Route::Decision(_) => decision_map.len() < quorum,
            Route::Fallback => false,
        };
        if need_one_time {
            let mut pending_notarize = Vec::new();
            let mut pending_decision = Vec::new();
            for att in pending {
                match (route, att.signature.get()) {
                    (Route::Notarize(slot), Some(Proof::Notarize(sig)))
                        if EngineOf::<S>::vote_slot(sig) == slot =>
                    {
                        if !notarize_map.contains_key(&att.signer) {
                            pending_notarize.push((att.signer, sig.clone()));
                        }
                    }
                    (Route::Decision(slot), Some(Proof::Decision(sig))) if sig.slot == slot => {
                        if !decision_map.contains_key(&att.signer) {
                            pending_decision.push(Attestation {
                                signer: att.signer,
                                signature: sig.clone().into(),
                            });
                        }
                    }
                    (_, Some(Proof::Fallback(_))) => {}
                    _ => {
                        invalid.insert(att.signer);
                    }
                }
            }

            if !pending_notarize.is_empty() {
                let (ok, bad) = EngineOf::<S>::verify_attestations(
                    &self.notarize,
                    rng,
                    subject,
                    pending_notarize,
                    strategy,
                );
                invalid.extend(bad);
                for (signer, sig) in ok {
                    notarize_map.insert(signer, sig);
                }
            }
            if !pending_decision.is_empty() {
                let result =
                    self.decision
                        .verify_attestations(rng, subject, pending_decision, strategy);
                invalid.extend(result.invalid);
                for att in result.verified {
                    if let Some(sig) = att.signature.get() {
                        decision_map.insert(att.signer, sig.clone());
                    }
                }
            }
        }

        // Select an exact quorum, preferring one-time votes over the
        // certificate's fallback votes. When fallback is needed, every one-time
        // map entry fits inside the quorum.
        let one_time_count = match route {
            Route::Notarize(_) => notarize_map.len().min(quorum),
            Route::Decision(_) => decision_map.len().min(quorum),
            Route::Fallback => 0,
        };
        let need_fb = quorum - one_time_count;
        let fallback_entries: Vec<_> = if need_fb == 0 {
            Vec::new()
        } else {
            cert_fb
                .into_iter()
                .flat_map(|fb| fb.signers().iter().zip(fb.signatures().iter()))
                .filter(|(signer, _)| match route {
                    Route::Notarize(_) => !notarize_map.contains_key(signer),
                    Route::Decision(_) => !decision_map.contains_key(signer),
                    Route::Fallback => true,
                })
                .take(need_fb)
                .map(|(signer, sig)| (signer, sig.clone()))
                .collect()
        };

        // Keep the original unless the result has fewer fallback signatures or
        // fewer signatures in total.
        let new_fb = fallback_entries.len();
        let new_total = one_time_count + new_fb;
        let strictly_better =
            new_fb < old_fb || (new_fb == old_fb && new_total < old_one_time + old_fb);
        if new_total < quorum || !strictly_better {
            return (certificate, invalid.into_iter().collect());
        }

        let one_time = match route {
            Route::Notarize(_) if one_time_count > 0 => Some(OneTime::Notarize(
                notarize_map.into_iter().take(quorum).collect(),
            )),
            Route::Decision(_) if one_time_count > 0 => Some(OneTime::Decision(
                decision_map.into_iter().take(quorum).collect(),
            )),
            _ => None,
        };
        let shrunk = self
            .build_certificate(one_time, fallback_entries)
            .expect("shrunk quorum must build");
        (shrunk, invalid.into_iter().collect())
    }
}
