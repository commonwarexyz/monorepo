//! Sign and verify Simplex votes under one epoch's WOTS+C and fallback registrations.

use super::{
    Certificate, Fallback, Part, Policy, Proof, Registration, Route, namespaces, roster_commitment,
    shared,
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
        AssemblyError, Attestation, Attester, Membership, Roster, Signer as _, Signers,
        StatefulSigner, UnboundedCodec, Verification, Verifier, individual,
    },
};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig, EpochTree, SlotSigner, VoteSignature},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults, N3f1, Participant, Widen,
    iter::NonEmpty,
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

type SharedSigner<P, V, E> = Arc<Mutex<SlotSigner<P, V, E, Namespace>>>;

/// A Simplex committee with one fallback key and optional WOTS+C roots per member.
/// Use the public key type of the fallback signer `K` for [super::LightVerifier].
#[derive(Clone)]
pub struct Scheme<P: PublicKey, V: Variant, E: EpochConfig, K: Signer> {
    epoch: Epoch,
    policy: Policy,
    committee_size: NonZeroU32,
    registered_wots: usize,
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
    /// Builds a signer for a registered participant.
    ///
    /// Pass the full `tree` that matches the participant's registered WOTS+C roots, or `None` to
    /// sign only with `key`. A validator that registered no roots or lost its WOTS+C state passes
    /// `None`.
    ///
    /// Under [Policy::Counter], a signer without a tree does not pin the journal sections that hold
    /// spent slots. Never reopen that tree in the same epoch unless its highest spent slot is
    /// recovered independently.
    ///
    /// Returns `None` if [Self::verifier] would, if `tree` is a prefix tree, or if `key` and `tree`
    /// do not match the same registration.
    pub fn signer(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        participants: Map<P, Registration<V, E, K::PublicKey>>,
        tree: Option<EpochTree<V, E>>,
        key: K,
    ) -> Option<Self> {
        Self::new(base, epoch, policy, participants, Some((tree, key)))
    }

    /// Builds a read-only verifier from the epoch's authenticated registrations.
    ///
    /// Returns `None` if the committee is empty or two participants share a root set or fallback
    /// key.
    pub fn verifier(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        participants: Map<P, Registration<V, E, K::PublicKey>>,
    ) -> Option<Self> {
        Self::new(base, epoch, policy, participants, None)
    }

    /// Returns the epoch authenticated by this scheme.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Returns the slot allocation policy authenticated by this scheme.
    pub const fn policy(&self) -> Policy {
        self.policy
    }

    /// The next counter slot, including after exhaustion. Returns `None` for assigned schedules,
    /// verifiers and signers without a WOTS+C tree.
    pub fn next_slot(&self) -> Option<u64> {
        self.wots.next_slot()
    }

    /// Opens a verifier or participant signer from epoch registrations.
    fn new(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        participants: Map<P, Registration<V, E, K::PublicKey>>,
        local: Option<(Option<EpochTree<V, E>>, K)>,
    ) -> Option<Self> {
        const {
            assert!(
                E::SLOTS >= 2,
                "fallback scheme must have at least two slots"
            );
        }

        // Both inner schemes share the same ordered committee indices.
        let committee_size = NonZeroU32::new(participants.len().try_into().ok()?)?;
        let roster = BiMap::try_from(participants.map_values(|_, r| r.fallback.clone())).ok()?;
        let wots_roots = participants.map_values_into(|_, r| r.wots);
        let registered_wots = wots_roots.values().iter().filter(|r| r.is_some()).count();
        let digest = roster_commitment::<V>(&roster);
        let (wots_ns, fallback_ns) = namespaces::<V, E>(base, epoch, policy, &digest);

        // The policy gives at most one signer ownership of the local WOTS+C tree.
        let (wots, assigned, fallback) = if let Some((tree, key)) = local {
            if tree.as_ref().is_some_and(|t| t.max_slots() != E::SLOTS) {
                return None;
            }
            let fallback = Fallback::signer(&fallback_ns, roster, key)?;
            let index = fallback.me()?.signer()?;
            match (policy, tree) {
                (Policy::Assigned, Some(tree)) => {
                    let wots = Wots::verifier(&wots_ns, wots_roots)?;
                    let signer = wots.slot_signer(tree)?;
                    if signer.index() != index {
                        return None;
                    }
                    (wots, Some(Arc::new(Mutex::new(signer))), fallback)
                }
                (Policy::Counter, Some(tree)) => {
                    let wots = Wots::signer(&wots_ns, wots_roots, tree)?;
                    if wots.me()?.signer()? != index {
                        return None;
                    }
                    (wots, None, fallback)
                }
                (_, None) => {
                    let wots = Wots::verifier(&wots_ns, wots_roots)?;
                    (wots, None, fallback)
                }
            }
        } else {
            (
                Wots::verifier(&wots_ns, wots_roots)?,
                None,
                Fallback::verifier(&fallback_ns, roster),
            )
        };
        Some(Self {
            epoch,
            policy,
            committee_size,
            registered_wots,
            wots,
            fallback: Arc::new(fallback),
            assigned,
        })
    }

    /// Packs structurally checked WOTS+C and fallback entries from distinct signers into a
    /// certificate with exactly a quorum of signatures, preferring WOTS+C.
    fn pack_quorum(
        &self,
        mut wots: Vec<(Participant, VoteSignature<V, E>)>,
        mut fallback: Vec<(Participant, Lazy<K::Signature>)>,
    ) -> Result<<Self as Verifier>::Certificate, AssemblyError> {
        // Require enough distinct votes across both parts before selecting signers.
        let quorum_u32 = N3f1::quorum(self.committee_size);
        let quorum: usize = Widen::widen(quorum_u32);
        let found = wots.len() + fallback.len();
        if found < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum_u32,
                u32::try_from(found).expect("vote count below quorum must fit in u32"),
            ));
        }

        // Take WOTS+C votes up to quorum, then only the fallback signatures needed to complete it.
        // Without a fallback signature, a light proof can omit the fallback roster.
        wots.sort_by_key(|(signer, _)| *signer);
        let w_take = wots.len().min(quorum);
        wots.truncate(w_take);

        let f_take = quorum - w_take;
        if f_take == 0 {
            fallback.clear();
        } else {
            fallback.sort_by_key(|(signer, _)| *signer);
            fallback.truncate(f_take);
        }

        self.build_certificate(wots, fallback)
    }

    /// Encodes ordered, quorum-sized WOTS+C and fallback entries into a certificate.
    fn build_certificate(
        &self,
        wots: Vec<(Participant, VoteSignature<V, E>)>,
        fallback: Vec<(Participant, Lazy<K::Signature>)>,
    ) -> Result<<Self as Verifier>::Certificate, AssemblyError> {
        // Preserve participant order when splitting WOTS+C entries into bitmap and signatures.
        let n = self.committee_size.get();
        let wots_cert = (!wots.is_empty())
            .then(|| {
                let signers = Signers::new(n, wots.iter().map(|(s, _)| *s))?;
                let signatures = wots.into_iter().map(|(_, s)| s).collect();
                Ok(consensus::Certificate::new(signers, signatures))
            })
            .transpose()?;

        // Encode the fallback part in the same order and omit it if empty.
        let fallback_cert = (!fallback.is_empty())
            .then(|| {
                let signers = Signers::new(n, fallback.iter().map(|(s, _)| *s))?;
                let signatures = fallback.into_iter().map(|(_, s)| s).collect();
                Ok(individual::Certificate::new(signers, signatures))
            })
            .transpose()?;

        Ok(Certificate::from_parts(wots_cert, fallback_cert))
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
        Widen::widen(u32::MAX)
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
        // Check the schedule and count distinct signers before verifying signatures.
        let mut valid = vec![false; certificates.len()];
        let mut indices = Vec::new();
        let mut batch = Vec::new();
        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<E, _>(self.policy, self.epoch, *subject) else {
                continue;
            };
            let (wots, fallback) = certificate.parts();
            if !route.accepts_certificate(
                self.committee_size,
                wots,
                fallback.map(individual::Certificate::signers),
            ) {
                continue;
            }
            if let Some(c) = fallback
                && !self.fallback.verify_certificate(rng, *subject, c, strategy)
            {
                continue;
            }
            if let Some(c) = wots {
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
        1usize
            .saturating_add(Wots::<P, V, E>::max_certificate_size(participants))
            .saturating_add(Fallback::<P, K>::max_certificate_size(participants))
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

        // Finalize and Nullify share one slot, so signing either excludes the other. Return `None`
        // on a conflict, since the fallback key would otherwise sign the conflicting vote.
        if self.policy == Policy::Assigned
            && let Some(slot) = route.assigned
            && let Some(signer) = &self.assigned
        {
            let mut signer = signer.lock();
            return Some(Attestation {
                signer: signer.index(),
                signature: Proof::Wots(signer.sign(slot, subject)?).into(),
            });
        }

        // Counter signers spend one-time keys in signing order at any view.
        if self.policy == Policy::Counter
            && let Some(att) = self.wots.sign_after(subject, finalized)
        {
            return Some(Attestation {
                signer: att.signer,
                signature: Proof::Wots(att.signature.get()?.clone()).into(),
            });
        }

        // Use the fallback key past the assigned window, after counter exhaustion, or when
        // this signer holds no WOTS+C tree.
        let att = self.fallback.sign(subject)?;
        Some(Attestation {
            signer: att.signer,
            signature: Proof::Fallback(att.signature.get()?.clone()).into(),
        })
    }

    fn apply_signature(&self, signature: &Lazy<Self::Signature>) -> Option<u64> {
        // Verifiers have no local slots. A fallback vote leaves any counter unchanged.
        self.me()?.signer()?;
        let proof = signature
            .get()
            .expect("the journaled signature must decode");
        let Proof::Wots(vote) = proof else {
            return None;
        };

        // Only a counter signer needs to pin a journal section after its view retires.
        if let Some(signer) = &self.assigned {
            signer.lock().mark_spent(vote.slot);
            return None;
        }
        self.wots.next_slot()?;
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
        // Split votes by scheme and reject undecodable or misrouted votes before batching.
        let mut invalid = BTreeSet::new();
        let mut wots_batch = Vec::new();
        let mut fallback_batch = Vec::new();
        let mut verified = Vec::new();
        let route = Route::new::<E, _>(self.policy, self.epoch, subject);
        for att in attestations {
            match (route, att.signature.get()) {
                (Some(route), Some(Proof::Wots(s))) if route.accepts_wots(s.slot) => {
                    wots_batch.push(Attestation {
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

        // Batch each signature type separately and restore the combined vote type.
        if !wots_batch.is_empty() {
            let result = self
                .wots
                .verify_attestations(rng, subject, wots_batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("a verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Wots(vote.clone()).into(),
                }
            }));
        }
        if !fallback_batch.is_empty() {
            let result = self
                .fallback
                .verify_attestations(rng, subject, fallback_batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let sig = att.signature.get().expect("a verified vote must decode");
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
        if Route::new::<E, _>(self.policy, self.epoch, subject).is_none() {
            let invalid: BTreeSet<_> = pending.into_iter().map(|a| a.signer).collect();
            return Err(Verification::new(Vec::new(), invalid.into_iter().collect()));
        }
        shared::optimistic_assemble(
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
        // Check signer indices, decoding and slot bounds before selecting a quorum.
        let n: usize = Widen::widen(self.committee_size.get());
        let mut seen = BTreeSet::new();
        let mut wots = Vec::new();
        let mut fallback = Vec::new();
        let mut assigned_slot: Option<u32> = None;
        for att in attestations {
            if usize::from(att.signer) >= n {
                return Err(AssemblyError::UnknownSigner(att.signer));
            }
            if !seen.insert(att.signer) {
                return Err(AssemblyError::DuplicateSigner(att.signer));
            }
            match att.signature.get() {
                Some(Proof::Wots(s)) => {
                    if !self.wots.has_roots(att.signer) || Widen::widen(s.slot) >= E::SLOTS {
                        return Err(AssemblyError::MalformedSignature(att.signer));
                    }
                    if self.policy == Policy::Assigned {
                        match assigned_slot {
                            Some(expected) if expected != s.slot => {
                                return Err(AssemblyError::RecoveryFailed);
                            }
                            None => assigned_slot = Some(s.slot),
                            _ => {}
                        }
                    }
                    wots.push((att.signer, s.clone()));
                }
                Some(Proof::Fallback(s)) => {
                    fallback.push((att.signer, s.clone().into()));
                }
                None => return Err(AssemblyError::MalformedSignature(att.signer)),
            }
        }
        self.pack_quorum(wots, fallback)
    }

    fn is_attributable() -> bool {
        true
    }

    fn is_batchable() -> bool {
        true
    }

    fn is_shrinkable<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        certificate: &Self::Certificate,
    ) -> bool {
        // Reject an invalid round before checking whether the certificate can shrink.
        let quorum: usize = Widen::widen(N3f1::quorum(self.committee_size));
        let (wots, fallback) = certificate.parts();
        let wots_count = wots.map_or(0, |w| w.signatures().len());
        let Some(route) = Route::new::<E, _>(self.policy, self.epoch, subject) else {
            return false;
        };

        // Any certificate with signatures beyond quorum can drop surplus signers.
        let total = wots_count + fallback.map_or(0, |f| f.signatures().len());
        if total > quorum {
            return true;
        }

        // An exact quorum can only improve by replacing fallback votes with WOTS+C votes from a
        // registered validator not already present in the WOTS+C part.
        if fallback.is_none() || wots_count >= self.registered_wots {
            return false;
        }
        route.policy == Policy::Counter || route.assigned.is_some()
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
        let Some(route) = Route::new::<E, _>(self.policy, self.epoch, subject) else {
            return (certificate, Vec::new());
        };

        // Start from the WOTS+C signatures in the certificate.
        let (cert_wots, cert_fallback) = certificate.parts();
        let mut wots_map: BTreeMap<Participant, VoteSignature<V, E>> = BTreeMap::new();
        if let Some(w) = cert_wots {
            for (signer, sig) in w.signers().iter().zip(w.signatures().iter()) {
                wots_map.insert(signer, sig.clone());
            }
        }

        // Add verified WOTS+C votes up to quorum.
        for att in verified {
            if wots_map.len() >= quorum {
                break;
            }
            if wots_map.contains_key(&att.signer) {
                continue;
            }
            if let Some(Proof::Wots(sig)) = att.signature.get()
                && route.accepts_wots(sig.slot)
                && self.wots.has_roots(att.signer)
            {
                wots_map.insert(att.signer, sig.clone());
            }
        }

        // Verify pending WOTS+C votes only if they can still replace fallback votes. Pending
        // fallback votes cannot improve the certificate.
        let mut invalid = BTreeSet::new();
        if wots_map.len() < quorum {
            let mut candidates = Vec::new();
            for att in pending {
                if wots_map.contains_key(&att.signer) {
                    continue;
                }
                match att.signature.get() {
                    Some(Proof::Wots(sig)) if route.accepts_wots(sig.slot) => {
                        candidates.push(Attestation::<Wots<P, V, E>> {
                            signer: att.signer,
                            signature: sig.clone().into(),
                        });
                    }
                    Some(Proof::Wots(_)) | None => {
                        invalid.insert(att.signer);
                    }
                    Some(Proof::Fallback(_)) => {}
                }
            }
            if !candidates.is_empty() {
                let result = self
                    .wots
                    .verify_attestations(rng, subject, candidates, strategy);
                invalid.extend(result.invalid);
                for att in result.verified {
                    if let Some(sig) = att.signature.get() {
                        wots_map.insert(att.signer, sig.clone());
                    }
                }
            }
        }

        // Keep only the certified fallback signatures needed to complete the quorum. When fallback
        // is needed, every entry in wots_map fits below quorum, so wots_map itself tracks overlap.
        let needed_fallback = quorum.saturating_sub(wots_map.len());
        let fallback_entries: Vec<(Participant, Lazy<K::Signature>)> = if needed_fallback == 0 {
            Vec::new()
        } else if let Some(fb) = cert_fallback {
            fb.signers()
                .iter()
                .zip(fb.signatures().iter())
                .filter(|(signer, _)| !wots_map.contains_key(signer))
                .take(needed_fallback)
                .map(|(signer, sig)| (signer, sig.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let wots_entries: Vec<(Participant, VoteSignature<V, E>)> =
            wots_map.into_iter().take(quorum).collect();

        // Keep the original unless the result has fewer fallback signatures or fewer in total.
        let old_wots = cert_wots.map_or(0, |w| w.signatures().len());
        let old_fb = cert_fallback.map_or(0, |f| f.signatures().len());
        if wots_entries.len() + fallback_entries.len() < quorum
            || (fallback_entries.len() >= old_fb
                && wots_entries.len() + fallback_entries.len() >= old_wots + old_fb)
        {
            return (certificate, invalid.into_iter().collect());
        }

        let shrunk = self
            .build_certificate(wots_entries, fallback_entries)
            .expect("the shrunk quorum must assemble");
        (shrunk, invalid.into_iter().collect())
    }
}
