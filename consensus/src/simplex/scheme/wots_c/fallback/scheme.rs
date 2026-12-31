//! Sign and verify Simplex votes under one epoch's WOTS+C and fallback registrations.

use super::{
    Certificate, Fallback, Part, Policy, Proof, Registration, Route, namespaces, roster_commitment,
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
    Faults, N3f1, Participant, TryFromIterator as _,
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
    has_wots_roots: bool,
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
    /// Pass `tree: Some(tree)` when this validator registered matching WOTS+C roots and still
    /// holds its full signing tree. Pass `tree: None` to sign directly with `key` (for example,
    /// when WOTS+C roots were not registered in time or local WOTS+C state was lost). Under
    /// [Policy::Counter], running with `tree: None` releases journal pinning for spent WOTS+C
    /// slots, so that tree must not be reopened later in the same epoch unless its highest spent
    /// slot is recovered independently.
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
    pub fn verifier(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        participants: Map<P, Registration<V, E, K::PublicKey>>,
    ) -> Option<Self> {
        Self::new(base, epoch, policy, participants, None)
    }

    /// The next counter slot, including after exhaustion. Fixed schedules, fallback-only
    /// signers and verification-only instances have no signing counter.
    pub fn next_slot(&self) -> Option<u64> {
        self.wots.next_slot()
    }

    fn new(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        participants: Map<P, Registration<V, E, K::PublicKey>>,
        local: Option<(Option<EpochTree<V, E>>, K)>,
    ) -> Option<Self> {
        // Both inner schemes share the exact same ordered committee indices.
        let committee_size = NonZeroU32::new(participants.len().try_into().ok()?)?;
        if E::SLOTS < 2 {
            return None;
        }
        let roster = BiMap::try_from_iter(
            participants
                .keys()
                .iter()
                .cloned()
                .zip(participants.values().iter().map(|r| r.fallback.clone())),
        )
        .ok()?;
        let wots_roots = Map::try_from_iter(
            participants
                .keys()
                .iter()
                .cloned()
                .zip(participants.values().iter().map(|r| r.wots.clone())),
        )
        .ok()?;
        let has_wots_roots = wots_roots.values().iter().any(Option::is_some);
        let digest = roster_commitment::<V::Hasher>(&roster);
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
                    let wots = Wots::verifier_optional(&wots_ns, wots_roots)?;
                    let signer = wots.slot_signer(tree)?;
                    if signer.index() != index {
                        return None;
                    }
                    (wots, Some(Arc::new(Mutex::new(signer))), fallback)
                }
                (Policy::Counter, Some(tree)) => {
                    let wots = Wots::signer_optional(&wots_ns, wots_roots, tree)?;
                    if wots.me()?.signer()? != index {
                        return None;
                    }
                    (wots, None, fallback)
                }
                (_, None) => {
                    let wots = Wots::verifier_optional(&wots_ns, wots_roots)?;
                    (wots, None, fallback)
                }
            }
        } else {
            (
                Wots::verifier_optional(&wots_ns, wots_roots)?,
                None,
                Fallback::verifier(&fallback_ns, roster),
            )
        };
        Some(Self {
            epoch,
            policy,
            committee_size,
            has_wots_roots,
            wots,
            fallback: Arc::new(fallback),
            assigned,
        })
    }

    /// Packs validated, disjoint WOTS+C and fallback entries into a minimum-quorum certificate
    /// preferring WOTS+C signatures first.
    fn pack_smallest_quorum(
        &self,
        mut wots: Vec<(Participant, VoteSignature<V, E>)>,
        mut fallback: Vec<(Participant, Lazy<K::Signature>)>,
    ) -> Result<<Self as Verifier>::Certificate, AssemblyError> {
        let quorum = N3f1::quorum(self.committee_size) as usize;
        let found = wots.len() + fallback.len();
        if found < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum as u32,
                found as u32,
            ));
        }

        // Prefer WOTS+C votes up to quorum so fallback signatures (and light-client rosters)
        // are included only when needed to reach quorum.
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

        let n = self.committee_size.get();
        let wots_cert = (!wots.is_empty())
            .then(|| {
                let signers = Signers::new(n, wots.iter().map(|(s, _)| *s))?;
                let signatures = wots.into_iter().map(|(_, s)| s).collect();
                Ok(consensus::Certificate::new(signers, signatures)
                    .expect("non-empty unique signers match signatures"))
            })
            .transpose()?;
        let fallback_cert = (!fallback.is_empty())
            .then(|| {
                let signers = Signers::new(n, fallback.iter().map(|(s, _)| *s))?;
                let signatures = fallback.into_iter().map(|(_, s)| s).collect();
                Ok(individual::Certificate::new(signers, signatures))
            })
            .transpose()?;

        Ok(Certificate {
            wots: wots_cert,
            fallback: fallback_cert,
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
        2usize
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

        // Finalize and Nullify share one slot, so signing either excludes the other.
        // Never fall back to the stateless key after a slot has already been spent.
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

        // Counter signers spend available one-time keys in signing order at any view.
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

        // Only an active counter signer needs to pin a journal section after its view retires.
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
        let pending: Vec<_> = pending.into_iter().collect();
        let verified: Vec<_> = verified.into_iter().collect();
        let Some(route) = Route::new::<E, _>(self.policy, self.epoch, subject) else {
            let invalid: BTreeSet<_> = pending.into_iter().map(|a| a.signer).collect();
            return Err(Verification::new(Vec::new(), invalid.into_iter().collect()));
        };

        // Verify cheap WOTS+C votes first so pending fallback votes can be skipped whenever
        // verified votes plus newly verified WOTS+C votes already form a quorum.
        let mut invalid = BTreeSet::new();
        let mut pending_wots = Vec::new();
        let mut pending_fallback = Vec::new();
        for att in pending {
            match att.signature.get() {
                Some(Proof::Wots(s)) if route.accepts_wots(s.slot) => {
                    pending_wots.push(Attestation::<Wots<P, V, E>> {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                Some(Proof::Fallback(s)) => {
                    pending_fallback.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                _ => {
                    invalid.insert(att.signer);
                }
            }
        }

        let mut verified_pending = Vec::new();
        if !pending_wots.is_empty() {
            let result = self
                .wots
                .verify_attestations(rng, subject, pending_wots, strategy);
            invalid.extend(result.invalid);
            verified_pending.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("a verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Wots(vote.clone()).into(),
                }
            }));
        }

        let quorum = N3f1::quorum(self.committee_size) as usize;
        if invalid.is_empty() && verified.len() + verified_pending.len() >= quorum {
            let combined = verified_pending
                .iter()
                .cloned()
                .chain(verified.iter().copied().cloned());
            if let Some(all) = NonEmpty::try_new(combined)
                && let Ok(certificate) = self.assemble(all, strategy)
            {
                return Ok(certificate);
            }
        }

        // Verify pending fallback votes when needed for quorum or when any input failed,
        // ensuring Err always reports verification results for all pending votes.
        if !pending_fallback.is_empty() {
            let result =
                self.fallback
                    .verify_attestations(rng, subject, pending_fallback, strategy);
            invalid.extend(result.invalid);
            verified_pending.extend(result.verified.into_iter().map(|att| {
                let sig = att.signature.get().expect("a verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Fallback(sig.clone()).into(),
                }
            }));
        }

        if !invalid.is_empty() {
            return Err(Verification::new(
                verified_pending,
                invalid.into_iter().collect(),
            ));
        }
        let Some(all) = NonEmpty::try_new(
            verified_pending
                .iter()
                .cloned()
                .chain(verified.into_iter().cloned()),
        ) else {
            return Err(Verification::new(verified_pending, Vec::new()));
        };
        self.assemble(all, strategy)
            .map_err(|_| Verification::new(verified_pending, Vec::new()))
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        // Validate every input before selecting the smallest quorum subset.
        let n = self.committee_size.get() as usize;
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
                    if !self.wots.has_roots(att.signer) || (s.slot as usize) >= E::SLOTS {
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
        self.pack_smallest_quorum(wots, fallback)
    }

    fn is_attributable() -> bool {
        true
    }

    fn is_batchable() -> bool {
        true
    }

    fn can_shrink_certificate<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        certificate: &Self::Certificate,
    ) -> bool {
        let quorum = N3f1::quorum(self.committee_size) as usize;
        let total = certificate
            .wots
            .as_ref()
            .map_or(0, |w| w.signatures().len())
            + certificate
                .fallback
                .as_ref()
                .map_or(0, |f| f.signatures().len());
        if total > quorum {
            return true;
        }
        if certificate.fallback.is_none() || !self.has_wots_roots {
            return false;
        }
        let Some(route) = Route::new::<E, _>(self.policy, self.epoch, subject) else {
            return false;
        };
        route.policy == Policy::Counter || route.assigned.is_some()
    }

    fn shrink_certificate<'a, R, D, I, J>(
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
        let quorum = N3f1::quorum(self.committee_size) as usize;
        let Some(route) = Route::new::<E, _>(self.policy, self.epoch, subject) else {
            return (certificate, Vec::new());
        };

        // Start from the WOTS+C signatures already present in the verified certificate.
        let mut wots_map: BTreeMap<Participant, VoteSignature<V, E>> = BTreeMap::new();
        if let Some(w) = &certificate.wots {
            for (signer, sig) in w.signers().iter().zip(w.signatures().iter()) {
                wots_map.insert(signer, sig.clone());
            }
        }

        // Absorb already-verified local WOTS+C votes up to quorum.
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

        // Verify pending WOTS+C candidates only if more WOTS+C votes can replace fallback votes.
        // Pending fallback votes are ignored since they cannot shrink the certificate.
        let mut invalid = BTreeSet::new();
        if wots_map.len() < quorum {
            let mut candidates = Vec::new();
            let mut seen_candidates = BTreeSet::new();
            for att in pending {
                if wots_map.contains_key(&att.signer) || !seen_candidates.insert(att.signer) {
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

        let wots_entries: Vec<(Participant, VoteSignature<V, E>)> =
            wots_map.into_iter().take(quorum).collect();
        let wots_signers: BTreeSet<Participant> =
            wots_entries.iter().map(|(signer, _)| *signer).collect();
        let needed_fallback = quorum.saturating_sub(wots_entries.len());

        // Retain only the minimum disjoint fallback signatures needed to complete quorum.
        let fallback_entries: Vec<(Participant, Lazy<K::Signature>)> = if needed_fallback == 0 {
            Vec::new()
        } else if let Some(fb) = &certificate.fallback {
            fb.signers()
                .iter()
                .zip(fb.signatures().iter())
                .filter(|(signer, _)| !wots_signers.contains(signer))
                .take(needed_fallback)
                .map(|(signer, sig)| (signer, sig.clone()))
                .collect()
        } else {
            Vec::new()
        };

        let old_wots = certificate
            .wots
            .as_ref()
            .map_or(0, |w| w.signatures().len());
        let old_fb = certificate
            .fallback
            .as_ref()
            .map_or(0, |f| f.signatures().len());
        if wots_entries.len() + fallback_entries.len() < quorum
            || (fallback_entries.len() >= old_fb
                && wots_entries.len() + fallback_entries.len() >= old_wots + old_fb)
        {
            return (certificate, invalid.into_iter().collect());
        }

        let shrunk = self
            .pack_smallest_quorum(wots_entries, fallback_entries)
            .expect("shrunk quorum must assemble");
        (shrunk, invalid.into_iter().collect())
    }
}
