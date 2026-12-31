//! Three-tier Simplex signing, verification, optimal quorum assembly, certificate shrinking, and
//! replay for [super::Suite].

use super::{
    Certificate, Error, Fallback, Keys, Notarizer, Part, Proof, Registration, Route, Suite,
    ViewHorizon, check_config, counter, namespaces,
    private::{NotarizeEngine as _, SealedNotarizer},
    proof::quorum_three,
    quorum, roster_commitment,
};
use crate::{
    simplex::{scheme::wots_c::fallback, types::Subject},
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
use commonware_cryptography_wots_c::consensus as wots_consensus;
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults, N3f1, Participant, TryFromIterator as _,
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

type NotarizeEngineOf<S> = <<S as Suite>::Notarize as SealedNotarizer>::Engine;
type NotarizeSlotSigner<P, S> = Arc<
    Mutex<
        <NotarizeEngineOf<S> as super::private::NotarizeEngine<<S as Suite>::Notarize>>::SlotSigner<
            P,
        >,
    >,
>;
type QuasiSlotSigner<P, S> = Arc<
    Mutex<
        quasi_consensus::SlotSigner<
            P,
            <S as Suite>::Quasi,
            <S as Suite>::QuasiLayout,
            crate::simplex::scheme::Namespace,
        >,
    >,
>;

type QuasiVote<S> = quasi_consensus::VoteSignature<<S as Suite>::Quasi, <S as Suite>::QuasiLayout>;
type CounterVote<S> =
    wots_consensus::VoteSignature<<S as Suite>::Counter, <S as Suite>::CounterLayout>;
type OverflowCert<S, K> = fallback::Certificate<
    wots_consensus::Certificate<<S as Suite>::Counter, <S as Suite>::CounterLayout>,
    individual::Certificate<<K as Signer>::Signature>,
>;

enum Tier1Votes<S: Suite> {
    None,
    Notarize(Vec<(Participant, <S::Notarize as Notarizer>::Vote)>),
    Quasi(Vec<(Participant, QuasiVote<S>)>),
}

/// Three-tier Simplex consensus scheme for suite `S` with identity keys `P` and stateless
/// fallback signer `K`.
pub struct Scheme<P: PublicKey, S: Suite, K: Signer> {
    epoch: Epoch,
    horizon: ViewHorizon,
    committee_size: NonZeroU32,
    has_tier1_roots: bool,
    has_counter_roots: bool,
    pub(super) notarize:
        <NotarizeEngineOf<S> as super::private::NotarizeEngine<S::Notarize>>::Verifier<P>,
    pub(super) quasi: quorum::QuorumVerifier<P, S::Quasi, S::QuasiLayout>,
    pub(super) counter: counter::Scheme<P, S::Counter, S::CounterLayout>,
    pub(super) fallback: Arc<Fallback<P, K>>,
    notarize_signer: Option<NotarizeSlotSigner<P, S>>,
    quasi_signer: Option<QuasiSlotSigner<P, S>>,
}

impl<P: PublicKey, S: Suite, K: Signer> Clone for Scheme<P, S, K> {
    fn clone(&self) -> Self {
        Self {
            epoch: self.epoch,
            horizon: self.horizon,
            committee_size: self.committee_size,
            has_tier1_roots: self.has_tier1_roots,
            has_counter_roots: self.has_counter_roots,
            notarize: self.notarize.clone(),
            quasi: self.quasi.clone(),
            counter: self.counter.clone(),
            fallback: self.fallback.clone(),
            notarize_signer: self.notarize_signer.clone(),
            quasi_signer: self.quasi_signer.clone(),
        }
    }
}

impl<P: PublicKey, S: Suite, K: Signer> fmt::Debug for Scheme<P, S, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scheme")
            .field("epoch", &self.epoch)
            .field("horizon", &self.horizon)
            .field("committee_size", &self.committee_size)
            .field("me", &self.me())
            .finish_non_exhaustive()
    }
}

impl<P: PublicKey, S: Suite, K: Signer> Scheme<P, S, K> {
    /// Builds a signing scheme for one registered participant.
    ///
    /// Any omitted one-time tree in `keys` degrades to the next tier (`Tier-1 -> Counter ->
    /// Fallback`). Once a validator runs with `keys.counter = None` in an epoch, its journal stops
    /// pinning spent counter slots. Do not re-supply that counter tree in the same epoch unless
    /// its highest spent slot is recovered independently.
    pub fn signer(
        base: &[u8],
        epoch: Epoch,
        horizon: ViewHorizon,
        participants: Map<P, Registration<S, K::PublicKey>>,
        keys: Keys<S, K>,
    ) -> Result<Self, Error> {
        Self::new(base, epoch, horizon, participants, Some(keys))
    }

    /// Builds a read-only verifier scheme for the registered committee.
    pub fn verifier(
        base: &[u8],
        epoch: Epoch,
        horizon: ViewHorizon,
        participants: Map<P, Registration<S, K::PublicKey>>,
    ) -> Result<Self, Error> {
        Self::new(base, epoch, horizon, participants, None)
    }

    /// Returns the configured Tier-1 aligned view horizon (`H1`).
    pub const fn horizon(&self) -> ViewHorizon {
        self.horizon
    }

    /// Returns the Tier-2 Counter WOTS+C next slot, including after exhaustion, or `None` for a
    /// verifier or signer without a counter tree.
    pub fn next_counter_slot(&self) -> Option<u64> {
        self.counter.next_slot()
    }

    fn new(
        base: &[u8],
        epoch: Epoch,
        horizon: ViewHorizon,
        participants: Map<P, Registration<S, K::PublicKey>>,
        local: Option<Keys<S, K>>,
    ) -> Result<Self, Error> {
        let n_u32 = u32::try_from(participants.len()).map_err(|_| Error::InvalidCommitteeSize)?;
        let committee_size = NonZeroU32::new(n_u32).ok_or(Error::InvalidCommitteeSize)?;
        check_config::<S>(committee_size, horizon)?;

        // Unzip the single identity-ordered map into per-tier registration maps so every tier
        // shares the exact same committee indices and rejects duplicate registered roots or keys.
        let mut seen_counter = BTreeSet::new();
        let mut has_tier1_roots = false;
        let mut has_counter_roots = false;
        for reg in participants.values() {
            if reg.notarize.is_some() || reg.quasi.is_some() {
                has_tier1_roots = true;
            }
            if let Some(roots) = &reg.counter {
                has_counter_roots = true;
                if !seen_counter.insert(roots) {
                    return Err(Error::DuplicateRegistration);
                }
            }
        }
        drop(seen_counter);

        let mut notarize_pairs = Vec::with_capacity(participants.len());
        let mut quasi_pairs = Vec::with_capacity(participants.len());
        let mut counter_pairs = Vec::with_capacity(participants.len());
        let mut fallback_pairs = Vec::with_capacity(participants.len());
        for (id, reg) in participants.into_iter() {
            notarize_pairs.push((id.clone(), reg.notarize));
            quasi_pairs.push((id.clone(), reg.quasi));
            counter_pairs.push((id.clone(), reg.counter));
            fallback_pairs.push((id, reg.fallback));
        }
        let notarize_roots =
            Map::try_from_iter(notarize_pairs).map_err(|_| Error::DuplicateRegistration)?;
        let quasi_roots =
            Map::try_from_iter(quasi_pairs).map_err(|_| Error::DuplicateRegistration)?;
        let counter_roots =
            Map::try_from_iter(counter_pairs).map_err(|_| Error::DuplicateRegistration)?;
        let fallback_keys =
            BiMap::try_from(fallback_pairs).map_err(|_| Error::DuplicateRegistration)?;

        let digest = roster_commitment::<S>(&fallback_keys);
        let (notarize_ns, quasi_ns, counter_ns, fallback_ns) =
            namespaces::<S>(base, epoch, horizon, &digest);

        let notarize =
            NotarizeEngineOf::<S>::new_verifier_optional(notarize_ns.as_ref(), notarize_roots)
                .ok_or(Error::DuplicateRegistration)?;
        let quasi = quorum::QuorumVerifier::new_optional(quasi_ns.as_ref(), quasi_roots)
            .ok_or(Error::DuplicateRegistration)?;

        let (notarize_signer, quasi_signer, counter_scheme, fallback_scheme) =
            if let Some(keys) = local {
                let h1 = horizon.get() as usize;
                let q_needed = h1.checked_mul(2).ok_or(Error::IncompatibleHorizon)?;
                let fb = Fallback::signer(fallback_ns.as_ref(), fallback_keys, keys.fallback)
                    .ok_or(Error::InvalidLocalKeys)?;
                let index = fb
                    .me()
                    .and_then(|m| m.signer())
                    .ok_or(Error::InvalidLocalKeys)?;

                let ns_signer = if let Some(tree) = keys.notarize {
                    if NotarizeEngineOf::<S>::tree_max_slots(&tree) < h1 {
                        return Err(Error::InvalidLocalKeys);
                    }
                    let signer = NotarizeEngineOf::<S>::new_slot_signer(&notarize, tree)
                        .ok_or(Error::InvalidLocalKeys)?;
                    if NotarizeEngineOf::<S>::slot_signer_index(&signer) != index {
                        return Err(Error::InvalidLocalKeys);
                    }
                    Some(Arc::new(Mutex::new(signer)))
                } else {
                    None
                };

                let qs_signer = if let Some(tree) = keys.quasi {
                    if tree.max_slots() < q_needed {
                        return Err(Error::InvalidLocalKeys);
                    }
                    let signer = quasi.slot_signer(tree).ok_or(Error::InvalidLocalKeys)?;
                    if signer.index() != index {
                        return Err(Error::InvalidLocalKeys);
                    }
                    Some(Arc::new(Mutex::new(signer)))
                } else {
                    None
                };

                let counter_scheme = if let Some(tree) = keys.counter {
                    if tree.max_slots() != S::CounterLayout::SLOTS {
                        return Err(Error::InvalidLocalKeys);
                    }
                    let scheme =
                        counter::Scheme::signer_optional(counter_ns.as_ref(), counter_roots, tree)
                            .ok_or(Error::InvalidLocalKeys)?;
                    if scheme.me().and_then(|m| m.signer()) != Some(index) {
                        return Err(Error::InvalidLocalKeys);
                    }
                    scheme
                } else {
                    counter::Scheme::verifier_optional(counter_ns.as_ref(), counter_roots)
                        .ok_or(Error::DuplicateRegistration)?
                };

                (ns_signer, qs_signer, counter_scheme, fb)
            } else {
                (
                    None,
                    None,
                    counter::Scheme::verifier_optional(counter_ns.as_ref(), counter_roots)
                        .ok_or(Error::DuplicateRegistration)?,
                    Fallback::verifier(fallback_ns.as_ref(), fallback_keys),
                )
            };

        Ok(Self {
            epoch,
            horizon,
            committee_size,
            has_tier1_roots,
            has_counter_roots,
            notarize,
            quasi,
            counter: counter_scheme,
            fallback: Arc::new(fallback_scheme),
            notarize_signer,
            quasi_signer,
        })
    }

    fn sign_overflow<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        finalized: u64,
    ) -> Option<Attestation<Self>> {
        if let Some(att) = self.counter.sign_after(subject, finalized) {
            return Some(Attestation {
                signer: att.signer,
                signature: Proof::Counter(att.signature.get()?.clone()).into(),
            });
        }
        let att = self.fallback.sign(subject)?;
        Some(Attestation {
            signer: att.signer,
            signature: Proof::Fallback(att.signature.get()?.clone()).into(),
        })
    }

    /// Packs validated, disjoint votes into the smallest exact-quorum certificate preferring
    /// Tier 1, then Counter WOTS+C, then stateless fallback.
    fn pack_smallest_quorum(
        &self,
        tier1: Tier1Votes<S>,
        mut counter: Vec<(Participant, CounterVote<S>)>,
        mut fallback: Vec<(Participant, Lazy<K::Signature>)>,
        strategy: &impl Strategy,
    ) -> Result<<Self as Verifier>::Certificate, AssemblyError> {
        let quorum = N3f1::quorum(self.committee_size) as usize;
        let t1_avail = match &tier1 {
            Tier1Votes::None => 0,
            Tier1Votes::Notarize(v) => v.len(),
            Tier1Votes::Quasi(v) => v.len(),
        };
        let found = t1_avail + counter.len() + fallback.len();
        if found < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum as u32,
                found as u32,
            ));
        }

        let t1_take = t1_avail.min(quorum);
        let rem_after_t1 = quorum - t1_take;
        let c_take = counter.len().min(rem_after_t1);
        let f_take = rem_after_t1 - c_take;

        let n = self.committee_size.get();
        let overflow = if c_take == 0 && f_take == 0 {
            None
        } else {
            counter.sort_by_key(|(signer, _)| *signer);
            counter.truncate(c_take);
            fallback.sort_by_key(|(signer, _)| *signer);
            fallback.truncate(f_take);

            let wots = (!counter.is_empty())
                .then(|| {
                    let signers = Signers::new(n, counter.iter().map(|(s, _)| *s))?;
                    let signatures = counter.into_iter().map(|(_, s)| s).collect();
                    Ok(wots_consensus::Certificate::new(signers, signatures)
                        .expect("non-empty unique signers match signatures"))
                })
                .transpose()?;
            let fb = (!fallback.is_empty())
                .then(|| {
                    let signers = Signers::new(n, fallback.iter().map(|(s, _)| *s))?;
                    let signatures = fallback.into_iter().map(|(_, s)| s).collect();
                    Ok(individual::Certificate::new(signers, signatures))
                })
                .transpose()?;
            Some(fallback::Certificate { wots, fallback: fb })
        };

        match tier1 {
            Tier1Votes::None => Ok(Certificate::Overflow(
                overflow.expect("non-empty quorum without tier-1 votes requires overflow"),
            )),
            Tier1Votes::Notarize(mut votes) => {
                votes.sort_by_key(|(signer, _)| *signer);
                votes.truncate(t1_take);
                let cert =
                    NotarizeEngineOf::<S>::assemble_partial(&self.notarize, votes, strategy)?;
                match overflow {
                    None => Ok(Certificate::Notarize(cert)),
                    Some(o) => Ok(Certificate::HybridNotarize(cert, o)),
                }
            }
            Tier1Votes::Quasi(mut votes) => {
                votes.sort_by_key(|(signer, _)| *signer);
                votes.truncate(t1_take);
                let atts = NonEmpty::try_new(votes.into_iter().map(|(signer, vote)| Attestation {
                    signer,
                    signature: vote.into(),
                }))
                .expect("truncated tier-1 quasi votes are non-empty");
                let cert = self.quasi.assemble_with::<Part, _>(atts)?;
                match overflow {
                    None => Ok(Certificate::Quasi(cert)),
                    Some(o) => Ok(Certificate::HybridQuasi(cert, o)),
                }
            }
        }
    }
}

impl<P: PublicKey, S: Suite, K: Signer> Roster for Scheme<P, S, K> {
    type Name = P;

    fn me(&self) -> Option<Membership> {
        self.fallback.me()
    }

    fn participants(&self) -> &Set<P> {
        self.quasi.participants()
    }
}

impl<P: PublicKey, S: Suite, K: Signer> UnboundedCodec for Scheme<P, S, K> {
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl<P: PublicKey, S: Suite, K: Signer> Verifier for Scheme<P, S, K> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = Certificate<
        <S::Notarize as Notarizer>::Cert,
        quasi_consensus::Certificate<S::Quasi, S::QuasiLayout>,
        fallback::Certificate<
            wots_consensus::Certificate<S::Counter, S::CounterLayout>,
            individual::Certificate<K::Signature>,
        >,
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
                    if !NotarizeEngineOf::<S>::cert_slots_match(cert, slot)
                        || quorum_three(
                            self.committee_size,
                            Some(NotarizeEngineOf::<S>::cert_signers(cert)),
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
                    if !cert.signatures().iter().all(|s| s.slot == slot)
                        || quorum_three(self.committee_size, Some(cert.signers()), None, None)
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
                        self.committee_size,
                        None,
                        wots.map(wots_consensus::Certificate::signers),
                        fb.map(individual::Certificate::signers),
                    )
                    .is_err()
                    {
                        continue;
                    }
                    if let Some(c) = fb
                        && !self.fallback.verify_certificate(rng, *subject, c, strategy)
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
                        || !NotarizeEngineOf::<S>::cert_slots_match(notarize, slot)
                        || quorum_three(
                            self.committee_size,
                            Some(NotarizeEngineOf::<S>::cert_signers(notarize)),
                            wots.map(wots_consensus::Certificate::signers),
                            fb.map(individual::Certificate::signers),
                        )
                        .is_err()
                    {
                        continue;
                    }
                    if let Some(c) = fb
                        && !self.fallback.verify_certificate(rng, *subject, c, strategy)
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
                        || !quasi.signatures().iter().all(|s| s.slot == slot)
                        || quorum_three(
                            self.committee_size,
                            Some(quasi.signers()),
                            wots.map(wots_consensus::Certificate::signers),
                            fb.map(individual::Certificate::signers),
                        )
                        .is_err()
                    {
                        continue;
                    }
                    if let Some(c) = fb
                        && !self.fallback.verify_certificate(rng, *subject, c, strategy)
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
            let results = NotarizeEngineOf::<S>::verify_certificates_partial(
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
        let notarize = NotarizeEngineOf::<S>::max_certificate_size::<P>(participants);
        let quasi = quorum::QuorumVerifier::<P, S::Quasi, S::QuasiLayout>::max_certificate_size(
            participants,
        );
        let counter =
            counter::Scheme::<P, S::Counter, S::CounterLayout>::max_certificate_size(participants);
        let fallback = Fallback::<P, K>::max_certificate_size(participants);
        let overflow = 2usize.saturating_add(counter.saturating_add(fallback));
        1usize.saturating_add(max(notarize, quasi).saturating_add(overflow))
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants().len()
    }
}

impl<P: PublicKey, S: Suite, K: Signer> StatefulSigner for Scheme<P, S, K> {
    fn sign_after<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        finalized: u64,
    ) -> Option<Attestation<Self>> {
        let route = Route::new(self.epoch, self.horizon, subject)?;
        match route {
            Route::Notarize(slot) => {
                // Once a validator holds a Tier-1 Notarize tree, never fall back after spending
                // its assigned slot.
                if let Some(signer) = &self.notarize_signer {
                    let mut signer = signer.lock();
                    let sig = NotarizeEngineOf::<S>::slot_signer_sign(&mut *signer, slot, subject)?;
                    return Some(Attestation {
                        signer: NotarizeEngineOf::<S>::slot_signer_index(&*signer),
                        signature: Proof::Notarize(sig).into(),
                    });
                }
                self.sign_overflow(subject, finalized)
            }
            Route::Quasi(slot) => {
                // Finalize (2*(v-1)) and Nullify (2*(v-1)+1) share a mutually exclusive pair.
                // Never fall back after either slot in the pair has been spent.
                if let Some(signer) = &self.quasi_signer {
                    let exclude = slot ^ 1;
                    let mut signer = signer.lock();
                    let sig = signer.sign_exclusive(slot, exclude, subject)?;
                    return Some(Attestation {
                        signer: signer.index(),
                        signature: Proof::Quasi(sig).into(),
                    });
                }
                self.sign_overflow(subject, finalized)
            }
            Route::Overflow => self.sign_overflow(subject, finalized),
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
                    NotarizeEngineOf::<S>::slot_signer_mark_spent(
                        &mut *guard,
                        NotarizeEngineOf::<S>::vote_slot(vote),
                    );
                }
                None
            }
            Proof::Quasi(vote) => {
                // Replay marks both slots in the Finalize/Nullify pair spent.
                if let Some(signer) = &self.quasi_signer {
                    let mut guard = signer.lock();
                    guard.mark_spent(vote.slot);
                    guard.mark_spent(vote.slot ^ 1);
                }
                None
            }
            Proof::Counter(vote) => {
                self.counter.next_slot()?;
                let slot = u64::from(vote.slot);
                self.counter.recover_slot(slot);
                Some(slot)
            }
            Proof::Fallback(_) => None,
        }
    }
}

impl<P: PublicKey, S: Suite, K: Signer> Attester for Scheme<P, S, K> {
    type Signature = Proof<
        <S::Notarize as Notarizer>::Vote,
        quasi_consensus::VoteSignature<S::Quasi, S::QuasiLayout>,
        wots_consensus::VoteSignature<S::Counter, S::CounterLayout>,
        K::Signature,
    >;

    fn verify_attestation<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool {
        let signer = attestation.signer;
        match (
            Route::new(self.epoch, self.horizon, subject),
            attestation.signature.get(),
        ) {
            (Some(Route::Notarize(slot)), Some(Proof::Notarize(s)))
                if NotarizeEngineOf::<S>::vote_slot(s) == slot =>
            {
                NotarizeEngineOf::<S>::verify_attestation(
                    &self.notarize,
                    rng,
                    subject,
                    signer,
                    s.clone(),
                    strategy,
                )
            }
            (Some(Route::Quasi(slot)), Some(Proof::Quasi(s))) if s.slot == slot => {
                self.quasi.verify_attestation(
                    rng,
                    subject,
                    &Attestation {
                        signer,
                        signature: s.clone().into(),
                    },
                    strategy,
                )
            }
            (Some(_), Some(Proof::Counter(s))) => self.counter.verify_attestation(
                rng,
                subject,
                &Attestation {
                    signer,
                    signature: s.clone().into(),
                },
                strategy,
            ),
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
        let mut quasi_batch = Vec::new();
        let mut counter_batch = Vec::new();
        let mut fallback_batch = Vec::new();
        let mut verified = Vec::new();
        let route = Route::new(self.epoch, self.horizon, subject);

        for att in attestations {
            match (route, att.signature.get()) {
                (Some(Route::Notarize(slot)), Some(Proof::Notarize(s)))
                    if NotarizeEngineOf::<S>::vote_slot(s) == slot =>
                {
                    notarize_batch.push((att.signer, s.clone()));
                }
                (Some(Route::Quasi(slot)), Some(Proof::Quasi(s))) if s.slot == slot => {
                    quasi_batch.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (Some(_), Some(Proof::Counter(s))) => {
                    counter_batch.push(Attestation {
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

        if !notarize_batch.is_empty() {
            let (ok, bad) = NotarizeEngineOf::<S>::verify_attestations(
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
        if !quasi_batch.is_empty() {
            let result = self
                .quasi
                .verify_attestations(rng, subject, quasi_batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Quasi(vote.clone()).into(),
                }
            }));
        }
        if !counter_batch.is_empty() {
            let result = self
                .counter
                .verify_attestations(rng, subject, counter_batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Counter(vote.clone()).into(),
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
        let pending: Vec<_> = pending.into_iter().collect();
        let verified: Vec<_> = verified.into_iter().collect();
        let Some(route) = Route::new(self.epoch, self.horizon, subject) else {
            let invalid: BTreeSet<_> = pending.into_iter().map(|a| a.signer).collect();
            return Err(Verification::new(Vec::new(), invalid.into_iter().collect()));
        };

        // Verify cheap hash-based votes (Tier-1 and Counter) first so pending stateless fallback
        // votes can be skipped whenever quorum is already met cleanly.
        let mut invalid = BTreeSet::new();
        let mut pending_notarize = Vec::new();
        let mut pending_quasi = Vec::new();
        let mut pending_counter = Vec::new();
        let mut pending_fallback = Vec::new();

        for att in pending {
            match (route, att.signature.get()) {
                (Route::Notarize(slot), Some(Proof::Notarize(s)))
                    if NotarizeEngineOf::<S>::vote_slot(s) == slot =>
                {
                    pending_notarize.push((att.signer, s.clone()));
                }
                (Route::Quasi(slot), Some(Proof::Quasi(s))) if s.slot == slot => {
                    pending_quasi.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (_, Some(Proof::Counter(s))) => {
                    pending_counter.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (_, Some(Proof::Fallback(s))) => {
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
        if !pending_notarize.is_empty() {
            let (ok, bad) = NotarizeEngineOf::<S>::verify_attestations(
                &self.notarize,
                rng,
                subject,
                pending_notarize,
                strategy,
            );
            invalid.extend(bad);
            verified_pending.extend(ok.into_iter().map(|(signer, vote)| Attestation {
                signer,
                signature: Proof::Notarize(vote).into(),
            }));
        }
        if !pending_quasi.is_empty() {
            let result = self
                .quasi
                .verify_attestations(rng, subject, pending_quasi, strategy);
            invalid.extend(result.invalid);
            verified_pending.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Quasi(vote.clone()).into(),
                }
            }));
        }
        if !pending_counter.is_empty() {
            let result = self
                .counter
                .verify_attestations(rng, subject, pending_counter, strategy);
            invalid.extend(result.invalid);
            verified_pending.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Counter(vote.clone()).into(),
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

        // Verify pending fallback votes when needed for quorum or when an earlier vote failed,
        // ensuring Err always reports verification results across all pending votes.
        if !pending_fallback.is_empty() {
            let result =
                self.fallback
                    .verify_attestations(rng, subject, pending_fallback, strategy);
            invalid.extend(result.invalid);
            verified_pending.extend(result.verified.into_iter().map(|att| {
                let sig = att.signature.get().expect("verified vote must decode");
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
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        let n = self.committee_size.get() as usize;
        let mut seen = BTreeSet::new();
        let mut notarize_votes = Vec::new();
        let mut quasi_votes = Vec::new();
        let mut counter_votes = Vec::new();
        let mut fallback_votes = Vec::new();
        let mut notarize_slot: Option<u32> = None;
        let mut quasi_slot: Option<u32> = None;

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
                    if !NotarizeEngineOf::<S>::has_roots(&self.notarize, att.signer) {
                        return Err(AssemblyError::MalformedSignature(att.signer));
                    }
                    let slot = NotarizeEngineOf::<S>::vote_slot(vote);
                    if slot >= self.horizon.get() {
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
                Proof::Quasi(vote) => {
                    if !self.quasi.has_roots(att.signer)
                        || u64::from(vote.slot) >= u64::from(self.horizon.get()) * 2
                    {
                        return Err(AssemblyError::MalformedSignature(att.signer));
                    }
                    match quasi_slot {
                        Some(expected) if expected != vote.slot => {
                            return Err(AssemblyError::RecoveryFailed);
                        }
                        None => quasi_slot = Some(vote.slot),
                        _ => {}
                    }
                    quasi_votes.push((att.signer, vote.clone()));
                }
                Proof::Counter(vote) => {
                    if !self.counter.has_roots(att.signer)
                        || (vote.slot as usize) >= S::CounterLayout::SLOTS
                    {
                        return Err(AssemblyError::MalformedSignature(att.signer));
                    }
                    counter_votes.push((att.signer, vote.clone()));
                }
                Proof::Fallback(sig) => {
                    fallback_votes.push((att.signer, sig.clone().into()));
                }
            }
        }

        // Notarize and Quasi votes belong to mutually exclusive roles and cannot share a quorum.
        if !notarize_votes.is_empty() && !quasi_votes.is_empty() {
            let offending = quasi_votes[0].0;
            return Err(AssemblyError::MalformedSignature(offending));
        }

        let tier1 = if !notarize_votes.is_empty() {
            Tier1Votes::Notarize(notarize_votes)
        } else if !quasi_votes.is_empty() {
            Tier1Votes::Quasi(quasi_votes)
        } else {
            Tier1Votes::None
        };

        self.pack_smallest_quorum(tier1, counter_votes, fallback_votes, strategy)
    }

    fn is_attributable() -> bool {
        false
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
        let Some(route) = Route::new(self.epoch, self.horizon, subject) else {
            return false;
        };
        match certificate {
            Certificate::Notarize(c) => NotarizeEngineOf::<S>::cert_len(c) > quorum,
            Certificate::Quasi(c) => c.signatures().len() > quorum,
            Certificate::Overflow(o) => {
                let total = o.wots.as_ref().map_or(0, |w| w.signatures().len())
                    + o.fallback.as_ref().map_or(0, |f| f.signatures().len());
                let can_tier1 = !matches!(route, Route::Overflow) && self.has_tier1_roots;
                total > quorum
                    || (o.fallback.is_some() && (can_tier1 || self.has_counter_roots))
                    || (o.wots.is_some() && can_tier1)
            }
            Certificate::HybridNotarize(_, _) | Certificate::HybridQuasi(_, _) => true,
        }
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
        let Some(route) = Route::new(self.epoch, self.horizon, subject) else {
            return (certificate, Vec::new());
        };

        // Past H1, an exact-quorum pure Counter certificate cannot shrink further.
        if route == Route::Overflow
            && let Certificate::Overflow(o) = &certificate
            && o.fallback.is_none()
            && o.wots
                .as_ref()
                .is_some_and(|w| w.signatures().len() <= quorum)
        {
            return (certificate, Vec::new());
        }

        // Extract already-verified votes from the certificate by tier.
        let mut notarize_map: BTreeMap<Participant, <S::Notarize as Notarizer>::Vote> =
            BTreeMap::new();
        let mut quasi_map: BTreeMap<
            Participant,
            quasi_consensus::VoteSignature<S::Quasi, S::QuasiLayout>,
        > = BTreeMap::new();
        let mut counter_map: BTreeMap<
            Participant,
            wots_consensus::VoteSignature<S::Counter, S::CounterLayout>,
        > = BTreeMap::new();
        let mut fallback_cert_entries: Vec<(Participant, Lazy<K::Signature>)> = Vec::new();

        let absorb_overflow =
            |o: &OverflowCert<S, K>, c_map: &mut BTreeMap<_, _>, fb_entries: &mut Vec<_>| {
                if let Some(w) = &o.wots {
                    for (signer, sig) in w.signers().iter().zip(w.signatures().iter()) {
                        c_map.insert(signer, sig.clone());
                    }
                }
                if let Some(fb) = &o.fallback {
                    for (signer, sig) in fb.signers().iter().zip(fb.signatures().iter()) {
                        fb_entries.push((signer, sig.clone()));
                    }
                }
            };

        match &certificate {
            Certificate::Notarize(c) => {
                for (signer, sig) in NotarizeEngineOf::<S>::cert_entries(c) {
                    notarize_map.insert(signer, sig);
                }
            }
            Certificate::Quasi(c) => {
                for (signer, sig) in c.signers().iter().zip(c.signatures().iter()) {
                    quasi_map.insert(signer, sig.clone());
                }
            }
            Certificate::Overflow(o) => {
                absorb_overflow(o, &mut counter_map, &mut fallback_cert_entries);
            }
            Certificate::HybridNotarize(n, o) => {
                for (signer, sig) in NotarizeEngineOf::<S>::cert_entries(n) {
                    notarize_map.insert(signer, sig);
                }
                absorb_overflow(o, &mut counter_map, &mut fallback_cert_entries);
            }
            Certificate::HybridQuasi(q, o) => {
                for (signer, sig) in q.signers().iter().zip(q.signatures().iter()) {
                    quasi_map.insert(signer, sig.clone());
                }
                absorb_overflow(o, &mut counter_map, &mut fallback_cert_entries);
            }
        }

        let old_t1 = match route {
            Route::Notarize(_) => notarize_map.len(),
            Route::Quasi(_) => quasi_map.len(),
            Route::Overflow => 0,
        };
        let old_c = counter_map.len();
        let old_fb = fallback_cert_entries.len();
        let old_rank = (
            old_fb,
            quorum.saturating_sub(old_t1),
            old_t1 + old_c + old_fb,
        );

        // Absorb already-verified local votes up to quorum in tier priority order.
        for att in verified {
            match (route, att.signature.get()) {
                (Route::Notarize(slot), Some(Proof::Notarize(sig)))
                    if notarize_map.len() < quorum
                        && NotarizeEngineOf::<S>::vote_slot(sig) == slot
                        && NotarizeEngineOf::<S>::has_roots(&self.notarize, att.signer)
                        && !notarize_map.contains_key(&att.signer) =>
                {
                    counter_map.remove(&att.signer);
                    notarize_map.insert(att.signer, sig.clone());
                }
                (Route::Quasi(slot), Some(Proof::Quasi(sig)))
                    if quasi_map.len() < quorum
                        && sig.slot == slot
                        && self.quasi.has_roots(att.signer)
                        && !quasi_map.contains_key(&att.signer) =>
                {
                    counter_map.remove(&att.signer);
                    quasi_map.insert(att.signer, sig.clone());
                }
                (_, Some(Proof::Counter(sig)))
                    if self.counter.has_roots(att.signer)
                        && !notarize_map.contains_key(&att.signer)
                        && !quasi_map.contains_key(&att.signer)
                        && !counter_map.contains_key(&att.signer) =>
                {
                    counter_map.insert(att.signer, sig.clone());
                }
                _ => {}
            }
        }

        // Verify pending Tier-1 candidates only when Tier-1 is still below quorum, and verify
        // pending Counter candidates only when Tier-1 + Counter are still below quorum. Pending
        // fallback votes are never verified since they cannot shrink the certificate.
        let mut invalid = BTreeSet::new();
        let mut pending_notarize = Vec::new();
        let mut pending_quasi = Vec::new();
        let mut pending_counter = Vec::new();
        let mut seen_pending = BTreeSet::new();

        let need_t1 = match route {
            Route::Notarize(_) => notarize_map.len() < quorum,
            Route::Quasi(_) => quasi_map.len() < quorum,
            Route::Overflow => false,
        };
        let need_counter_initially = match route {
            Route::Notarize(_) => notarize_map.len() + counter_map.len() < quorum,
            Route::Quasi(_) => quasi_map.len() + counter_map.len() < quorum,
            Route::Overflow => counter_map.len() < quorum,
        };

        if need_t1 || need_counter_initially {
            for att in pending {
                if !seen_pending.insert(att.signer) {
                    continue;
                }
                match (route, att.signature.get()) {
                    (Route::Notarize(slot), Some(Proof::Notarize(sig)))
                        if NotarizeEngineOf::<S>::vote_slot(sig) == slot =>
                    {
                        if need_t1 && !notarize_map.contains_key(&att.signer) {
                            pending_notarize.push((att.signer, sig.clone()));
                        }
                    }
                    (Route::Quasi(slot), Some(Proof::Quasi(sig))) if sig.slot == slot => {
                        if need_t1 && !quasi_map.contains_key(&att.signer) {
                            pending_quasi.push(Attestation {
                                signer: att.signer,
                                signature: sig.clone().into(),
                            });
                        }
                    }
                    (_, Some(Proof::Counter(sig))) => {
                        if need_counter_initially
                            && !notarize_map.contains_key(&att.signer)
                            && !quasi_map.contains_key(&att.signer)
                            && !counter_map.contains_key(&att.signer)
                        {
                            pending_counter.push(Attestation {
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
        }

        if !pending_notarize.is_empty() {
            let (ok, bad) = NotarizeEngineOf::<S>::verify_attestations(
                &self.notarize,
                rng,
                subject,
                pending_notarize,
                strategy,
            );
            invalid.extend(bad);
            for (signer, sig) in ok {
                counter_map.remove(&signer);
                notarize_map.insert(signer, sig);
            }
        }
        if !pending_quasi.is_empty() {
            let result = self
                .quasi
                .verify_attestations(rng, subject, pending_quasi, strategy);
            invalid.extend(result.invalid);
            for att in result.verified {
                if let Some(sig) = att.signature.get() {
                    counter_map.remove(&att.signer);
                    quasi_map.insert(att.signer, sig.clone());
                }
            }
        }

        let t1_after = match route {
            Route::Notarize(_) => notarize_map.len(),
            Route::Quasi(_) => quasi_map.len(),
            Route::Overflow => 0,
        };
        if t1_after + counter_map.len() < quorum && !pending_counter.is_empty() {
            pending_counter.retain(|att| {
                !notarize_map.contains_key(&att.signer)
                    && !quasi_map.contains_key(&att.signer)
                    && !counter_map.contains_key(&att.signer)
            });
            if !pending_counter.is_empty() {
                let result =
                    self.counter
                        .verify_attestations(rng, subject, pending_counter, strategy);
                invalid.extend(result.invalid);
                for att in result.verified {
                    if let Some(sig) = att.signature.get() {
                        counter_map.insert(att.signer, sig.clone());
                    }
                }
            }
        }

        // Select the exact minimal quorum preferring Tier 1, then Counter WOTS+C, then retained
        // fallback signatures from the original certificate.
        let mut chosen_signers = BTreeSet::new();
        let (tier1_votes, t1_take) = match route {
            Route::Notarize(_) if !notarize_map.is_empty() => {
                let entries: Vec<_> = notarize_map.into_iter().take(quorum).collect();
                for (signer, _) in &entries {
                    chosen_signers.insert(*signer);
                }
                let len = entries.len();
                (Tier1Votes::Notarize(entries), len)
            }
            Route::Quasi(_) if !quasi_map.is_empty() => {
                let entries: Vec<_> = quasi_map.into_iter().take(quorum).collect();
                for (signer, _) in &entries {
                    chosen_signers.insert(*signer);
                }
                let len = entries.len();
                (Tier1Votes::Quasi(entries), len)
            }
            _ => (Tier1Votes::None, 0),
        };

        let need_c = quorum.saturating_sub(t1_take);
        let counter_entries: Vec<_> = counter_map
            .into_iter()
            .filter(|(signer, _)| !chosen_signers.contains(signer))
            .take(need_c)
            .collect();
        for (signer, _) in &counter_entries {
            chosen_signers.insert(*signer);
        }
        let c_take = counter_entries.len();

        let need_fb = quorum.saturating_sub(t1_take + c_take);
        let fallback_entries: Vec<_> = if need_fb == 0 {
            Vec::new()
        } else {
            fallback_cert_entries
                .into_iter()
                .filter(|(signer, _)| !chosen_signers.contains(signer))
                .take(need_fb)
                .collect()
        };
        let f_take = fallback_entries.len();

        let new_total = t1_take + c_take + f_take;
        let new_rank = (f_take, quorum.saturating_sub(t1_take), new_total);
        if new_total < quorum || new_rank >= old_rank {
            return (certificate, invalid.into_iter().collect());
        }

        let shrunk = self
            .pack_smallest_quorum(tier1_votes, counter_entries, fallback_entries, strategy)
            .expect("shrunk quorum must assemble");
        (shrunk, invalid.into_iter().collect())
    }
}
