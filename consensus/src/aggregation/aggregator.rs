//! Collect votes for one checkpoint.

use super::{
    scheme::Scheme,
    types::{Ack, Activity, Certificate, Item},
};
use crate::types::{Epoch, Height, Participant};
use commonware_cryptography::{Digest, certificate::Attestation};
use commonware_parallel::Strategy;
use commonware_utils::{Widen, non_empty, ordered::Quorum, sync::Mutex};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    mem,
    sync::{Arc, Weak},
};

/// A peer supplied invalid evidence for this checkpoint.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The authenticated peer does not own the claimed signer index.
    #[error("sender does not match signer")]
    PeerMismatch,
    /// The signature does not verify for this item.
    #[error("invalid acknowledgment")]
    InvalidAck,
    /// The certificate does not verify for this item.
    #[error("invalid certificate")]
    InvalidCertificate,
}

/// The checkpoint outcome and the signers whose pending votes failed verification.
pub type BatchResult<S, D> = (Option<Activity<S, D>>, Vec<Participant>);

/// Collects acknowledgments and certificates for one epoch and height.
///
/// Discard the aggregator after it returns an [Activity]. The caller owns retries and persistence.
///
/// Use one vote method per aggregator, either [Self::ack] or [Self::optimistic_ack].
/// [Self::ack] verifies only its own vote, so it cannot report the signers of invalid
/// votes that [Self::optimistic_ack] deferred.
pub struct Aggregator<S: Scheme<D>, D: Digest> {
    epoch: Epoch,
    height: Height,
    scheme: S,
    quorum: usize,
    max_faults: usize,
    // The vote method of the first call: true for optimistic_ack, false for ack.
    optimistic: Option<bool>,
    state: State<S, D>,
}

enum State<S: Scheme<D>, D: Digest> {
    Early(Arc<Mutex<Early<S, D>>>),
    Local {
        digest: D,
        own: Option<Participant>,
        acks: BTreeMap<Participant, Ack<S, D>>,
        pending: BTreeMap<Participant, Attestation<S>>,
        dissent: BTreeSet<Participant>,
    },
}

// Keep the first vote per signer. Two different votes prove dissent for any local digest.
struct Early<S: Scheme<D>, D: Digest> {
    acks: BTreeMap<Participant, Ack<S, D>>,
    equivocators: BTreeSet<Participant>,
    pending: Option<Certificate<S, D>>,
    conflicting: bool,
}

impl<S: Scheme<D>, D: Digest> Early<S, D> {
    fn conflicts(&self, digest: D, max_faults: usize) -> bool {
        self.conflicting
            || self
                .pending
                .as_ref()
                .is_some_and(|c| c.item.digest != digest)
            || self
                .acks
                .iter()
                .filter(|(signer, ack)| {
                    ack.item.digest != digest || self.equivocators.contains(*signer)
                })
                .nth(max_faults)
                .is_some()
    }
}

impl<S: Scheme<D>, D: Digest> Aggregator<S, D> {
    /// Creates an aggregator for a signer or a verifier with the full committee.
    ///
    /// # Panics
    ///
    /// Panics if a quorum could consist entirely of faulty signers or require their help.
    pub fn new(epoch: Epoch, height: Height, scheme: &S) -> Self {
        let participants = scheme.participants();
        let quorum: usize = Widen::widen(participants.quorum::<S::Faults>());
        let max_faults: usize = Widen::widen(participants.max_faults::<S::Faults>());
        assert!(max_faults < quorum && quorum <= participants.len().saturating_sub(max_faults));
        Self {
            epoch,
            height,
            scheme: scheme.clone(),
            quorum,
            max_faults,
            optimistic: None,
            state: State::Early(Arc::new(Mutex::new(Early {
                acks: BTreeMap::new(),
                equivocators: BTreeSet::new(),
                pending: None,
                conflicting: false,
            }))),
        }
    }

    /// Returns the local vote for retransmission, if this node signed.
    pub fn own(&self) -> Option<&Ack<S, D>> {
        match &self.state {
            State::Local {
                own: Some(signer),
                acks,
                ..
            } => acks.get(signer),
            _ => None,
        }
    }

    /// Checks whether verified evidence conflicts with a digest before [Self::local].
    ///
    /// Each call sees the evidence collected so far. The check holds a weak reference
    /// and returns `false` once the aggregator and any concurrent readers release the evidence.
    pub fn guard(&self) -> impl Fn(D) -> bool + Send + 'static + use<S, D> {
        let early = match &self.state {
            State::Early(early) => Arc::downgrade(early),
            State::Local { .. } => Weak::new(),
        };
        let max_faults = self.max_faults;
        move |digest| {
            early
                .upgrade()
                .is_some_and(|evidence| evidence.lock().conflicts(digest, max_faults))
        }
    }

    /// Supplies the local digest and signs it if the scheme can sign.
    ///
    /// A change of local digest signals divergence. Each instance signs at most once.
    /// After a restart the caller must supply the same digest for this epoch and height.
    pub fn local(&mut self, digest: D, strategy: &impl Strategy) -> Option<Activity<S, D>> {
        let item = Item {
            epoch: self.epoch,
            height: self.height,
            digest,
        };
        let early = match &self.state {
            State::Early(early) => early,
            State::Local {
                digest: previous, ..
            } => {
                return (*previous != digest).then_some(Activity::Diverged(item));
            }
        };
        let (outcome, mut acks, mut dissent) = {
            let mut early = early.lock();
            let outcome = if early.conflicts(digest, self.max_faults) {
                Some(Activity::Diverged(item.clone()))
            } else {
                early.pending.take().map(Activity::Certified)
            };
            (
                outcome,
                mem::take(&mut early.acks),
                mem::take(&mut early.equivocators),
            )
        };
        acks.retain(|&signer, ack| {
            if ack.item.digest == digest {
                return true;
            }
            dissent.insert(signer);
            false
        });
        let mut own = None;
        if outcome.is_none()
            && let Some(ack) = Ack::sign(&self.scheme, item)
        {
            own = Some(ack.attestation.signer);
            acks.insert(ack.attestation.signer, ack);
        }
        self.state = State::Local {
            digest,
            own,
            acks,
            pending: BTreeMap::new(),
            dissent,
        };
        outcome.or_else(|| self.certify(strategy))
    }

    /// Checks a direct vote from an authenticated sender. Ignores votes outside this
    /// checkpoint and votes that cannot add evidence.
    ///
    /// # Panics
    ///
    /// Panics if this aggregator received a vote through [Self::optimistic_ack].
    pub fn ack(
        &mut self,
        rng: &mut impl CryptoRng,
        sender: &S::Name,
        ack: Ack<S, D>,
        strategy: &impl Strategy,
    ) -> Result<Option<Activity<S, D>>, Error> {
        self.collect_ack(rng, sender, ack, strategy, None)
    }

    /// Collects a direct vote from an authenticated sender.
    ///
    /// Use this method for every vote if you choose batch verification. After [Self::local],
    /// batchable schemes defer verification of matching votes until enough distinct signers
    /// can form a quorum. The aggregator checks early votes and dissent immediately.
    ///
    /// An immediate error applies to `sender`. If batch verification fails, the aggregator
    /// keeps valid votes and returns the rejected signer indices in [BatchResult]. These
    /// can include `sender` and signers from earlier calls.
    ///
    /// # Panics
    ///
    /// Panics if this aggregator received a vote through [Self::ack].
    pub fn optimistic_ack(
        &mut self,
        rng: &mut impl CryptoRng,
        sender: &S::Name,
        ack: Ack<S, D>,
        strategy: &impl Strategy,
    ) -> Result<BatchResult<S, D>, Error> {
        let mut invalid = Vec::new();
        let activity = self.collect_ack(rng, sender, ack, strategy, Some(&mut invalid))?;
        Ok((activity, invalid))
    }

    fn collect_ack(
        &mut self,
        rng: &mut impl CryptoRng,
        sender: &S::Name,
        ack: Ack<S, D>,
        strategy: &impl Strategy,
        invalid: Option<&mut Vec<Participant>>,
    ) -> Result<Option<Activity<S, D>>, Error> {
        let optimistic = invalid.is_some();
        assert_eq!(
            *self.optimistic.get_or_insert(optimistic),
            optimistic,
            "an aggregator accepts votes through one method"
        );
        if ack.item.epoch != self.epoch || ack.item.height != self.height {
            return Ok(None);
        }
        let signer = ack.attestation.signer;
        if self.scheme.participants().index(sender) != Some(signer) {
            return Err(Error::PeerMismatch);
        }
        match &mut self.state {
            State::Early(early) => {
                let previous = {
                    let evidence = early.lock();
                    if evidence.equivocators.contains(&signer) {
                        return Ok(None);
                    }
                    evidence.acks.get(&signer).map(|vote| vote.item.digest)
                };
                if previous == Some(ack.item.digest) {
                    return Ok(None);
                }
                if !ack.verify(rng, &self.scheme, strategy) {
                    return Err(Error::InvalidAck);
                }
                let mut evidence = early.lock();
                if previous.is_some() {
                    evidence.equivocators.insert(signer);
                } else {
                    evidence.acks.insert(signer, ack);
                }
                Ok(None)
            }
            State::Local {
                digest,
                acks,
                pending,
                dissent,
                ..
            } => {
                let agrees = ack.item.digest == *digest;
                if (agrees && acks.contains_key(&signer)) || (!agrees && dissent.contains(&signer))
                {
                    return Ok(None);
                }
                if agrees
                    && S::is_batchable()
                    && let Some(invalid) = invalid
                {
                    pending.entry(signer).or_insert(ack.attestation);
                    if acks.len() + pending.len() < self.quorum {
                        return Ok(None);
                    }
                    let item = ack.item;
                    return match self.scheme.optimistic_assemble::<_, D, _, _>(
                        rng,
                        &item,
                        mem::take(pending).into_values(),
                        acks.values().map(|vote| &vote.attestation),
                        strategy,
                    ) {
                        Ok(certificate) => {
                            Ok(Some(Activity::Certified(Certificate { item, certificate })))
                        }
                        Err(result) => {
                            *invalid = result.invalid;
                            for attestation in result.verified {
                                acks.insert(
                                    attestation.signer,
                                    Ack {
                                        item: item.clone(),
                                        attestation,
                                    },
                                );
                            }
                            Ok(self.certify(strategy))
                        }
                    };
                }
                if !ack.verify(rng, &self.scheme, strategy) {
                    return Err(Error::InvalidAck);
                }
                if !agrees {
                    dissent.insert(signer);
                    return Ok(
                        (dissent.len() > self.max_faults).then_some(Activity::Diverged(Item {
                            digest: *digest,
                            ..ack.item
                        })),
                    );
                }
                acks.insert(signer, ack);
                Ok(self.certify(strategy))
            }
        }
    }

    /// Verifies new evidence and waits for local execution before reporting a match.
    /// The aggregator skips verification for unrelated or redundant certificates.
    /// Use [Certificate::verify] to check a specific signature.
    pub fn certificate(
        &mut self,
        rng: &mut impl CryptoRng,
        certificate: Certificate<S, D>,
        strategy: &impl Strategy,
    ) -> Result<Option<Activity<S, D>>, Error> {
        if certificate.item.epoch != self.epoch || certificate.item.height != self.height {
            return Ok(None);
        }
        if let State::Early(early) = &self.state {
            let evidence = early.lock();
            if evidence.conflicting
                || evidence
                    .pending
                    .as_ref()
                    .is_some_and(|c| c.item == certificate.item)
            {
                return Ok(None);
            }
        }
        if !certificate.verify(rng, &self.scheme, strategy) {
            return Err(Error::InvalidCertificate);
        }
        match &self.state {
            State::Early(early) => {
                let mut evidence = early.lock();
                evidence.conflicting = evidence.pending.replace(certificate).is_some();
                Ok(None)
            }
            State::Local { digest, .. } if certificate.item.digest != *digest => {
                Ok(Some(Activity::Diverged(Item {
                    digest: *digest,
                    ..certificate.item
                })))
            }
            State::Local { .. } => Ok(Some(Activity::Certified(certificate))),
        }
    }

    fn certify(&self, strategy: &impl Strategy) -> Option<Activity<S, D>> {
        let State::Local { acks, .. } = &self.state else {
            return None;
        };
        if acks.len() < self.quorum {
            return None;
        }
        let acks = non_empty![@acks.values().take(self.quorum)];
        let certificate = Certificate::from_acks(&self.scheme, acks, strategy)
            .expect("a quorum of verified votes for the same item must assemble");
        Some(Activity::Certified(certificate))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation::scheme::{ed25519, secp256r1};
    use commonware_cryptography::{
        Hasher as _, Sha256, certificate::mocks::Fixture, ed25519::PublicKey, sha256::Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    type TestScheme = ed25519::Scheme<PublicKey>;

    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_COLLECTOR_TEST";

    fn item(value: u8) -> Item<Digest> {
        Item {
            epoch: Epoch::new(7),
            height: Height::new(11),
            digest: Sha256::hash(&[&[value]]),
        }
    }

    fn aggregator(scheme: &TestScheme) -> Aggregator<TestScheme, Digest> {
        Aggregator::new(item(0).epoch, item(0).height, scheme)
    }

    fn vote(
        aggregator: &mut Aggregator<TestScheme, Digest>,
        fixture: &Fixture<TestScheme>,
        index: usize,
        value: u8,
    ) -> Option<Activity<TestScheme, Digest>> {
        let ack = Ack::sign(&fixture.schemes[index], item(value)).unwrap();
        aggregator
            .ack(
                &mut test_rng(),
                &fixture.participants[index],
                ack,
                &Sequential,
            )
            .unwrap()
    }

    #[test]
    fn only_authenticated_distinct_votes_form_a_quorum() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let scheme = &f.schemes[0];
        let mut c = aggregator(scheme);
        let ack = Ack::sign(&f.schemes[1], item(0)).unwrap();
        assert!(matches!(
            c.ack(&mut rng, &f.participants[2], ack.clone(), &Sequential),
            Err(Error::PeerMismatch)
        ));
        let mut relabeled = ack;
        relabeled.item.epoch = Epoch::new(8);
        let sender = &f.participants[1];
        assert!(
            c.ack(&mut rng, sender, relabeled, &Sequential)
                .unwrap()
                .is_none()
        );
        let mut forged = item(0);
        forged.epoch = Epoch::new(8);
        let mut forged = Ack::sign(&f.schemes[1], forged).unwrap();
        forged.item.epoch = item(0).epoch;
        assert!(matches!(
            c.ack(&mut rng, sender, forged, &Sequential),
            Err(Error::InvalidAck)
        ));

        assert!(vote(&mut c, &f, 2, 0).is_none());
        assert!(vote(&mut c, &f, 2, 0).is_none());
        assert!(c.local(item(0).digest, &Sequential).is_none());
        assert!(c.own().unwrap().verify(&mut rng, scheme, &Sequential));
        let Some(Activity::Certified(proof)) = vote(&mut c, &f, 1, 0) else {
            panic!("two peers and our vote form a quorum");
        };
        assert_eq!(proof.item, item(0));
        assert!(proof.verify(&mut rng, scheme, &Sequential));
    }

    #[test]
    fn forged_dissent_after_execution_is_rejected() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let mut c = aggregator(&f.schemes[0]);
        assert!(c.local(item(0).digest, &Sequential).is_none());
        assert!(vote(&mut c, &f, 1, 1).is_none());

        // A second dissenter would exceed the fault bound.
        let mut forged = Ack::sign(&f.schemes[2], item(0)).unwrap();
        forged.item = item(1);
        assert!(matches!(
            c.ack(&mut rng, &f.participants[2], forged, &Sequential),
            Err(Error::InvalidAck)
        ));
        // A genuine vote for the same item must still count.
        assert!(matches!(
            vote(&mut c, &f, 2, 1),
            Some(Activity::Diverged(local)) if local == item(0)
        ));
    }

    #[test]
    fn optimistic_ack_reports_earlier_invalid_signers_and_retains_valid_votes() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let scheme = &f.schemes[0];
        let mut c = aggregator(scheme);
        assert!(c.local(item(0).digest, &Sequential).is_none());

        let mut submit = |index: usize, ack| {
            c.optimistic_ack(&mut rng, &f.participants[index], ack, &Sequential)
                .unwrap()
        };
        let mut forged = Ack::sign(&f.schemes[1], item(1)).unwrap();
        forged.item = item(0);
        for ack in [forged.clone(), forged] {
            let (activity, invalid) = submit(1, ack);
            assert!(activity.is_none());
            assert!(invalid.is_empty());
        }

        let valid = Ack::sign(&f.schemes[2], item(0)).unwrap();
        let (activity, invalid) = submit(2, valid);
        assert!(activity.is_none());
        assert_eq!(invalid, [Participant::from_usize(1)]);

        // The corrected vote completes the quorum with the retained vote and our own.
        let corrected = Ack::sign(&f.schemes[1], item(0)).unwrap();
        let (activity, invalid) = submit(1, corrected);
        assert!(invalid.is_empty());
        let Some(Activity::Certified(proof)) = activity else {
            panic!("the corrected vote completes the quorum");
        };
        assert_eq!(proof.item, item(0));
        assert!(proof.verify(&mut rng, scheme, &Sequential));
    }

    #[test]
    fn optimistic_ack_verifies_dissent_even_with_a_matching_vote_pending() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let mut c = aggregator(&f.schemes[0]);
        assert!(c.local(item(0).digest, &Sequential).is_none());

        let mut submit = |index: usize, ack| {
            c.optimistic_ack(&mut rng, &f.participants[index], ack, &Sequential)
        };
        let matching = Ack::sign(&f.schemes[1], item(0)).unwrap();
        let (activity, invalid) = submit(1, matching).unwrap();
        assert!(activity.is_none());
        assert!(invalid.is_empty());

        let dissent = Ack::sign(&f.schemes[1], item(1)).unwrap();
        let (activity, invalid) = submit(1, dissent).unwrap();
        assert!(activity.is_none());
        assert!(invalid.is_empty());

        let mut forged = Ack::sign(&f.schemes[2], item(0)).unwrap();
        forged.item = item(2);
        assert!(matches!(submit(2, forged), Err(Error::InvalidAck)));

        let dissent = Ack::sign(&f.schemes[2], item(2)).unwrap();
        let (activity, invalid) = submit(2, dissent).unwrap();
        assert!(invalid.is_empty());
        assert!(matches!(activity, Some(Activity::Diverged(local)) if local == item(0)));
    }

    #[test]
    fn optimistic_ack_defers_verification_until_pending_votes_reach_a_quorum() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 7);
        let scheme = &f.schemes[0];
        let mut c = aggregator(scheme);
        assert!(c.local(item(0).digest, &Sequential).is_none());

        let mut submit = |index: usize, forged: bool| {
            let mut ack = Ack::sign(&f.schemes[index], item(u8::from(forged))).unwrap();
            ack.item = item(0);
            c.optimistic_ack(&mut rng, &f.participants[index], ack, &Sequential)
                .unwrap()
        };

        // Four of the five votes in a quorum do not start verification.
        for (index, forged) in [(1, true), (2, true), (3, false)] {
            let (activity, invalid) = submit(index, forged);
            assert!(activity.is_none());
            assert!(invalid.is_empty());
        }

        // The fifth vote starts the batch. The batch reports each forged vote, including
        // the vote that started it, and no valid signer.
        let (activity, invalid) = submit(4, true);
        assert!(activity.is_none());
        assert_eq!(invalid, [1, 2, 4].map(Participant::from_usize));

        // The batch retained the valid vote, so three more votes complete the quorum.
        for index in [1, 2] {
            let (activity, invalid) = submit(index, false);
            assert!(activity.is_none());
            assert!(invalid.is_empty());
        }
        let (activity, invalid) = submit(4, false);
        assert!(invalid.is_empty());
        let Some(Activity::Certified(proof)) = activity else {
            panic!("five valid votes form a quorum");
        };
        assert_eq!(proof.item, item(0));
        assert!(proof.verify(&mut rng, scheme, &Sequential));
    }

    #[test]
    fn optimistic_ack_verifies_immediately_without_a_batch() {
        let mut rng = test_rng();

        // A batchable scheme has no local digest to match before local execution.
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let mut c = aggregator(&f.schemes[0]);
        let mut forged = Ack::sign(&f.schemes[1], item(1)).unwrap();
        forged.item = item(0);
        assert!(matches!(
            c.optimistic_ack(&mut rng, &f.participants[1], forged, &Sequential),
            Err(Error::InvalidAck)
        ));
        for index in [1, 2] {
            let ack = Ack::sign(&f.schemes[index], item(0)).unwrap();
            let (activity, invalid) = c
                .optimistic_ack(&mut rng, &f.participants[index], ack, &Sequential)
                .unwrap();
            assert!(activity.is_none());
            assert!(invalid.is_empty());
        }
        assert!(matches!(
            c.local(item(0).digest, &Sequential),
            Some(Activity::Certified(proof)) if proof.item == item(0)
        ));

        // A scheme without batch verification checks each vote on arrival.
        let f = secp256r1::fixture(&mut rng, NAMESPACE, 4);
        let scheme = &f.schemes[0];
        let mut c = Aggregator::new(item(0).epoch, item(0).height, scheme);
        assert!(c.local(item(0).digest, &Sequential).is_none());
        let mut forged = Ack::sign(&f.schemes[1], item(1)).unwrap();
        forged.item = item(0);
        assert!(matches!(
            c.optimistic_ack(&mut rng, &f.participants[1], forged, &Sequential),
            Err(Error::InvalidAck)
        ));
        let mut outcome = None;
        for index in [1, 2] {
            assert!(outcome.is_none());
            let ack = Ack::sign(&f.schemes[index], item(0)).unwrap();
            let (activity, invalid) = c
                .optimistic_ack(&mut rng, &f.participants[index], ack, &Sequential)
                .unwrap();
            assert!(invalid.is_empty());
            outcome = activity;
        }
        let Some(Activity::Certified(proof)) = outcome else {
            panic!("two peers and our vote form a quorum");
        };
        assert!(proof.verify(&mut rng, scheme, &Sequential));
    }

    // Our vote, one deferred vote and one immediate vote would reach the quorum of three,
    // but the immediate method cannot verify the deferred vote or report its signer.
    fn mixed(optimistic_first: bool) {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let mut c = aggregator(&f.schemes[0]);
        assert!(c.local(item(0).digest, &Sequential).is_none());
        for (index, optimistic) in [(1, optimistic_first), (2, !optimistic_first)] {
            let ack = Ack::sign(&f.schemes[index], item(0)).unwrap();
            let sender = &f.participants[index];
            if optimistic {
                let _ = c.optimistic_ack(&mut rng, sender, ack, &Sequential);
            } else {
                let _ = c.ack(&mut rng, sender, ack, &Sequential);
            }
        }
    }

    #[test]
    #[should_panic(expected = "an aggregator accepts votes through one method")]
    fn ack_after_optimistic_ack_panics() {
        mixed(true);
    }

    #[test]
    #[should_panic(expected = "an aggregator accepts votes through one method")]
    fn optimistic_ack_after_ack_panics() {
        mixed(false);
    }

    #[test]
    fn observer_requires_local_execution_even_after_a_quorum() {
        let f = ed25519::fixture(&mut test_rng(), NAMESPACE, 4);
        let mut c = aggregator(&f.verifier);
        let guard = c.guard();
        for i in 0..3 {
            assert!(vote(&mut c, &f, i, 0).is_none());
        }
        assert!(!guard(item(0).digest));
        assert!(guard(item(1).digest));
        assert!(matches!(
            c.local(item(0).digest, &Sequential),
            Some(Activity::Certified(proof)) if proof.item == item(0)
        ));
        assert!(c.own().is_none());
        assert!(!guard(item(1).digest));
    }

    #[test]
    fn dissent_counts_each_signer_once_across_digests_in_either_order() {
        let f = ed25519::fixture(&mut test_rng(), NAMESPACE, 4);
        for local_first in [false, true] {
            let mut c = aggregator(&f.schemes[0]);
            let guard = c.guard();
            if local_first {
                assert!(c.local(item(0).digest, &Sequential).is_none());
            }
            // The first signer agrees, then equivocates. Only its first dissent counts.
            for value in [0, 1, 1, 2] {
                assert!(vote(&mut c, &f, 1, value).is_none());
            }
            assert!(!guard(item(0).digest));
            assert!(!guard(item(3).digest));
            let mut outcome = vote(&mut c, &f, 2, 3);
            if !local_first {
                assert!(outcome.is_none());
                assert!(guard(item(0).digest));
                assert!(!guard(item(3).digest));
                outcome = c.local(item(0).digest, &Sequential);
                assert!(c.own().is_none());
            }
            assert!(matches!(outcome, Some(Activity::Diverged(local)) if local == item(0)));
        }
    }

    #[test]
    fn changing_the_local_digest_never_signs_a_second_vote() {
        let f = ed25519::fixture(&mut test_rng(), NAMESPACE, 4);
        let scheme = &f.schemes[0];
        let mut c = aggregator(scheme);
        assert!(c.local(item(0).digest, &Sequential).is_none());
        assert!(matches!(
            c.local(item(1).digest, &Sequential),
            Some(Activity::Diverged(_))
        ));
        assert_eq!(c.own().unwrap().item, item(0));
    }

    fn proof(f: &Fixture<TestScheme>, item: Item<Digest>) -> Certificate<TestScheme, Digest> {
        let acks = f
            .schemes
            .iter()
            .map(|s| Ack::sign(s, item.clone()).unwrap())
            .collect::<Vec<_>>();
        Certificate::from_acks(&f.verifier, non_empty![@&acks], &Sequential).unwrap()
    }

    #[test]
    fn late_certificates_must_match_the_epoch_and_height() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let mut c = aggregator(&f.verifier);
        assert!(c.local(item(0).digest, &Sequential).is_none());

        // The same committee can certify the same digest at another position.
        for other in [
            Item {
                epoch: Epoch::new(8),
                ..item(0)
            },
            Item {
                height: Height::new(12),
                ..item(0)
            },
        ] {
            let unrelated = proof(&f, other);
            assert!(unrelated.verify(&mut rng, &f.verifier, &Sequential));
            assert!(
                c.certificate(&mut rng, unrelated, &Sequential)
                    .unwrap()
                    .is_none()
            );
        }
        let outcome = c
            .certificate(&mut rng, proof(&f, item(0)), &Sequential)
            .unwrap();
        assert!(matches!(outcome, Some(Activity::Certified(cert)) if cert.item == item(0)));
    }

    #[test]
    fn verified_conflicts_survive_until_local_execution() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let scheme = &f.verifier;
        let proof = |value| proof(&f, item(value));
        let mut abandoned = aggregator(scheme);
        let expired = abandoned.guard();
        assert!(
            abandoned
                .certificate(&mut rng, proof(1), &Sequential)
                .unwrap()
                .is_none()
        );
        assert!(expired(item(0).digest));
        drop(abandoned);
        assert!(!expired(item(0).digest));

        for (first, second) in [(0, None), (1, None), (1, Some(0)), (0, Some(1))] {
            let mut c = aggregator(&f.schemes[0]);
            let guard = c.guard();
            for value in [Some(first), Some(first), second].into_iter().flatten() {
                assert!(
                    c.certificate(&mut rng, proof(value), &Sequential)
                        .unwrap()
                        .is_none()
                );
            }
            assert_eq!(guard(item(0).digest), first != 0 || second.is_some());
            let outcome = c.local(item(0).digest, &Sequential);
            assert!(!guard(item(2).digest));
            assert!(matches!(
                c.local(item(2).digest, &Sequential),
                Some(Activity::Diverged(_))
            ));
            assert!(c.own().is_none());
            if first == 0 && second.is_none() {
                assert!(matches!(outcome, Some(Activity::Certified(cert)) if cert.item == item(0)));
            } else {
                assert!(matches!(outcome, Some(Activity::Diverged(local)) if local == item(0)));
            }
        }

        let mut c = aggregator(scheme);
        let guard = c.guard();
        let mut invalid = proof(0);
        invalid.item = item(1);
        assert!(matches!(
            c.certificate(&mut rng, invalid, &Sequential),
            Err(Error::InvalidCertificate)
        ));
        assert!(!guard(item(0).digest));
        assert!(c.local(item(0).digest, &Sequential).is_none());
        let outcome = c.certificate(&mut rng, proof(1), &Sequential).unwrap();
        assert!(matches!(outcome, Some(Activity::Diverged(local)) if local == item(0)));
    }
}
