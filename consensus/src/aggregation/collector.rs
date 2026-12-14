//! Collect votes for one checkpoint.

use super::{
    scheme::Scheme,
    types::{Ack, Activity, Certificate, Item},
};
use crate::types::{Epoch, Height, Participant};
use commonware_cryptography::Digest;
use commonware_parallel::Strategy;
use commonware_utils::{Widen, non_empty, ordered::Quorum};
use rand_core::CryptoRng;
use std::collections::{BTreeMap, BTreeSet};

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

/// Collects acknowledgments and certificates for one epoch and height.
///
/// Discard the collector after it returns an [Activity]. The caller owns retries and persistence.
pub struct Collector<S: Scheme<D>, D: Digest> {
    epoch: Epoch,
    height: Height,
    scheme: S,
    quorum: usize,
    max_faults: usize,
    local: Option<D>,
    own: Option<Participant>,
    // Before local execution, keep the first vote per signer. Then keep only matches.
    acks: BTreeMap<Participant, Ack<S, D>>,
    dissent: BTreeSet<Participant>,
    pending: Option<Certificate<S, D>>,
    conflicting: bool,
}

impl<S: Scheme<D>, D: Digest> Collector<S, D> {
    /// Creates a collector for a signer or a verifier with the full committee.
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
            local: None,
            own: None,
            acks: BTreeMap::new(),
            dissent: BTreeSet::new(),
            pending: None,
            conflicting: false,
        }
    }

    /// Returns the local vote for retransmission, if this node signed.
    pub fn own(&self) -> Option<&Ack<S, D>> {
        self.acks.get(&self.own?)
    }

    /// Supplies the local digest and signs it if the scheme can sign.
    ///
    /// A change of local digest signals divergence. The collector never signs twice.
    pub fn local(&mut self, digest: D, strategy: &impl Strategy) -> Option<Activity<S, D>> {
        let item = Item {
            epoch: self.epoch,
            height: self.height,
            digest,
        };
        if let Some(previous) = self.local {
            return (previous != digest).then_some(Activity::Diverged(item));
        }
        self.local = Some(digest);
        self.acks.retain(|&signer, ack| {
            if ack.item.digest == digest {
                return true;
            }
            self.dissent.insert(signer);
            false
        });
        if self.conflicting || self.dissent.len() > self.max_faults {
            return Some(Activity::Diverged(item));
        }
        if let Some(certificate) = self.pending.take() {
            return Some(if certificate.item.digest == digest {
                Activity::Certified(certificate)
            } else {
                Activity::Diverged(item)
            });
        }
        if let Some(ack) = Ack::sign(&self.scheme, item) {
            self.own = Some(ack.attestation.signer);
            self.acks.insert(ack.attestation.signer, ack);
        }
        self.certify(strategy)
    }

    /// Checks a direct vote from an authenticated sender. Ignores votes outside this
    /// checkpoint and votes that cannot add evidence.
    pub fn ack(
        &mut self,
        rng: &mut impl CryptoRng,
        sender: &S::PublicKey,
        ack: Ack<S, D>,
        strategy: &impl Strategy,
    ) -> Result<Option<Activity<S, D>>, Error> {
        if ack.item.epoch != self.epoch || ack.item.height != self.height {
            return Ok(None);
        }
        let signer = ack.attestation.signer;
        if self.scheme.participants().index(sender) != Some(signer) {
            return Err(Error::PeerMismatch);
        }
        let previous = self.acks.get(&signer);
        if previous.is_some_and(|vote| vote.item.digest == ack.item.digest)
            || (self.dissent.contains(&signer) && self.local != Some(ack.item.digest))
        {
            return Ok(None);
        }
        if !ack.verify(rng, &self.scheme, strategy) {
            return Err(Error::InvalidAck);
        }

        // Two distinct votes prove dissent for any eventual local digest.
        let Some(digest) = self.local else {
            if previous.is_some() {
                self.dissent.insert(signer);
            } else {
                self.acks.insert(signer, ack);
            }
            return Ok(None);
        };
        if ack.item.digest != digest {
            self.dissent.insert(signer);
            return Ok((self.dissent.len() > self.max_faults)
                .then_some(Activity::Diverged(Item { digest, ..ack.item })));
        }
        self.acks.insert(signer, ack);
        Ok(self.certify(strategy))
    }

    /// Verifies a certificate and waits for local execution before reporting a match.
    pub fn certificate(
        &mut self,
        rng: &mut impl CryptoRng,
        certificate: Certificate<S, D>,
        strategy: &impl Strategy,
    ) -> Result<Option<Activity<S, D>>, Error> {
        if certificate.item.epoch != self.epoch
            || certificate.item.height != self.height
            || self.conflicting
            || self
                .pending
                .as_ref()
                .is_some_and(|c| c.item == certificate.item)
        {
            return Ok(None);
        }
        if !certificate.verify(rng, &self.scheme, strategy) {
            return Err(Error::InvalidCertificate);
        }
        let Some(digest) = self.local else {
            // If two certificates conflict, at least one disagrees with local execution.
            self.conflicting = self.pending.replace(certificate).is_some();
            return Ok(None);
        };
        Ok(Some(if certificate.item.digest == digest {
            Activity::Certified(certificate)
        } else {
            Activity::Diverged(Item {
                digest,
                ..certificate.item
            })
        }))
    }

    fn certify(&self, strategy: &impl Strategy) -> Option<Activity<S, D>> {
        if self.acks.len() < self.quorum {
            return None;
        }
        let acks = non_empty![@self.acks.values().take(self.quorum)];
        let certificate = Certificate::from_acks(&self.scheme, acks, strategy)
            .expect("a quorum of verified votes for the same item must assemble");
        Some(Activity::Certified(certificate))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation::scheme::ed25519::{Scheme, fixture};
    use commonware_cryptography::{
        Hasher as _, Sha256, certificate::mocks::Fixture, sha256::Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_COLLECTOR_TEST";

    fn item(value: u8) -> Item<Digest> {
        Item {
            epoch: Epoch::new(7),
            height: Height::new(11),
            digest: Sha256::hash(&[&[value]]),
        }
    }

    fn collector(scheme: &Scheme) -> Collector<Scheme, Digest> {
        Collector::new(item(0).epoch, item(0).height, scheme)
    }

    fn vote(
        collector: &mut Collector<Scheme, Digest>,
        fixture: &Fixture<Scheme>,
        index: usize,
        value: u8,
    ) -> Option<Activity<Scheme, Digest>> {
        let ack = Ack::sign(&fixture.schemes[index], item(value)).unwrap();
        collector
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
        let f = fixture(&mut rng, NAMESPACE, 4);
        let scheme = &f.schemes[0];
        let mut c = collector(scheme);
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
    fn observer_requires_local_execution_even_after_a_quorum() {
        let f = fixture(&mut test_rng(), NAMESPACE, 4);
        let mut c = collector(&f.verifier);
        for i in 0..3 {
            assert!(vote(&mut c, &f, i, 0).is_none());
        }
        assert!(matches!(
            c.local(item(0).digest, &Sequential),
            Some(Activity::Certified(proof)) if proof.item == item(0)
        ));
        assert!(c.own().is_none());
    }

    #[test]
    fn dissent_counts_each_signer_once_across_digests_in_either_order() {
        let f = fixture(&mut test_rng(), NAMESPACE, 4);
        for local_first in [false, true] {
            let mut c = collector(&f.schemes[0]);
            if local_first {
                assert!(c.local(item(0).digest, &Sequential).is_none());
            }
            // The first signer agrees, then equivocates. Only its first dissent counts.
            for value in [0, 1, 1, 2] {
                assert!(vote(&mut c, &f, 1, value).is_none());
            }
            let mut outcome = vote(&mut c, &f, 2, 3);
            if !local_first {
                assert!(outcome.is_none());
                outcome = c.local(item(0).digest, &Sequential);
                assert!(c.own().is_none());
            }
            assert!(matches!(outcome, Some(Activity::Diverged(local)) if local == item(0)));
        }
    }

    #[test]
    fn changing_the_local_digest_never_signs_a_second_vote() {
        let f = fixture(&mut test_rng(), NAMESPACE, 4);
        let scheme = &f.schemes[0];
        let mut c = collector(scheme);
        assert!(c.local(item(0).digest, &Sequential).is_none());
        assert!(matches!(
            c.local(item(1).digest, &Sequential),
            Some(Activity::Diverged(_))
        ));
        assert_eq!(c.own().unwrap().item, item(0));
    }

    #[test]
    fn verified_conflicts_survive_until_local_execution() {
        let mut rng = test_rng();
        let f = fixture(&mut rng, NAMESPACE, 4);
        let scheme = &f.verifier;
        let proof = |value| {
            let acks = f
                .schemes
                .iter()
                .map(|s| Ack::sign(s, item(value)).unwrap())
                .collect::<Vec<_>>();
            Certificate::from_acks(scheme, non_empty![@&acks], &Sequential).unwrap()
        };
        for (first, second) in [(0, None), (1, None), (1, Some(0)), (0, Some(1))] {
            let mut c = collector(scheme);
            for value in [Some(first), second].into_iter().flatten() {
                assert!(
                    c.certificate(&mut rng, proof(value), &Sequential)
                        .unwrap()
                        .is_none()
                );
            }
            let outcome = c.local(item(0).digest, &Sequential);
            if first == 0 && second.is_none() {
                assert!(matches!(outcome, Some(Activity::Certified(cert)) if cert.item == item(0)));
            } else {
                assert!(matches!(outcome, Some(Activity::Diverged(local)) if local == item(0)));
            }
        }

        let mut c = collector(scheme);
        assert!(c.local(item(0).digest, &Sequential).is_none());
        let mut invalid = proof(0);
        invalid.item = item(1);
        assert!(matches!(
            c.certificate(&mut rng, invalid, &Sequential),
            Err(Error::InvalidCertificate)
        ));
        let outcome = c.certificate(&mut rng, proof(1), &Sequential).unwrap();
        assert!(matches!(outcome, Some(Activity::Diverged(local)) if local == item(0)));
    }
}
