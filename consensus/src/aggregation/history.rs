//! Collect a certificate for every height in a finite range.

use super::{
    Aggregator, Error,
    scheme::Scheme,
    types::{Ack, Activity, Certificate, Item},
};
use crate::types::{Epoch, Height, Participant};
use commonware_cryptography::Digest;
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
#[cfg(not(target_arch = "wasm32"))]
use std::num::NonZeroU8;
use std::{collections::BTreeMap, num::NonZeroUsize, ops::RangeInclusive};

/// Tracks a contiguous range of checkpoints for one committee.
///
/// Retry exact lookups for [Self::missing] and retransmit [Self::own] until a
/// certificate arrives. Store each [Self::pending] certificate and call
/// [Self::durable] after the write is durable. Serve exact archive lookups even
/// after completion. A node that assembled a proof can stop sending its vote.
///
/// Reopen the same range after a crash. Whenever a height enters the window,
/// check the local archive before signing or requesting it from peers. Replay
/// each stored proof through [Self::certificate] and [Self::durable]. A single
/// pass over the archive can skip proofs beyond a narrower restart window.
///
/// A verified certificate suffices for recovery without local execution. Check
/// later execution against the archive for heights that have left the window.
/// Stop on [Self::diverged]. All work iterators then return no entries.
pub struct History<S: Scheme<D>, D: Digest> {
    pub(super) epoch: Epoch,
    pub(super) scheme: S,
    #[cfg(not(target_arch = "wasm32"))]
    range: RangeInclusive<Height>,
    remaining: RangeInclusive<u64>,
    window: BTreeMap<Height, Slot<S, D>>,
    diverged: Option<Item<D>>,
}

enum Slot<S: Scheme<D>, D: Digest> {
    Collecting(Aggregator<S, D>),
    Certified {
        certificate: Certificate<S, D>,
        durable: bool,
    },
}

impl<S: Scheme<D>, D: Digest> Slot<S, D> {
    fn local(
        &mut self,
        epoch: Epoch,
        height: Height,
        digest: D,
        strategy: &impl Strategy,
    ) -> Option<Activity<S, D>> {
        match self {
            Self::Collecting(aggregator) => aggregator.local(digest, strategy),
            Self::Certified { certificate, .. } => {
                (certificate.item.digest != digest).then_some(Activity::Diverged(Item {
                    epoch,
                    height,
                    digest,
                }))
            }
        }
    }
}

impl<S: Scheme<D>, D: Digest> History<S, D> {
    /// Opens at most `width` consecutive heights, starting at the first required height.
    ///
    /// # Panics
    ///
    /// Panics for an empty range or a committee rejected by [Aggregator::new].
    pub fn new(
        epoch: Epoch,
        range: RangeInclusive<Height>,
        width: NonZeroUsize,
        scheme: &S,
    ) -> Self {
        assert!(!range.is_empty());
        let mut remaining = range.start().get()..=range.end().get();
        let window = remaining
            .by_ref()
            .take(width.get())
            .map(|index| {
                let height = Height::new(index);
                (
                    height,
                    Slot::Collecting(Aggregator::new(epoch, height, scheme)),
                )
            })
            .collect();
        Self {
            epoch,
            scheme: scheme.clone(),
            #[cfg(not(target_arch = "wasm32"))]
            range,
            remaining,
            window,
            diverged: None,
        }
    }

    /// Returns the first height still awaiting durable prefix confirmation.
    /// Earlier heights have left the window. Completion or divergence returns `None`.
    pub fn first(&self) -> Option<Height> {
        self.window.first_key_value().map(|(&height, _)| height)
    }

    /// Returns the active heights that still need a certificate, oldest first.
    pub fn missing(&self) -> impl Iterator<Item = Height> + '_ {
        self.window
            .iter()
            .filter_map(|(&height, slot)| matches!(slot, Slot::Collecting(_)).then_some(height))
    }

    /// Only serve checked records from this range, including durable suffixes beyond a gap.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn archived(&self, height: Height) -> bool {
        self.range.contains(&height)
            && (self.first().is_none_or(|first| height < first)
                || matches!(
                    self.window.get(&height),
                    Some(Slot::Certified { durable: true, .. })
                ))
    }

    // A proof can arrive before its height has been checked on disk.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn needs_proof(
        &self,
        epoch: Epoch,
        height: Height,
        checked: Option<Height>,
    ) -> bool {
        epoch == self.epoch
            && Some(height) <= checked
            && matches!(self.window.get(&height), Some(Slot::Collecting(_)))
    }

    // Keep live replies small. Only send a full batch below the first gap.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn reply_end(&self, height: Height, limit: NonZeroU8) -> Height {
        height
            .get()
            .checked_add(u64::from(limit.get()) - 1)
            .map(Height::new)
            .filter(|end| self.range.contains(end) && self.first().is_none_or(|first| *end < first))
            .unwrap_or(height)
    }

    /// Returns local votes for broadcast or retry.
    pub fn own(&self) -> impl Iterator<Item = &Ack<S, D>> {
        self.window.values().filter_map(|slot| match slot {
            Slot::Collecting(aggregator) => aggregator.own(),
            Slot::Certified { .. } => None,
        })
    }

    /// Returns verified certificates that still need durable storage.
    pub fn pending(&self) -> impl Iterator<Item = &Certificate<S, D>> {
        self.window.values().filter_map(|slot| match slot {
            Slot::Certified {
                certificate,
                durable: false,
            } => Some(certificate),
            _ => None,
        })
    }

    /// Returns true once every required height has a durable certificate.
    pub fn complete(&self) -> bool {
        self.window.is_empty() && self.diverged.is_none()
    }

    /// Identifies the first conflict. The item contains the local digest when
    /// available, or a verified certificate's digest during archive recovery.
    pub const fn diverged(&self) -> Option<&Item<D>> {
        self.diverged.as_ref()
    }

    /// Signs available digests across the window using the supplied strategy.
    ///
    /// Replay archived certificates before calling this method. The source must
    /// return the same digest for each height across calls and restarts.
    pub fn admit(&mut self, local: impl Fn(Height) -> Option<D>, strategy: &impl Strategy) {
        let work = self
            .window
            .iter_mut()
            .filter_map(|(&height, slot)| {
                let digest = local(height)?;
                Some((height, slot, digest))
            })
            .collect::<Vec<_>>();
        let epoch = self.epoch;
        let results = strategy.map_collect_vec(work, |(height, slot, digest)| {
            slot.local(epoch, height, digest, strategy)
        });
        for activity in results {
            self.record(activity);
            if self.diverged.is_some() {
                break;
            }
        }
    }

    /// Supplies local execution for an active height. Returns false outside the window.
    /// Compare earlier heights with the archive. Retry future heights when [Self::first] advances.
    pub fn local(&mut self, height: Height, digest: D, strategy: &impl Strategy) -> bool {
        let Some(slot) = self.window.get_mut(&height) else {
            return false;
        };
        let activity = slot.local(self.epoch, height, digest, strategy);
        self.record(activity);
        true
    }

    /// Checks an authenticated vote for a height that still needs a certificate.
    ///
    /// Checks early votes and dissent immediately. Batchable schemes can defer
    /// votes that match the local digest until a quorum can form. An error refers
    /// to the current vote. A successful call returns the indices of signers
    /// whose votes failed batch verification. These votes can come from earlier calls.
    pub fn ack(
        &mut self,
        rng: &mut impl CryptoRng,
        sender: &S::Name,
        ack: Ack<S, D>,
        strategy: &impl Strategy,
    ) -> Result<Vec<Participant>, Error> {
        let Some(Slot::Collecting(aggregator)) = self.window.get_mut(&ack.item.height) else {
            return Ok(Vec::new());
        };
        let (activity, invalid) = aggregator.ack(rng, sender, ack, strategy)?;
        self.record(activity);
        Ok(invalid)
    }

    /// Checks a peer or archive certificate. Ignores other epochs and inactive heights.
    /// A verified certificate closes only its own height and never triggers signing.
    pub fn certificate(
        &mut self,
        rng: &mut impl CryptoRng,
        certificate: Certificate<S, D>,
        strategy: &impl Strategy,
    ) -> Result<(), Error> {
        if certificate.item.epoch != self.epoch {
            return Ok(());
        }
        let Some(slot) = self.window.get_mut(&certificate.item.height) else {
            return Ok(());
        };
        if !certificate.verify(rng, &self.scheme, strategy) {
            return Err(Error::InvalidCertificate);
        }
        let activity = match slot {
            Slot::Collecting(aggregator) => aggregator
                .conflict(certificate.item.digest)
                .map_or_else(|| Activity::Certified(certificate), Activity::Diverged),
            Slot::Certified {
                certificate: previous,
                ..
            } => {
                if previous.item == certificate.item {
                    return Ok(());
                }
                Activity::Diverged(previous.item.clone())
            }
        };
        self.record(Some(activity));
        Ok(())
    }

    fn record(&mut self, activity: Option<Activity<S, D>>) {
        match activity {
            Some(Activity::Certified(certificate)) => {
                self.window.insert(
                    certificate.item.height,
                    Slot::Certified {
                        certificate,
                        durable: false,
                    },
                );
            }
            Some(Activity::Diverged(item)) => {
                self.diverged = Some(item);
                self.window.clear();
            }
            None => {}
        }
    }

    /// Confirms a durable write for the exact certified item. Returns false if it
    /// does not match an active certificate. Only a durable prefix leaves the window.
    pub fn durable(&mut self, item: &Item<D>) -> bool {
        let Some(Slot::Certified {
            certificate,
            durable,
        }) = self.window.get_mut(&item.height)
        else {
            return false;
        };
        if certificate.item != *item {
            return false;
        }
        *durable = true;
        while matches!(
            self.window.first_key_value(),
            Some((_, Slot::Certified { durable: true, .. }))
        ) {
            self.window.pop_first();
            if let Some(index) = self.remaining.next() {
                let height = Height::new(index);
                self.window.insert(
                    height,
                    Slot::Collecting(Aggregator::new(self.epoch, height, &self.scheme)),
                );
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation::scheme::ed25519;
    use commonware_cryptography::{
        Hasher as _, Sha256, certificate::mocks::Fixture, ed25519::PublicKey, sha256::Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};

    type TestScheme = ed25519::Scheme<PublicKey>;

    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_HISTORY_TEST";
    const EPOCH: Epoch = Epoch::new(7);

    fn item(index: u64, value: u8) -> Item<Digest> {
        Item {
            epoch: EPOCH,
            height: Height::new(index),
            digest: Sha256::hash(&[&[value]]),
        }
    }

    fn proof(f: &Fixture<TestScheme>, item: Item<Digest>) -> Certificate<TestScheme, Digest> {
        let votes = f
            .schemes
            .iter()
            .map(|s| Ack::sign(s, item.clone()).unwrap())
            .collect::<Vec<_>>();
        Certificate::from_acks(&f.verifier, non_empty![@&votes], &Sequential).unwrap()
    }

    #[test]
    fn only_a_durable_prefix_opens_more_heights() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let new = || {
            History::new(
                EPOCH,
                Height::new(1)..=Height::new(3),
                NonZeroUsize::new(2).unwrap(),
                &f.schemes[0],
            )
        };
        let mut history = new();
        let first = proof(&f, item(1, 1));
        let second = proof(&f, item(2, 2));
        let third = proof(&f, item(3, 3));
        history
            .certificate(&mut rng, third.clone(), &Sequential)
            .unwrap();
        history
            .certificate(&mut rng, second.clone(), &Sequential)
            .unwrap();
        assert!(history.missing().eq([Height::new(1)]));
        assert!(history.pending().map(|c| &c.item).eq([&second.item]));
        assert!(!history.durable(&item(2, 9)));
        assert!(!history.durable(&Item {
            epoch: EPOCH.next(),
            ..item(2, 2)
        }));
        assert!(history.durable(&second.item));
        assert!(history.missing().eq([Height::new(1)]));
        assert!(!history.local(Height::new(3), third.item.digest, &Sequential));
        history
            .certificate(&mut rng, first.clone(), &Sequential)
            .unwrap();
        assert!(history.own().next().is_none());
        assert!(!history.complete());
        assert!(history.durable(&first.item));
        assert!(history.missing().eq([Height::new(3)]));

        let mut restarted = new();
        for archived in [first, second, third] {
            let item = archived.item.clone();
            restarted
                .certificate(&mut rng, archived, &Sequential)
                .unwrap();
            assert!(!restarted.complete());
            assert!(restarted.durable(&item));
        }
        assert!(restarted.complete());
        assert!(restarted.pending().next().is_none());
    }

    #[test]
    fn batch_admission_reports_the_first_conflict() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=Height::new(2),
            NonZeroUsize::new(2).unwrap(),
            &f.verifier,
        );
        for height in 1..=2 {
            history
                .certificate(&mut rng, proof(&f, item(height, 1)), &Sequential)
                .unwrap();
        }
        history.admit(|_| Some(item(1, 2).digest), &Sequential);
        assert_eq!(history.diverged().unwrap().height, Height::new(1));
        assert!(!history.complete());
    }

    #[test]
    fn recovery_checks_local_execution_and_early_dissent_without_signing() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let expected = item(1, 1);
        let other = item(1, 2);
        let new = || {
            History::new(
                EPOCH,
                expected.height..=expected.height,
                NonZeroUsize::MIN,
                &f.schemes[0],
            )
        };
        let mut local = new();
        local.local(expected.height, expected.digest, &Sequential);
        local
            .certificate(&mut rng, proof(&f, other.clone()), &Sequential)
            .unwrap();
        assert_eq!(local.diverged(), Some(&expected));

        let mut early = new();
        for signer in 1..=2 {
            let vote = Ack::sign(&f.schemes[signer], other.clone()).unwrap();
            let invalid = early
                .ack(&mut rng, &f.participants[signer], vote, &Sequential)
                .unwrap();
            assert!(invalid.is_empty());
        }
        early
            .certificate(&mut rng, proof(&f, expected.clone()), &Sequential)
            .unwrap();
        assert_eq!(early.diverged(), Some(&expected));
        assert!(!early.complete());
        assert!(early.own().next().is_none());
    }

    #[test]
    fn recovery_checks_signatures_and_late_execution_at_the_last_height() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let last = item(u64::MAX, 1);
        let new = || {
            History::new(
                EPOCH,
                last.height..=last.height,
                NonZeroUsize::MIN,
                &f.schemes[0],
            )
        };
        let mut history = new();
        let valid = proof(&f, last.clone());
        let mut invalid = valid.clone();
        invalid.item.digest = item(1, 2).digest;
        assert_eq!(
            history.certificate(&mut rng, invalid, &Sequential),
            Err(Error::InvalidCertificate)
        );
        assert!(!history.durable(&last));
        history
            .certificate(&mut rng, valid.clone(), &Sequential)
            .unwrap();
        let mut corrupt = proof(&f, item(u64::MAX, 2));
        corrupt.item = last.clone();
        assert_eq!(
            history.certificate(&mut rng, corrupt, &Sequential),
            Err(Error::InvalidCertificate)
        );
        assert!(history.local(last.height, last.digest, &Sequential));
        assert!(history.own().next().is_none());
        assert!(history.durable(&last));
        assert!(history.complete());

        let mut conflict = new();
        conflict.certificate(&mut rng, valid, &Sequential).unwrap();
        let other = item(u64::MAX, 2);
        conflict.local(last.height, other.digest, &Sequential);
        assert_eq!(conflict.diverged(), Some(&other));
        assert!(!conflict.durable(&last));
        assert!(!conflict.complete());
    }

    #[test]
    fn optimistic_assembly_keeps_valid_votes_and_identifies_the_invalid_sender() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let expected = item(1, 1);
        let mut history = History::new(
            EPOCH,
            expected.height..=expected.height,
            NonZeroUsize::MIN,
            &f.schemes[0],
        );
        let mut invalid = Ack::sign(&f.schemes[1], item(1, 2)).unwrap();
        invalid.item = expected.clone();
        let signer = invalid.attestation.signer;
        let mut submit = |history: &mut History<TestScheme, Digest>, index: usize, ack| {
            history.ack(&mut rng, &f.participants[index], ack, &Sequential)
        };
        assert_eq!(
            submit(&mut history, 1, invalid.clone()),
            Err(Error::InvalidAck)
        );
        assert!(history.local(expected.height, expected.digest, &Sequential));
        assert_eq!(
            submit(&mut history, 2, invalid.clone()),
            Err(Error::PeerMismatch)
        );
        for _ in 0..2 {
            assert!(submit(&mut history, 1, invalid.clone()).unwrap().is_empty());
        }
        let honest = Ack::sign(&f.schemes[2], expected.clone()).unwrap();
        assert_eq!(submit(&mut history, 2, honest).unwrap(), [signer]);
        assert!(history.pending().next().is_none());

        let replacement = Ack::sign(&f.schemes[3], expected.clone()).unwrap();
        assert!(submit(&mut history, 3, replacement).unwrap().is_empty());
        let certificate = history.pending().next().unwrap();
        assert_eq!(certificate.item, expected);
        assert!(certificate.verify(&mut rng, &f.verifier, &Sequential));
    }

    #[test]
    fn optimistic_assembly_checks_dissent_before_a_quorum() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let expected = item(1, 1);
        let mut history = History::new(
            EPOCH,
            expected.height..=expected.height,
            NonZeroUsize::MIN,
            &f.schemes[0],
        );
        let mut submit = |history: &mut History<TestScheme, Digest>, index: usize, value| {
            let ack = Ack::sign(&f.schemes[index], item(1, value)).unwrap();
            history
                .ack(&mut rng, &f.participants[index], ack, &Sequential)
                .unwrap();
        };
        submit(&mut history, 1, 2);
        assert!(history.local(expected.height, expected.digest, &Sequential));
        submit(&mut history, 2, 1);
        assert!(history.diverged().is_none());
        submit(&mut history, 3, 3);
        assert_eq!(history.diverged(), Some(&expected));
    }

    #[test]
    fn conflicting_certificates_at_an_active_height_stop_history() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let first = item(1, 1);
        let second = item(1, 2);
        let mut history = History::new(
            EPOCH,
            first.height..=first.height,
            NonZeroUsize::MIN,
            &f.schemes[0],
        );
        history
            .certificate(&mut rng, proof(&f, first.clone()), &Sequential)
            .unwrap();
        assert!(history.pending().map(|c| &c.item).eq([&first]));

        history
            .certificate(&mut rng, proof(&f, second.clone()), &Sequential)
            .unwrap();
        assert_eq!(history.diverged(), Some(&first));
        assert!(history.pending().next().is_none());
        assert!(!history.durable(&first));
        assert!(!history.durable(&second));
        assert!(!history.complete());
    }

    #[test]
    fn distinct_votes_certify_or_diverge_per_height() {
        let mut rng = test_rng();
        let f = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=Height::new(2),
            NonZeroUsize::new(2).unwrap(),
            &f.schemes[0],
        );
        let mut vote = |history: &mut History<TestScheme, Digest>, index: usize, item| {
            let ack = Ack::sign(&f.schemes[index], item).unwrap();
            let invalid = history
                .ack(&mut rng, &f.participants[index], ack, &Sequential)
                .unwrap();
            assert!(invalid.is_empty());
        };
        for _ in 0..2 {
            vote(&mut history, 1, item(1, 1));
            vote(&mut history, 1, item(2, 1));
        }
        history.local(Height::new(1), item(1, 1).digest, &Sequential);
        history.local(Height::new(2), item(2, 2).digest, &Sequential);
        assert_eq!(history.own().count(), 2);
        assert!(history.pending().next().is_none());
        vote(&mut history, 2, item(1, 1));
        assert_eq!(history.pending().next().unwrap().item, item(1, 1));
        vote(&mut history, 2, item(2, 3));
        assert_eq!(history.diverged(), Some(&item(2, 2)));
        assert!(history.pending().next().is_none());
        assert!(history.own().next().is_none());
        assert!(!history.complete());
    }
}
