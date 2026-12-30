//! Committee reply sampling shared by the stateful and executor probes.

use commonware_utils::Faults;
use std::collections::BTreeMap;

/// A sample that selects the highest-ranked reply from `f + 1` distinct peers.
///
/// Callers verify replies and enforce committee membership before recording them. With at most
/// `f` faulty committee members, the selected reply ranks at least as high as an honest reply in
/// the sample. Callers determine which recorded replies remain judgeable at selection time.
pub(crate) struct Sample<P, R>
where
    P: Ord + Clone,
{
    /// `None` reserves a peer while its reply is being verified.
    replies: BTreeMap<P, Option<R>>,
    winner: Option<P>,
}

impl<P, R> Sample<P, R>
where
    P: Ord + Clone,
{
    /// Creates an empty sample.
    pub(crate) const fn new() -> Self {
        Self {
            replies: BTreeMap::new(),
            winner: None,
        }
    }

    /// Returns the selected floor, if the sample has resolved.
    pub(crate) fn floor(&self) -> Option<&R> {
        self.replies.get(self.winner.as_ref()?)?.as_ref()
    }

    /// Returns whether `peer` has neither a pending nor a verified reply in an unresolved sample.
    ///
    /// Callers check this before decoding or verifying replies to avoid duplicate work.
    pub(crate) fn awaits(&self, peer: &P) -> bool {
        self.winner.is_none() && !self.replies.contains_key(peer)
    }

    /// Reserves `peer` for verification if its reply is still awaited.
    ///
    /// Pending replies are excluded from selection. Callers record a verified reply or release
    /// the reservation when verification fails. A reset discards all reservations; callers must
    /// discard verification results belonging to an earlier sample.
    #[cfg(any(test, not(target_arch = "wasm32")))]
    pub(crate) fn reserve(&mut self, peer: P) -> bool {
        if !self.awaits(&peer) {
            return false;
        }
        self.replies.insert(peer, None);
        true
    }

    /// Releases `peer`'s pending reservation, retaining any verified reply.
    #[cfg(any(test, not(target_arch = "wasm32")))]
    pub(crate) fn release(&mut self, peer: &P) {
        if matches!(self.replies.get(peer), Some(None)) {
            self.replies.remove(peer);
        }
    }

    /// Records a verified reply, retaining the first verified reply from each peer.
    pub(crate) fn record(&mut self, peer: P, reply: R) {
        self.replies.entry(peer).or_default().get_or_insert(reply);
    }

    /// Returns all verified replies, excluding pending reservations.
    #[cfg(any(test, not(target_arch = "wasm32")))]
    pub(crate) fn replies(&self) -> impl Iterator<Item = &R> {
        self.replies.values().filter_map(Option::as_ref)
    }

    /// Discards the selected floor, verified replies, and pending reservations.
    pub(crate) fn reset(&mut self) {
        self.replies.clear();
        self.winner = None;
    }

    /// Selects the highest-ranked judgeable reply once `f + 1` replies are judgeable, where `f`
    /// is the fault model's maximum fault count for `committee_size`.
    ///
    /// Returns the floor exactly once, when it is first selected, and `None` otherwise.
    pub(crate) fn select<F: Faults, Rank: Ord>(
        &mut self,
        committee_size: usize,
        judgeable: impl Fn(&R) -> bool,
        rank: impl Fn(&R) -> Rank,
    ) -> Option<&R> {
        if self.winner.is_some() {
            return None;
        }

        let mut best = None;
        let mut count = 0;
        for (peer, reply) in &self.replies {
            let Some(reply) = reply.as_ref().filter(|reply| judgeable(reply)) else {
                continue;
            };
            count += 1;
            if best.is_none_or(|(_, current)| rank(reply) > rank(current)) {
                best = Some((peer, reply));
            }
        }
        let (peer, floor) = best?;
        let n = committee_size
            .try_into()
            .expect("participant count must fit in u32");
        if count <= F::max_faults(commonware_utils::NZU32!(n)) as usize {
            return None;
        }

        self.winner = Some(peer.clone());
        Some(floor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::{N3f1, N5f1};

    fn assert_threshold<F: Faults>(committee_size: usize, threshold: usize) {
        let mut sample = Sample::new();
        for peer in 0..threshold - 1 {
            sample.record(peer, peer);
            assert_eq!(
                sample
                    .select::<F, _>(committee_size, |_| true, |r| *r)
                    .copied(),
                None
            );
        }
        sample.record(threshold - 1, threshold - 1);
        assert_eq!(
            sample
                .select::<F, _>(committee_size, |_| true, |r| *r)
                .copied(),
            Some(threshold - 1)
        );
    }

    #[test]
    fn thresholds_follow_fault_model() {
        for (size, n3f1, n5f1) in [(1, 1, 1), (4, 2, 1), (7, 3, 2), (11, 4, 3), (50, 17, 10)] {
            assert_threshold::<N3f1>(size, n3f1);
            assert_threshold::<N5f1>(size, n5f1);
        }
    }

    #[test]
    fn duplicate_replies_retain_first_and_do_not_complete_sample() {
        let mut sample = Sample::new();
        sample.record(1, 10);
        sample.record(1, 100);
        assert_eq!(sample.replies().copied().collect::<Vec<_>>(), vec![10]);
        assert_eq!(sample.select::<N3f1, _>(4, |_| true, |r| *r).copied(), None);

        sample.record(2, 5);
        assert_eq!(
            sample.select::<N3f1, _>(4, |_| true, |r| *r).copied(),
            Some(10)
        );
        assert_eq!(sample.floor(), Some(&10));
        assert_eq!(sample.select::<N3f1, _>(4, |_| true, |r| *r).copied(), None);
        assert!(!sample.awaits(&3));
        assert!(!sample.reserve(3));
    }

    #[test]
    fn highest_rank_wins() {
        let mut sample = Sample::new();
        sample.record(1, (10, "stale"));
        sample.record(2, (99, "newest"));
        sample.record(3, (20, "middle"));
        assert_eq!(
            sample.select::<N3f1, _>(7, |_| true, |r| r.0).copied(),
            Some((99, "newest"))
        );
    }

    #[test]
    fn unjudgeable_replies_neither_count_nor_win() {
        let mut sample = Sample::new();
        sample.record(1, (100, false));
        sample.record(2, (10, true));
        assert_eq!(sample.select::<N3f1, _>(4, |r| r.1, |r| r.0).copied(), None);
        sample.record(3, (20, true));
        assert_eq!(
            sample.select::<N3f1, _>(4, |r| r.1, |r| r.0).copied(),
            Some((20, true))
        );
    }

    #[test]
    fn pending_replies_neither_count_nor_reserve_twice() {
        let mut sample = Sample::new();
        assert!(sample.reserve(1));
        assert!(!sample.awaits(&1));
        assert!(!sample.reserve(1));
        assert_eq!(sample.replies().count(), 0);
        sample.record(2, 20);
        assert_eq!(sample.select::<N3f1, _>(4, |_| true, |r| *r).copied(), None);

        sample.release(&1);
        assert!(sample.awaits(&1));
        assert!(sample.reserve(1));
        sample.record(1, 30);
        sample.record(1, 100);
        sample.release(&1);
        assert!(!sample.awaits(&1));
        assert_eq!(sample.replies().copied().collect::<Vec<_>>(), vec![30, 20]);
        assert_eq!(
            sample.select::<N3f1, _>(4, |_| true, |r| *r).copied(),
            Some(30)
        );
    }

    #[test]
    fn reset_clears_replies_reservations_and_floor() {
        let mut sample = Sample::new();
        assert!(sample.reserve(1));
        sample.record(2, 20);
        sample.record(3, 15);
        assert_eq!(
            sample.select::<N3f1, _>(4, |_| true, |r| *r).copied(),
            Some(20)
        );
        sample.reset();
        assert!(sample.floor().is_none());
        assert_eq!(sample.replies().count(), 0);
        assert!(sample.awaits(&1));
        assert!(sample.awaits(&2));
        assert!(sample.awaits(&3));
        sample.record(1, 10);
        assert_eq!(sample.select::<N3f1, _>(4, |_| true, |r| *r).copied(), None);
        sample.record(2, 5);
        assert_eq!(
            sample.select::<N3f1, _>(4, |_| true, |r| *r).copied(),
            Some(10)
        );
    }
}
