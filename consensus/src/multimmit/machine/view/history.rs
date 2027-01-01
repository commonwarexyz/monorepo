//! Reconstruct and report a leader's safe-tip history from its parent V-QC.
//!
//! Admission, finality, and certificate verification can all supply the same leader.
//! If the parent is missing, keep the leader until its parent arrives or the report floor
//! reaches its view.
//!
//! Above the floor, a marker keyed by view and leader digest suppresses repeat reports. The floor
//! drops markers, so a leader at or below it is reported whenever a source supplies it again. A
//! restarted engine starts with no markers.

use crate::{
    Viewable as _,
    multimmit::{
        scheme::Scheme,
        types::{CertificateId, LeaderBlock, TipRecord},
    },
    types::View,
};
use commonware_cryptography::Digest;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// A leader block whose safe-tip history opening may be reported.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeaderHistory<D: Digest> {
    /// The view of the leader block.
    pub(crate) view: View,
    /// The digest of the unsigned leader block.
    pub(crate) leader: D,
    /// The V-QC the leader block builds on.
    pub(crate) parent: CertificateId<D>,
    /// The history commitment the leader block carries.
    pub(crate) history: D,
}

impl<D: Digest> LeaderHistory<D> {
    /// Describes `block` with its digest `leader`.
    pub(crate) fn new<S: Scheme>(block: &LeaderBlock<S, D>, leader: D) -> Self {
        Self {
            view: block.view(),
            leader,
            parent: block.parent(),
            history: block.history(),
        }
    }

    const fn key(&self) -> (View, D) {
        (self.view, self.leader)
    }
}

/// A reconstructed history record not yet handed to the reporter.
pub(crate) type HistoryRecord<D> = (LeaderHistory<D>, Arc<TipRecord<D>>);

/// Tracks reported leaders, leaders waiting for a parent, and records awaiting delivery.
pub(super) struct HistoryReports<D: Digest> {
    /// The report floor.
    floor: View,
    /// Reported leaders above the floor.
    reported: BTreeSet<(View, D)>,
    /// Leaders above the floor whose parent is not retained, by that parent.
    awaiting: BTreeMap<CertificateId<D>, Vec<LeaderHistory<D>>>,
    /// The view and parent of every awaiting leader, so the floor visits only what it retires.
    awaiting_views: BTreeSet<(View, CertificateId<D>)>,
    /// Records reconstructed since the last drain.
    pending: Vec<HistoryRecord<D>>,
}

impl<D: Digest> Default for HistoryReports<D> {
    fn default() -> Self {
        Self {
            floor: View::zero(),
            reported: BTreeSet::new(),
            awaiting: BTreeMap::new(),
            awaiting_views: BTreeSet::new(),
            pending: Vec::new(),
        }
    }
}

impl<D: Digest> HistoryReports<D> {
    /// Returns whether `source` was already reported.
    pub(super) fn reported(&self, source: &LeaderHistory<D>) -> bool {
        self.reported.contains(&source.key())
    }

    /// Queues the record of the unreported `source` and marks it reported.
    pub(super) fn record(&mut self, source: LeaderHistory<D>, record: Arc<TipRecord<D>>) {
        if source.view > self.floor {
            self.reported.insert(source.key());
        }
        self.pending.push((source, record));
    }

    /// Parks `source` until its parent is retained, unless it is already at the floor.
    pub(super) fn await_parent(&mut self, source: LeaderHistory<D>) {
        if source.view <= self.floor {
            return;
        }
        let awaiting = self.awaiting.entry(source.parent).or_default();
        if awaiting.contains(&source) {
            return;
        }
        awaiting.push(source);
        self.awaiting_views.insert((source.view, source.parent));
    }

    /// Returns whether a leader waits on `parent`.
    pub(super) fn awaits(&self, parent: &CertificateId<D>) -> bool {
        self.awaiting.contains_key(parent)
    }

    /// Takes the leaders that waited on `parent`.
    pub(super) fn take_awaiting(&mut self, parent: &CertificateId<D>) -> Vec<LeaderHistory<D>> {
        let awaiting = self.awaiting.remove(parent).unwrap_or_default();
        for source in &awaiting {
            self.awaiting_views.remove(&(source.view, source.parent));
        }
        awaiting
    }

    /// Raises the floor to `floor`, dropping the markers and the leaders still waiting on their
    /// parent that it passes.
    pub(super) fn retire_through(&mut self, floor: View) {
        if floor <= self.floor {
            return;
        }
        self.floor = floor;
        self.reported.retain(|(view, _)| *view > floor);
        while let Some((view, parent)) = self.awaiting_views.first().copied() {
            if view > floor {
                break;
            }
            self.awaiting_views.pop_first();
            if let Some(awaiting) = self.awaiting.get_mut(&parent) {
                awaiting.retain(|source| source.view > floor);
                if awaiting.is_empty() {
                    self.awaiting.remove(&parent);
                }
            }
        }
    }

    /// Takes the records reconstructed since the last drain.
    pub(super) fn take_pending(&mut self) -> Vec<HistoryRecord<D>> {
        core::mem::take(&mut self.pending)
    }

    /// Drops the records not yet drained, so a later offer of the same leaders reports them.
    pub(super) fn discard_pending(&mut self) {
        for (source, _) in core::mem::take(&mut self.pending) {
            self.reported.remove(&source.key());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::types::{BlockRef, ChainId},
        types::Height,
    };
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};

    fn digest(marker: u8) -> Sha256Digest {
        Sha256::hash(&[&[marker]])
    }

    fn source(view: u64, leader: u8, parent: u8) -> LeaderHistory<Sha256Digest> {
        LeaderHistory {
            view: View::new(view),
            leader: digest(leader),
            parent: CertificateId::new(digest(parent)),
            history: digest(0),
        }
    }

    fn record() -> Arc<TipRecord<Sha256Digest>> {
        Arc::new(
            TipRecord::new(
                digest(0),
                vec![BlockRef::new(ChainId::new(0), Height::zero(), digest(0))],
                vec![Height::zero()],
            )
            .unwrap(),
        )
    }

    #[test]
    fn markers_end_at_the_floor() {
        let mut reports = HistoryReports::default();
        let (early, late) = (source(2, 1, 1), source(3, 2, 1));
        for source in [early, late] {
            assert!(!reports.reported(&source));
            reports.record(source, record());
            assert!(reports.reported(&source));
        }

        // Nothing at or below the floor is remembered, however many children one parent has.
        reports.retire_through(View::new(2));
        reports.record(early, record());
        assert!(!reports.reported(&early));
        assert!(reports.reported(&late));
        assert_eq!(reports.take_pending().len(), 3);
    }

    #[test]
    fn awaiting_leaders_are_bounded_by_the_floor() {
        let mut reports = HistoryReports::default();
        let early = source(2, 1, 1);
        let late = source(3, 2, 1);

        // Park two leaders on one parent, the first one twice.
        reports.await_parent(early);
        reports.await_parent(early);
        reports.await_parent(late);

        // The floor drops the leader at view 2, and parking it again does nothing.
        reports.retire_through(View::new(2));
        reports.await_parent(early);
        assert_eq!(reports.take_awaiting(&early.parent), [late]);
        assert!(reports.awaiting.is_empty());
        assert!(reports.awaiting_views.is_empty());
    }

    #[test]
    fn discarded_records_leave_their_leaders_unreported() {
        let mut reports = HistoryReports::default();
        let above = source(3, 1, 1);
        let below = source(1, 2, 1);
        reports.retire_through(View::new(2));
        for source in [above, below] {
            reports.record(source, record());
        }
        reports.discard_pending();
        assert!(!reports.reported(&above));
        assert!(!reports.reported(&below));
        assert!(reports.reported.is_empty());
        assert!(reports.take_pending().is_empty());
    }
}
