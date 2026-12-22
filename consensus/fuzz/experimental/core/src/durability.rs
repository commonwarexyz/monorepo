//! Crash-boundary durability checks of a Simplex voter journal.
//!
//! A Simplex voter syncs its journal before it reports, sends or broadcasts an own vote or a
//! certificate, and its journal prune keeps every view at or above the last finalized one. So
//! after a crash the durable journal ([`JournaledVotes`]) must hold everything the voter
//! reported at or above the journal's lowest view, and a finalization at least as high as the
//! highest it reported ([`check_reported_durable`]). Across consecutive restarts on the same
//! storage the journal must not lose ground ([`JournalFrontier`]).
//!
//! What a voter reported is recorded either by the Simplex mock reporter (the Simplex drivers
//! read it into a [`ReportedArtifacts`]) or by a [`DurabilityTap`] around another reporter.

use crate::JournaledVotes;
use commonware_actor::Feedback;
use commonware_consensus::{
    Reporter, Viewable as _,
    simplex::types::Activity,
    types::{Attributable as _, View, ViewDelta},
};
use commonware_cryptography::{Digest, certificate::Attester};
use commonware_utils::{Participant, sync::Mutex};
use std::{collections::BTreeSet, fmt::Debug, marker::PhantomData, sync::Arc};

/// The own votes and the certificates one voter reported, by view and proposal payload (of
/// type `D`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedArtifacts<D> {
    /// `(view, proposal payload)` of every own notarize vote reported.
    pub notarizes: BTreeSet<(View, D)>,
    /// View of every own nullify vote reported.
    pub nullifies: BTreeSet<View>,
    /// `(view, proposal payload)` of every own finalize vote reported.
    pub finalizes: BTreeSet<(View, D)>,
    /// `(view, proposal payload)` of every notarization certificate reported.
    pub notarizations: BTreeSet<(View, D)>,
    /// View of every nullification certificate reported.
    pub nullifications: BTreeSet<View>,
    /// `(view, proposal payload)` of every finalization certificate reported.
    pub finalizations: BTreeSet<(View, D)>,
    /// View of every successful certification reported.
    pub certifications: BTreeSet<View>,
}

impl<D> Default for ReportedArtifacts<D> {
    fn default() -> Self {
        Self {
            notarizes: BTreeSet::new(),
            nullifies: BTreeSet::new(),
            finalizes: BTreeSet::new(),
            notarizations: BTreeSet::new(),
            nullifications: BTreeSet::new(),
            finalizations: BTreeSet::new(),
            certifications: BTreeSet::new(),
        }
    }
}

impl<D> ReportedArtifacts<D> {
    /// True when no own vote and no certificate was reported.
    pub fn is_empty(&self) -> bool {
        self.notarizes.is_empty()
            && self.nullifies.is_empty()
            && self.finalizes.is_empty()
            && self.notarizations.is_empty()
            && self.nullifications.is_empty()
            && self.finalizations.is_empty()
            && self.certifications.is_empty()
    }

    /// The highest view of a reported finalization certificate.
    pub fn max_finalized(&self) -> Option<View> {
        self.finalizations.iter().map(|(view, _)| *view).max()
    }
}

/// Invariant: reported_votes_durable
///
/// `reported` holds what validator `me` reported before a crash; `journaled` is its voter
/// journal read after the crash. Judges, in this order:
///
/// 1. Nothing was reported: passes (a crash before the first vote).
/// 2. Something was reported and the journal is empty (`floor == None`): panics with
///    `Invariant violation: validator {me:?} reported {n} own votes or certificates but its voter
///    journal is empty`.
/// 3. Every own vote at a view at or above the floor, in the order (view, then notarize, nullify,
///    finalize), must be in the journal; the first missing one panics with `Invariant violation:
///    validator {me:?} reported its own {kind} vote in view {v} before it was durable (journal
///    floor {f})`.
/// 4. Every certificate at a view at or above the floor, in the order (view, then notarization,
///    nullification, finalization), must be in the journal; the first missing one panics with
///    `Invariant violation: validator {me:?} reported a {kind} certificate in view {v} before it
///    was durable (journal floor {f})`.
/// 5. Every successful certification at a view at or above the floor must be in the journal;
///    the first missing one panics with `Invariant violation: validator {me:?} reported a
///    certification in view {v} before it was durable (journal floor {f})`.
/// 6. The journal's highest finalization must be at or above the highest reported one;
///    otherwise it panics with `Invariant violation: validator {me:?} reported a finalization in
///    view {v} but its journal's highest finalization is {max}`, `{max}` a view or `none`.
///
/// Votes and certificates below the floor are not judged: the voter prunes them.
pub fn check_reported_durable<D: Ord + Copy>(
    me: &impl Debug,
    reported: &ReportedArtifacts<D>,
    journaled: &JournaledVotes<D>,
) {
    if reported.is_empty() {
        return;
    }
    let Some(floor) = journaled.floor else {
        let count = reported.notarizes.len()
            + reported.nullifies.len()
            + reported.finalizes.len()
            + reported.notarizations.len()
            + reported.nullifications.len()
            + reported.finalizations.len()
            + reported.certifications.len();
        panic!(
            "Invariant violation: validator {me:?} reported {count} own votes or certificates but \
             its voter journal is empty"
        );
    };

    let mut votes: Vec<(View, u8, Option<D>)> = Vec::new();
    votes.extend(reported.notarizes.iter().map(|(v, p)| (*v, 0, Some(*p))));
    votes.extend(reported.nullifies.iter().map(|v| (*v, 1, None)));
    votes.extend(reported.finalizes.iter().map(|(v, p)| (*v, 2, Some(*p))));
    votes.sort();
    for (view, kind, payload) in votes {
        if view < floor {
            continue;
        }
        let (durable, name) = match (kind, payload) {
            (0, Some(payload)) => (journaled.notarizes.contains(&(view, payload)), "notarize"),
            (1, _) => (journaled.nullifies.contains(&view), "nullify"),
            (_, Some(payload)) => (journaled.finalizes.contains(&(view, payload)), "finalize"),
            _ => unreachable!("notarize and finalize entries carry a payload"),
        };
        assert!(
            durable,
            "Invariant violation: validator {me:?} reported its own {name} vote in view {view} before it was durable (journal floor {floor})"
        );
    }

    let mut certificates: Vec<(View, u8, Option<D>)> = Vec::new();
    certificates.extend(
        reported
            .notarizations
            .iter()
            .map(|(v, p)| (*v, 0, Some(*p))),
    );
    certificates.extend(reported.nullifications.iter().map(|v| (*v, 1, None)));
    certificates.extend(
        reported
            .finalizations
            .iter()
            .map(|(v, p)| (*v, 2, Some(*p))),
    );
    certificates.sort();
    for (view, kind, payload) in certificates {
        if view < floor {
            continue;
        }
        let (durable, name) = match (kind, payload) {
            (0, Some(payload)) => (
                journaled.notarizations.contains(&(view, payload)),
                "notarization",
            ),
            (1, _) => (journaled.nullifications.contains(&view), "nullification"),
            (_, Some(payload)) => (
                journaled.finalizations.contains(&(view, payload)),
                "finalization",
            ),
            _ => unreachable!("notarization and finalization entries carry a payload"),
        };
        assert!(
            durable,
            "Invariant violation: validator {me:?} reported a {name} certificate in view {view} before it was durable (journal floor {floor})"
        );
    }

    for view in reported.certifications.range(floor..) {
        assert!(
            journaled.certifications.contains(view),
            "Invariant violation: validator {me:?} reported a certification in view {view} before it was durable (journal floor {floor})"
        );
    }

    if let Some(reported_max) = reported.max_finalized() {
        assert!(
            journaled.max_finalized >= Some(reported_max),
            "Invariant violation: validator {me:?} reported a finalization in view {reported_max} but its journal's highest finalization is {}",
            shown(journaled.max_finalized),
        );
    }
}

/// `view` as a number, or `none`.
fn shown(view: Option<View>) -> String {
    view.map_or_else(|| "none".to_string(), |view| view.to_string())
}

/// The lowest view and the highest finalization of one validator's voter journal, as read at
/// its last durable restart, and the engine's `view_retention`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalFrontier {
    view_retention: ViewDelta,
    floor: Option<View>,
    max_finalized: Option<View>,
}

impl JournalFrontier {
    /// A frontier with no read yet, for an engine configured with `view_retention`.
    pub const fn new(view_retention: ViewDelta) -> Self {
        Self {
            view_retention,
            floor: None,
            max_finalized: None,
        }
    }

    /// Invariant: journal_frontier_monotone
    ///
    /// Judges the journal of validator `me` read at a durable restart against the read of its
    /// previous durable restart on the same storage, then records it.
    ///
    /// The floor of a journal is its lowest view, not its prune point: a restarted voter replays
    /// the journal's highest finalization `m` and still journals a late certificate at any view
    /// from `m - view_retention` on. So once a read had floor `f` and highest finalization `m`
    /// (zero when it had none), the next read must have a floor at or above
    /// `min(f, m - view_retention)`; an empty journal fails. Once a read had a highest
    /// finalization `v`, every later read must have one at or above `v`. Panics with `Invariant
    /// violation: validator {me:?} journal floor moved from {f} to {now} across a restart (lowest
    /// legal floor {b})` or `Invariant violation: validator {me:?} highest journaled finalization
    /// moved from {v} to {now} across a restart`, `{now}` a view or `none`.
    pub fn advance<D>(&mut self, me: &impl Debug, journaled: &JournaledVotes<D>) {
        if let Some(previous) = self.floor {
            let replayed = self.max_finalized.unwrap_or(View::zero());
            let lowest = previous.min(replayed.saturating_sub(self.view_retention));
            assert!(
                journaled.floor >= Some(lowest),
                "Invariant violation: validator {me:?} journal floor moved from {previous} to {} across a restart (lowest legal floor {lowest})",
                shown(journaled.floor),
            );
        }
        if let Some(previous) = self.max_finalized {
            assert!(
                journaled.max_finalized >= Some(previous),
                "Invariant violation: validator {me:?} highest journaled finalization moved from {previous} to {} across a restart",
                shown(journaled.max_finalized),
            );
        }
        self.floor = journaled.floor.or(self.floor);
        self.max_finalized = journaled.max_finalized.or(self.max_finalized);
    }
}

/// A [`Reporter`] that records, when it has a record, the own votes of the signer it names and
/// every certificate into a shared [`ReportedArtifacts`], then forwards the activity unchanged.
/// Recording takes no `.await`, so it sees an activity in the same poll that reports it.
pub struct DurabilityTap<R, S, D> {
    inner: R,
    record: Option<(Participant, Arc<Mutex<ReportedArtifacts<D>>>)>,
    _scheme: PhantomData<fn() -> S>,
}

impl<R: Clone, S, D> Clone for DurabilityTap<R, S, D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            record: self.record.clone(),
            _scheme: PhantomData,
        }
    }
}

impl<R, S, D> DurabilityTap<R, S, D> {
    /// Wraps `inner`; with `record = Some((me, reported))`, own votes of the signer `me` and all
    /// certificates go to `reported`; with `None` it only forwards.
    pub const fn new(
        inner: R,
        record: Option<(Participant, Arc<Mutex<ReportedArtifacts<D>>>)>,
    ) -> Self {
        Self {
            inner,
            record,
            _scheme: PhantomData,
        }
    }
}

impl<R, S, D> Reporter for DurabilityTap<R, S, D>
where
    R: Reporter<Activity = Activity<S, D>>,
    S: Attester,
    D: Digest,
{
    type Activity = Activity<S, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Some((me, reported)) = &self.record {
            let mut reported = reported.lock();
            let view = activity.view();
            match &activity {
                Activity::Notarize(vote) if vote.signer() == *me => {
                    reported.notarizes.insert((view, vote.proposal.payload));
                }
                Activity::Nullify(vote) if vote.signer() == *me => {
                    reported.nullifies.insert(view);
                }
                Activity::Finalize(vote) if vote.signer() == *me => {
                    reported.finalizes.insert((view, vote.proposal.payload));
                }
                // As the mock reporter does, a certified notarization also counts as a
                // notarization.
                Activity::Notarization(certificate) => {
                    reported
                        .notarizations
                        .insert((view, certificate.proposal.payload));
                }
                Activity::Certification(certificate) => {
                    reported
                        .notarizations
                        .insert((view, certificate.proposal.payload));
                    reported.certifications.insert(view);
                }
                Activity::Nullification(_) => {
                    reported.nullifications.insert(view);
                }
                Activity::Finalization(certificate) => {
                    reported
                        .finalizations
                        .insert((view, certificate.proposal.payload));
                }
                _ => {}
            }
        }
        self.inner.report(activity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::sha256::Digest as Sha256Digest;

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from([byte; 32])
    }

    fn view(view: u64) -> View {
        View::new(view)
    }

    /// Own votes at views 5 to 7 and a certificate of each kind, all in a journal of floor 5
    /// whose highest finalization is 7.
    fn fixture() -> (
        ReportedArtifacts<Sha256Digest>,
        JournaledVotes<Sha256Digest>,
    ) {
        let mut reported = ReportedArtifacts::default();
        reported.notarizes.insert((view(5), digest(1)));
        reported.nullifies.insert(view(6));
        reported.finalizes.insert((view(5), digest(1)));
        reported.notarizations.insert((view(5), digest(1)));
        reported.nullifications.insert(view(6));
        reported.finalizations.insert((view(7), digest(2)));
        reported.certifications.insert(view(5));
        let journaled = JournaledVotes {
            floor: Some(view(5)),
            notarizes: reported.notarizes.clone(),
            nullifies: reported.nullifies.clone(),
            finalizes: reported.finalizes.clone(),
            notarizations: reported.notarizations.clone(),
            nullifications: reported.nullifications.clone(),
            finalizations: reported.finalizations.clone(),
            certifications: reported.certifications.clone(),
            max_finalized: Some(view(7)),
        };
        (reported, journaled)
    }

    #[test]
    fn durable_report_passes() {
        let (reported, journaled) = fixture();
        check_reported_durable(&"v", &reported, &journaled);
    }

    #[test]
    fn nothing_reported_passes_on_an_empty_journal() {
        check_reported_durable(
            &"v",
            &ReportedArtifacts::<Sha256Digest>::default(),
            &JournaledVotes::default(),
        );
    }

    #[test]
    #[should_panic(
        expected = "reported 1 own votes or certificates but its voter journal is empty"
    )]
    fn an_own_vote_and_an_empty_journal_panic() {
        let mut reported = ReportedArtifacts::<Sha256Digest>::default();
        reported.nullifies.insert(view(3));
        check_reported_durable(&"v", &reported, &JournaledVotes::default());
    }

    #[test]
    #[should_panic(
        expected = "reported 1 own votes or certificates but its voter journal is empty"
    )]
    fn a_certificate_and_an_empty_journal_panic() {
        let mut reported = ReportedArtifacts::<Sha256Digest>::default();
        reported.notarizations.insert((view(3), digest(1)));
        check_reported_durable(&"v", &reported, &JournaledVotes::default());
    }

    #[test]
    #[should_panic(
        expected = "reported a notarization certificate in view 5 before it was durable (journal floor 5)"
    )]
    fn a_missing_notarization_panics() {
        let (reported, mut journaled) = fixture();
        journaled.notarizations.clear();
        check_reported_durable(&"v", &reported, &journaled);
    }

    #[test]
    #[should_panic(
        expected = "reported a nullification certificate in view 6 before it was durable (journal floor 5)"
    )]
    fn a_missing_nullification_panics() {
        let (reported, mut journaled) = fixture();
        journaled.nullifications.clear();
        check_reported_durable(&"v", &reported, &journaled);
    }

    #[test]
    #[should_panic(
        expected = "reported a finalization certificate in view 7 before it was durable (journal floor 5)"
    )]
    fn a_missing_finalization_panics() {
        let (reported, mut journaled) = fixture();
        journaled.finalizations.clear();
        check_reported_durable(&"v", &reported, &journaled);
    }

    #[test]
    #[should_panic(
        expected = "reported a certification in view 5 before it was durable (journal floor 5)"
    )]
    fn a_missing_certification_panics() {
        let (reported, mut journaled) = fixture();
        journaled.certifications.clear();
        check_reported_durable(&"v", &reported, &journaled);
    }

    #[test]
    #[should_panic(
        expected = "reported a finalization in view 7 but its journal's highest finalization is 6"
    )]
    fn a_lower_journaled_finalization_panics() {
        let (mut reported, mut journaled) = fixture();
        // The view-7 finalization is below the floor of a journal pruned at 8, so only the
        // highest-finalization rule can see that it is gone.
        reported.finalizations.insert((view(7), digest(2)));
        journaled.floor = Some(view(8));
        journaled.max_finalized = Some(view(6));
        check_reported_durable(&"v", &reported, &journaled);
    }

    #[test]
    fn certificates_below_the_floor_are_not_judged() {
        let (reported, mut journaled) = fixture();
        journaled.floor = Some(view(7));
        journaled.notarizes.clear();
        journaled.nullifies.clear();
        journaled.finalizes.clear();
        journaled.notarizations.clear();
        journaled.nullifications.clear();
        check_reported_durable(&"v", &reported, &journaled);
    }

    const RETENTION: ViewDelta = ViewDelta::new(10);

    #[test]
    fn frontier_accepts_a_journal_that_moves_forward() {
        let mut frontier = JournalFrontier::new(RETENTION);
        let (_, mut journaled) = fixture();
        frontier.advance(&"v", &JournaledVotes::<Sha256Digest>::default());
        frontier.advance(&"v", &journaled);
        journaled.floor = Some(view(6));
        journaled.max_finalized = Some(view(9));
        frontier.advance(&"v", &journaled);
        frontier.advance(&"v", &journaled);
    }

    #[test]
    fn frontier_accepts_a_late_certificate_within_retention() {
        let mut frontier = JournalFrontier::new(RETENTION);
        let (_, mut journaled) = fixture();
        journaled.floor = Some(view(20));
        journaled.max_finalized = Some(view(25));
        frontier.advance(&"v", &journaled);
        // A late certificate at view 15 = 25 - 10 is journaled after the restart.
        journaled.floor = Some(view(15));
        frontier.advance(&"v", &journaled);
    }

    #[test]
    #[should_panic(
        expected = "journal floor moved from 20 to 14 across a restart (lowest legal floor 15)"
    )]
    fn frontier_rejects_a_floor_below_retention() {
        let mut frontier = JournalFrontier::new(RETENTION);
        let (_, mut journaled) = fixture();
        journaled.floor = Some(view(20));
        journaled.max_finalized = Some(view(25));
        frontier.advance(&"v", &journaled);
        journaled.floor = Some(view(14));
        frontier.advance(&"v", &journaled);
    }

    #[test]
    #[should_panic(expected = "journal floor moved from 5 to none across a restart")]
    fn frontier_rejects_an_emptied_journal() {
        let mut frontier = JournalFrontier::new(RETENTION);
        let (_, journaled) = fixture();
        frontier.advance(&"v", &journaled);
        frontier.advance(&"v", &JournaledVotes::<Sha256Digest>::default());
    }

    #[test]
    #[should_panic(expected = "highest journaled finalization moved from 7 to 6 across a restart")]
    fn frontier_rejects_a_lower_finalization() {
        let mut frontier = JournalFrontier::new(RETENTION);
        let (_, mut journaled) = fixture();
        frontier.advance(&"v", &journaled);
        journaled.max_finalized = Some(view(6));
        frontier.advance(&"v", &journaled);
    }

    mod tap {
        use super::*;
        use crate::simplex_certificate_mock as cert_mock;
        use commonware_consensus::{
            simplex::types::{
                Finalization, Finalize, Notarization, Notarize, Nullification, Nullify, Proposal,
            },
            types::{Epoch, Round},
        };
        use commonware_cryptography::ed25519::PublicKey;
        use commonware_parallel::Sequential;
        use commonware_utils::{iter::NonEmpty, test_rng};
        use std::sync::atomic::{AtomicUsize, Ordering};

        type MockScheme = cert_mock::Scheme<PublicKey>;
        type Act = Activity<MockScheme, Sha256Digest>;

        /// Counts what reaches it.
        #[derive(Clone, Default)]
        struct Count(Arc<AtomicUsize>);

        impl Reporter for Count {
            type Activity = Act;

            fn report(&mut self, _activity: Act) -> Feedback {
                self.0.fetch_add(1, Ordering::Relaxed);
                Feedback::Ok
            }
        }

        fn round(view: u64) -> Round {
            Round::new(Epoch::zero(), View::new(view))
        }

        fn proposal(view: u64) -> Proposal<Sha256Digest> {
            Proposal::new(round(view), View::new(view - 1), digest(view as u8))
        }

        /// Own votes of signer 0 at views 1 to 3, the same votes of signer 1 at views 11 to
        /// 13, and certificates by a quorum: a notarization at view 4, a certification at
        /// view 5, a nullification at view 6 and a finalization at view 7.
        fn activities() -> Vec<Act> {
            let schemes = cert_mock::fixture(&mut test_rng(), b"durability-tap", 4).schemes;
            let mut activities = Vec::new();
            for (signer, offset) in [(0, 0), (1, 10)] {
                let scheme = &schemes[signer];
                activities.extend([
                    Activity::Notarize(Notarize::sign(scheme, proposal(1 + offset)).unwrap()),
                    Activity::Nullify(
                        Nullify::sign::<Sha256Digest>(scheme, round(2 + offset)).unwrap(),
                    ),
                    Activity::Finalize(Finalize::sign(scheme, proposal(3 + offset)).unwrap()),
                ]);
            }
            let quorum = &schemes[..3];
            let notarization = |view| {
                let votes: Vec<_> = quorum
                    .iter()
                    .map(|scheme| Notarize::sign(scheme, proposal(view)).unwrap())
                    .collect();
                Notarization::from_notarizes(
                    &schemes[0],
                    NonEmpty::try_new(votes.iter()).unwrap(),
                    &Sequential,
                )
                .unwrap()
            };
            let nullifies: Vec<_> = quorum
                .iter()
                .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round(6)).unwrap())
                .collect();
            let finalizes: Vec<_> = quorum
                .iter()
                .map(|scheme| Finalize::sign(scheme, proposal(7)).unwrap())
                .collect();
            activities.extend([
                Activity::Notarization(notarization(4)),
                Activity::Certification(notarization(5)),
                Activity::Nullification(
                    Nullification::from_nullifies(
                        &schemes[0],
                        NonEmpty::try_new(nullifies.iter()).unwrap(),
                        &Sequential,
                    )
                    .unwrap(),
                ),
                Activity::Finalization(
                    Finalization::from_finalizes(
                        &schemes[0],
                        NonEmpty::try_new(finalizes.iter()).unwrap(),
                        &Sequential,
                    )
                    .unwrap(),
                ),
            ]);
            activities
        }

        /// Reports every activity through a tap and returns what it recorded and how many
        /// activities reached the inner reporter.
        fn tapped(record: bool) -> (ReportedArtifacts<Sha256Digest>, usize) {
            let reported = Arc::new(Mutex::new(ReportedArtifacts::default()));
            let inner = Count::default();
            let mut tap = DurabilityTap::<_, MockScheme, Sha256Digest>::new(
                inner.clone(),
                record.then(|| (Participant::new(0), reported.clone())),
            );
            for activity in activities() {
                tap.report(activity);
            }
            let reported = reported.lock().clone();
            (reported, inner.0.load(Ordering::Relaxed))
        }

        #[test]
        fn tap_records_own_votes_and_every_certificate() {
            let (reported, forwarded) = tapped(true);
            assert_eq!(forwarded, activities().len());
            assert_eq!(reported.notarizes, BTreeSet::from([(view(1), digest(1))]));
            assert_eq!(reported.nullifies, BTreeSet::from([view(2)]));
            assert_eq!(reported.finalizes, BTreeSet::from([(view(3), digest(3))]));
            assert_eq!(
                reported.notarizations,
                BTreeSet::from([(view(4), digest(4)), (view(5), digest(5))])
            );
            assert_eq!(reported.certifications, BTreeSet::from([view(5)]));
            assert_eq!(reported.nullifications, BTreeSet::from([view(6)]));
            assert_eq!(
                reported.finalizations,
                BTreeSet::from([(view(7), digest(7))])
            );
        }

        #[test]
        fn tap_without_a_record_only_forwards() {
            let (reported, forwarded) = tapped(false);
            assert_eq!(forwarded, activities().len());
            assert!(reported.is_empty());
        }
    }
}
