//! Bounds on the state that peer traffic can make an honest Simplex engine hold.
//!
//! A peer may send any number of signed votes for any view. The engine documents
//! how much of that it keeps: votes ahead of its view only inside the admission
//! window and the next-term lane (`Optimistic Validation` in
//! [commonware_consensus::simplex]), one vote of each kind per signer and view, and
//! rounds only from `view_retention` below the finalized tip. Above that floor the
//! voter tracks rounds up to its vote window and, because a certificate is admitted
//! from any view ahead, in the issuance window of every valid certificate it holds,
//! up to the end of that certificate's term.
//! The checks here read one engine's end-of-run state against those three bounds:
//!
//! - `C6-I1`: no recorded peer vote is beyond [`admission_bound`].
//! - `C6-I2`: no signer has two recorded votes of one kind for one view.
//! - `C6-I3`: the voter tracks at most [`retained_bound_with`] rounds.
//!
//! Bytes of memory, verification work and votes below the retention floor are not
//! checked. The gauges of a restarted engine belong to its current incarnation,
//! so its checks read the events that incarnation recorded
//! ([`crate::simplex_audit::AuditLog::current_incarnation_events`]): its journal
//! replay reports the engine's own votes and the certificates it kept again, and
//! the peer votes of earlier incarnations are not in its state.
//!
//! [`check`] counts every evaluation under the labels below in [`crate::reach`], so a
//! test can prove that a driver measured its engines.

use crate::{
    reach,
    simplex_audit::{Event, RecordedEvent},
};
use commonware_consensus::{
    Viewable,
    simplex::types::Activity,
    types::{Attributable, Participant, TermLength, View, ViewDelta},
};
use commonware_cryptography::{Digest, certificate};
use std::{collections::BTreeSet, fmt, iter};

/// Name suffix of the voter's gauge for the view it is in.
pub const CURRENT_VIEW: &str = "engine_voter_state_current_view";

/// Name suffix of the voter's gauge for the rounds it tracks.
pub const TRACKED_VIEWS: &str = "engine_voter_state_tracked_views";

/// The `view_retention` every engine of these harnesses is configured with.
pub const VIEW_RETENTION: ViewDelta = ViewDelta::new(10);

/// [`reach`] label: one engine's gauges were read.
pub const MEASURED: &str = "state_bounds_measured";

/// [`reach`] label: `C6-I1` was evaluated for one engine.
pub const ADMISSION_CHECKED: &str = "state_bounds_admission_checked";

/// [`reach`] label: `C6-I2` was evaluated for one engine.
pub const UNIQUENESS_CHECKED: &str = "state_bounds_uniqueness_checked";

/// [`reach`] label: `C6-I3` was evaluated for one engine.
pub const RETENTION_CHECKED: &str = "state_bounds_retention_checked";

/// [`reach`] label: one engine whose earlier incarnations recorded events was
/// measured over its current incarnation.
pub const RESTARTED_MEASURED: &str = "state_bounds_restarted_measured";

/// Name suffix of the voter's counter of timed-out views, by leader and reason.
pub const TIMEOUTS: &str = "engine_voter_state_timeouts_total";

/// [`reach`] label: one stall timeout an engine took, counted from its
/// [`TIMEOUTS`] samples with the reason `StallTimeout` when its gauges are read.
pub const STALL_TIMEOUT: &str = "stall_timeout";

/// The metric label that tells one engine's gauges from another's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    label: &'static str,
    value: String,
}

impl Node {
    /// An engine whose context carries its validator's public key.
    pub fn public_key(key: &impl ToString) -> Self {
        Self {
            label: "public_key",
            value: key.to_string(),
        }
    }

    /// An engine whose context carries its participant index, as in a Twins run where
    /// two engines share one key.
    pub fn index(index: usize) -> Self {
        Self {
            label: "index",
            value: index.to_string(),
        }
    }
}

impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}=\"{}\"", self.label, self.value)
    }
}

/// The values of the samples whose name ends in `suffix` for `node` in an encoded
/// metrics text.
fn samples<'a>(metrics: &'a str, suffix: &'a str, label: &'a str) -> impl Iterator<Item = &'a str> {
    metrics.lines().filter_map(move |line| {
        let (series, value) = line.rsplit_once(' ')?;
        let (name, labels) = series.split_once('{')?;
        let labels = labels.strip_suffix('}')?;
        let named = name == suffix
            || name
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('_'));
        (named && labels.split(',').any(|pair| pair == label)).then_some(value)
    })
}

/// The sum of the samples whose name ends in `suffix` for `node` that also carry
/// the label `label` (a `name="value"` pair) in an encoded metrics text: zero when
/// none does.
pub fn counter_sum(metrics: &str, suffix: &str, node: &Node, label: &str) -> u64 {
    let node = node.to_string();
    metrics
        .lines()
        .filter(|line| line.split(['{', ',', '}']).any(|pair| pair == label))
        .flat_map(|line| samples(line, suffix, &node))
        .filter_map(|value| value.parse::<u64>().ok())
        .sum()
}

/// Reads the gauge whose name ends in `suffix` for `node` from an encoded metrics
/// text.
///
/// # Panics
///
/// Panics with the gauge's name unless exactly one sample matches: a renamed metric
/// must fail every run instead of leaving the bounds unmeasured.
pub fn gauge(metrics: &str, suffix: &str, node: &Node) -> u64 {
    let label = node.to_string();
    let mut samples = samples(metrics, suffix, &label);
    let Some(value) = samples.next() else {
        panic!("gauge {suffix}{{{label}}} not found");
    };
    assert!(
        samples.next().is_none(),
        "gauge {suffix}{{{label}}} is ambiguous"
    );
    value
        .parse()
        .unwrap_or_else(|_| panic!("gauge {suffix}{{{label}}} has the value {value}"))
}

/// [`gauge`] for a failure message: `None` unless exactly one sample matches
/// and its value is a whole number. Never panics.
pub fn find_gauge(metrics: &str, suffix: &str, node: &Node) -> Option<u64> {
    let label = node.to_string();
    let mut samples = samples(metrics, suffix, &label);
    let value = samples.next()?;
    if samples.next().is_some() {
        return None;
    }
    value.parse().ok()
}

/// The last view of the term that holds `view`; genesis is its own term.
pub const fn term_end(view: u64, term_length: u64) -> u64 {
    if view == 0 {
        return 0;
    }
    ((view - 1) / term_length * term_length).saturating_add(term_length)
}

/// The highest view an engine at view `current` tracks a peer vote for: the first
/// view of the next term, then its lane of `min(max(lookahead, 1), term_length) + 1`
/// views.
///
/// It is the maximum of the admission rule at `current` and never decreases as
/// `current` grows, so it also bounds every vote admitted at an earlier view.
pub fn admission_bound(current: View, term_length: TermLength, lookahead: ViewDelta) -> View {
    let next_term_start = term_end(current.get(), term_length.get()).saturating_add(1);
    let lane = lookahead
        .get()
        .max(1)
        .min(term_length.get())
        .saturating_add(1);
    View::new(next_term_start.saturating_add(lane))
}

/// Kind of a vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VoteKind {
    Notarize,
    Nullify,
    Finalize,
}

/// One vote of a peer that an engine exported to its reporter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerVote<D> {
    pub kind: VoteKind,
    pub view: View,
    pub signer: Participant,
    /// The payload voted for; `None` for a nullify.
    pub payload: Option<D>,
}

/// The peer-vote log of the engine of participant `me`: every notarize, nullify and
/// finalize vote in `events` that another participant signed, in export order.
pub fn peer_votes<S: certificate::Attester, D: Digest>(
    events: &[RecordedEvent<S, D>],
    me: Participant,
) -> Vec<PeerVote<D>> {
    events
        .iter()
        .filter_map(|recorded| {
            let Event::Activity { activity, .. } = &recorded.event else {
                return None;
            };
            let (kind, signer, payload) = match activity {
                Activity::Notarize(vote) => (
                    VoteKind::Notarize,
                    vote.signer(),
                    Some(vote.proposal.payload),
                ),
                Activity::Nullify(vote) => (VoteKind::Nullify, vote.signer(), None),
                Activity::Finalize(vote) => (
                    VoteKind::Finalize,
                    vote.signer(),
                    Some(vote.proposal.payload),
                ),
                _ => return None,
            };
            (signer != me).then(|| PeerVote {
                kind,
                view: activity.view(),
                signer,
                payload,
            })
        })
        .collect()
}

/// The second-highest view among the finalization certificates in `events`; genesis
/// when there are fewer than two.
///
/// The voter prunes at the start of each loop iteration and handles one certificate
/// per iteration, so when it exports its newest finalization its last finished prune
/// used the one before.
pub fn second_finalization<S: certificate::Attester, D: Digest>(
    events: &[RecordedEvent<S, D>],
) -> View {
    let views: BTreeSet<View> = events
        .iter()
        .filter_map(|recorded| match &recorded.event {
            Event::Activity {
                activity: Activity::Finalization(finalization),
                ..
            } => Some(finalization.view()),
            _ => None,
        })
        .collect();
    views.into_iter().rev().nth(1).unwrap_or(View::zero())
}

/// Genesis and the view of every valid notarization and finalization in `events`:
/// the views the voter counts as directly notarized.
///
/// A certificate is admitted from any view above the retention floor, and a
/// notarization does not move the voter's view. So a voter that waits on its own
/// certification tracks rounds above its vote window: for each directly notarized
/// view `a`, the leader round `a + 1` and the views the optimistic frontier slides
/// over, up to `a + lookahead + 1` and never past the end of `a`'s term. An event
/// the recorder judged invalid is no anchor.
pub fn anchors<S: certificate::Attester, D: Digest>(
    events: &[RecordedEvent<S, D>],
) -> BTreeSet<View> {
    events
        .iter()
        .filter_map(|recorded| match &recorded.event {
            Event::Activity {
                valid: true,
                activity: Activity::Notarization(notarization),
            } => Some(notarization.view()),
            Event::Activity {
                valid: true,
                activity: Activity::Finalization(finalization),
            } => Some(finalization.view()),
            _ => None,
        })
        .chain(iter::once(View::zero()))
        .collect()
}

/// `C6-I1`: every vote in `votes` is at or below `bound`.
pub fn check_admission<D>(votes: &[PeerVote<D>], bound: View) -> Result<(), String> {
    match votes.iter().find(|vote| vote.view > bound) {
        Some(vote) => Err(format!(
            "C6-I1: a {:?} vote of participant {} for view {} was tracked beyond the admission bound {bound}",
            vote.kind,
            vote.signer.get(),
            vote.view,
        )),
        None => Ok(()),
    }
}

/// `C6-I2`: no two votes in `votes` share a signer, a kind and a view, whatever
/// their payloads.
pub fn check_uniqueness<D>(votes: &[PeerVote<D>]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    match votes
        .iter()
        .find(|vote| !seen.insert((vote.signer, vote.kind, vote.view)))
    {
        Some(vote) => Err(format!(
            "C6-I2: participant {} has two recorded {:?} votes for view {}",
            vote.signer.get(),
            vote.kind,
            vote.view,
        )),
        None => Ok(()),
    }
}

/// The most rounds a voter tracks when it creates no round above `admission`:
/// every view from [`VIEW_RETENTION`] below `second_finalization` (view 1 at the
/// lowest) up to `admission`.
///
/// A certificate can break that premise even when its own window ends at or below
/// `admission`, by leading the round of an admitted proposal whose successor the
/// voter then stamps. With certificates, use [`retained_bound_with`].
pub fn retained_bound(admission: View, second_finalization: View) -> u64 {
    let floor = retention_floor(second_finalization, VIEW_RETENTION);
    admission.get().saturating_sub(floor).saturating_add(1)
}

/// The lowest view a voter configured with `view_retention` keeps once it has
/// exported `second_finalization` (genesis is never tracked).
fn retention_floor(second_finalization: View, view_retention: ViewDelta) -> u64 {
    second_finalization
        .get()
        .saturating_sub(view_retention.get())
        .max(1)
}

/// The most rounds a voter at view `current`, configured with `view_retention`,
/// `term_length` and `lookahead`, tracks when it holds certificates at `anchors`
/// (see [`anchors`]): the views from `view_retention` below `second_finalization`
/// (view 1 at the lowest) that are
///
/// - at most the [`admission_bound`] of `current`, or one view above it when the
///   voter can stamp that successor of an admitted proposal;
/// - in the window of an anchor `a`: from `a` to the leader round `a + 1`, or to
///   `a + lookahead + 1` capped at the end of `a`'s term if that is higher, since
///   the optimistic frontier never slides onto a term start.
///
/// It counts views, not a span: a far certificate adds its own window, not the
/// views between it and the admission bound.
pub fn retained_bound_with(
    current: View,
    anchors: &BTreeSet<View>,
    term_length: TermLength,
    lookahead: ViewDelta,
    second_finalization: View,
    view_retention: ViewDelta,
) -> u64 {
    let floor = retention_floor(second_finalization, view_retention);
    let admission = admission_bound(current, term_length, lookahead).get();
    let next_start = term_end(current.get(), term_length.get()).saturating_add(1);
    let term_length = term_length.get();
    let lookahead = lookahead.get();
    let anchored = |first: u64, last: u64| {
        first <= last
            && anchors
                .range(View::new(first)..=View::new(last))
                .next()
                .is_some()
    };
    // The voter stamps `admission + 1` for an admitted proposal at `admission` only
    // when that view does not start a term, an anchor (genesis included) lies in
    // its last `lookahead + 1` views, and round `admission` has a leader to pass on.
    // Above the voter's next term start, that leader comes from an anchor between
    // the view before `admission`'s term start and the view before `admission`: a
    // leader round, a frontier slide, or successors of a term start led by the
    // anchor below it.
    let term_start = term_end(admission, term_length)
        .saturating_sub(term_length)
        .saturating_add(1);
    let led = term_start <= next_start
        || anchored(term_start.saturating_sub(1), admission.saturating_sub(1));
    let issued = lookahead > 0
        && !admission.is_multiple_of(term_length)
        && led
        && anchored(admission.saturating_sub(lookahead), admission);
    let vote_window = if issued {
        admission.saturating_add(1)
    } else {
        admission
    };
    let certificate_window = |anchor: u64| {
        let slide = anchor
            .saturating_add(lookahead)
            .saturating_add(1)
            .min(term_end(anchor, term_length));
        (anchor, slide.max(anchor.saturating_add(1)))
    };
    // In ascending order of their first view, so the views counted so far are
    // exactly those from `floor` below `next`.
    let windows = iter::once((0, vote_window)).chain(
        anchors
            .iter()
            .map(|anchor| certificate_window(anchor.get())),
    );
    let mut next = floor;
    let mut rounds = 0u64;
    for (first, last) in windows {
        let first = first.max(next);
        if first > last {
            continue;
        }
        rounds = rounds.saturating_add(last - first + 1);
        let Some(after) = last.checked_add(1) else {
            break;
        };
        next = after;
    }
    rounds
}

/// `C6-I3` for a voter with the default retention that creates no round above its
/// vote window: a voter at view `current` that exported `second_finalization`
/// tracks at most [`retained_bound`] rounds. Returns the bound.
///
/// It counts no certificate, so it fails a voter whose certificates open rounds
/// above the vote window, including the successor of an admitted proposal; use
/// [`check_retention_with`] when certificates may be present.
pub fn check_retention(
    tracked: u64,
    current: View,
    term_length: TermLength,
    lookahead: ViewDelta,
    second_finalization: View,
) -> Result<u64, String> {
    check_retention_with(
        tracked,
        current,
        term_length,
        lookahead,
        second_finalization,
        &BTreeSet::new(),
        VIEW_RETENTION,
    )
}

/// `C6-I3`: a voter at view `current`, configured with `view_retention` and
/// `lookahead`, that exported `second_finalization` and certificates at `anchors`
/// tracks at most [`retained_bound_with`] rounds. Returns the bound.
pub fn check_retention_with(
    tracked: u64,
    current: View,
    term_length: TermLength,
    lookahead: ViewDelta,
    second_finalization: View,
    anchors: &BTreeSet<View>,
    view_retention: ViewDelta,
) -> Result<u64, String> {
    let bound = retained_bound_with(
        current,
        anchors,
        term_length,
        lookahead,
        second_finalization,
        view_retention,
    );
    if tracked > bound {
        let highest = anchors.last().copied().unwrap_or(View::zero());
        return Err(format!(
            "C6-I3: the voter at view {current} tracks {tracked} rounds, above the bound {bound} \
             (second-highest finalization {second_finalization}, highest certified view {highest})"
        ));
    }
    Ok(bound)
}

/// What [`check`] measured for one engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measurement<D> {
    /// The voter's view.
    pub current: View,
    /// The rounds the voter tracks.
    pub tracked: u64,
    /// [`admission_bound`] at `current`.
    pub admission: View,
    /// [`second_finalization`] of the engine's log.
    pub second_finalization: View,
    /// The bound of `C6-I3`; `None` when it was not evaluated.
    pub retained: Option<u64>,
    /// The engine's peer-vote log.
    pub peer_votes: Vec<PeerVote<D>>,
}

/// Measures one engine and checks `C6-I1`, `C6-I2` and, with `fault_model`,
/// `C6-I3`.
///
/// `events` is the audit history of the engine's incarnation whose gauges
/// `metrics` holds, `me` its participant, `lookahead` its
/// own optimistic lookahead. `C6-I3` needs `fault_model`, the configuration being
/// inside the fault tolerance: with more Byzantine signers a certificate for a far
/// view can be forged, and the voter tracks its round.
///
/// # Panics
///
/// Panics with the violated invariant's id first.
pub fn check<S: certificate::Attester, D: Digest>(
    metrics: &str,
    node: &Node,
    events: &[RecordedEvent<S, D>],
    me: Participant,
    term_length: TermLength,
    lookahead: ViewDelta,
    fault_model: bool,
) -> Measurement<D> {
    check_with_retention(
        metrics,
        node,
        events,
        me,
        term_length,
        lookahead,
        fault_model,
        VIEW_RETENTION,
    )
}

/// [`check`] for an engine configured with `view_retention`: `C6-I3` uses
/// [`check_retention_with`] with the [`anchors`] of `events`.
///
/// # Panics
///
/// Panics with the violated invariant's id first.
#[allow(clippy::too_many_arguments)]
pub fn check_with_retention<S: certificate::Attester, D: Digest>(
    metrics: &str,
    node: &Node,
    events: &[RecordedEvent<S, D>],
    me: Participant,
    term_length: TermLength,
    lookahead: ViewDelta,
    fault_model: bool,
    view_retention: ViewDelta,
) -> Measurement<D> {
    let current = View::new(gauge(metrics, CURRENT_VIEW, node));
    let tracked = gauge(metrics, TRACKED_VIEWS, node);
    reach::record(MEASURED);
    for _ in 0..counter_sum(metrics, TIMEOUTS, node, "reason=\"StallTimeout\"") {
        reach::record(STALL_TIMEOUT);
    }
    let admission = admission_bound(current, term_length, lookahead);
    let peer_votes = peer_votes(events, me);
    let second_finalization = second_finalization(events);
    let anchors = anchors(events);

    reach::record(ADMISSION_CHECKED);
    if let Err(violation) = check_admission(&peer_votes, admission) {
        panic!("{violation} ({node})");
    }
    reach::record(UNIQUENESS_CHECKED);
    if let Err(violation) = check_uniqueness(&peer_votes) {
        panic!("{violation} ({node})");
    }
    let retained = fault_model.then(|| {
        reach::record(RETENTION_CHECKED);
        check_retention_with(
            tracked,
            current,
            term_length,
            lookahead,
            second_finalization,
            &anchors,
            view_retention,
        )
        .unwrap_or_else(|violation| panic!("{violation} ({node})"))
    });

    Measurement {
        current,
        tracked,
        admission,
        second_finalization,
        retained,
        peer_votes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EPOCH, simplex_certificate_mock as cert_mock};
    use commonware_consensus::{
        simplex::types::{Finalization, Finalize, Notarization, Notarize, Proposal},
        types::{Epoch, Round},
    };
    use commonware_cryptography::{
        ed25519::PublicKey as Ed25519PublicKey, sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{NZU32, non_empty, test_rng};

    type MockScheme = cert_mock::Scheme<Ed25519PublicKey>;

    fn anchored(views: impl IntoIterator<Item = u64>) -> BTreeSet<View> {
        views
            .into_iter()
            .map(View::new)
            .chain(iter::once(View::zero()))
            .collect()
    }

    /// `C6-I3` for a voter with term length 5 and the default retention.
    fn check(
        tracked: u64,
        current: u64,
        second: u64,
        lookahead: u64,
        anchors: &BTreeSet<View>,
    ) -> Result<u64, String> {
        check_retention_with(
            tracked,
            View::new(current),
            TermLength::new(NZU32!(5)),
            ViewDelta::new(lookahead),
            View::new(second),
            anchors,
            VIEW_RETENTION,
        )
    }

    fn rejected(result: Result<u64, String>) -> bool {
        result.is_err_and(|violation| violation.starts_with("C6-I3"))
    }

    #[test]
    fn a_lagging_voter_keeps_the_rounds_its_certificates_open() {
        // The voter waits at view 4 (vote window up to 9) while its peers notarize
        // views 5 to 7; the notarization of view 7 opens rounds up to 10.
        let certified = anchored(1..=7);
        assert_eq!(check(10, 4, 2, 2, &certified), Ok(10));
        assert!(rejected(check(11, 4, 2, 2, &certified)));

        // Without that notarization no certificate opens round 10.
        let uncertified = anchored(1..=6);
        assert_eq!(check(9, 4, 2, 2, &uncertified), Ok(9));
        assert!(rejected(check(10, 4, 2, 2, &uncertified)));
    }

    #[test]
    fn a_far_certificate_adds_only_its_own_window() {
        // Views 1 to 9 and the window 27 to 30 of a notarization of view 27.
        let certified = anchored([1, 2, 3, 27]);
        assert_eq!(check(13, 4, 2, 2, &certified), Ok(13));
        assert!(rejected(check(14, 4, 2, 2, &certified)));
    }

    #[test]
    fn a_certificate_window_stops_at_the_term_start() {
        // Notarizations up to view 9 open rounds up to the term end 10, not 12.
        let certified = anchored(1..=9);
        assert_eq!(check(10, 4, 2, 2, &certified), Ok(10));
        assert!(rejected(check(11, 4, 2, 2, &certified)));

        // A notarization at the term end 30 opens only the leader round 31.
        let certified = anchored([1, 2, 3, 30]);
        assert_eq!(check(11, 4, 2, 2, &certified), Ok(11));
        assert!(rejected(check(12, 4, 2, 2, &certified)));
    }

    #[test]
    fn the_vote_window_reaches_one_view_into_an_issuance_window() {
        // Lookahead 4: the vote window of view 4 ends at 11, the second view of
        // its term. The notarization of view 10 gives round 11 a leader, so the
        // proposal for 11 stamps its successor 12.
        let certified = anchored([1, 2, 3, 10]);
        assert_eq!(check(12, 4, 2, 4, &certified), Ok(12));
        assert!(rejected(check(13, 4, 2, 4, &certified)));

        // With no anchor from view 7 to 11, nothing stamps view 12.
        let uncertified = anchored([1, 2, 3]);
        assert_eq!(check(11, 4, 2, 4, &uncertified), Ok(11));
        assert!(rejected(check(12, 4, 2, 4, &uncertified)));
    }

    #[test]
    fn the_successor_needs_a_leader_at_the_admission_bound() {
        // Lookahead 4: the notarization of view 7 reaches successor 12 but its
        // window ends at the term end 10, so nothing leads round 11 and the
        // proposal for 11 cannot stamp 12.
        let unled = anchored([1, 2, 3, 7]);
        assert_eq!(check(11, 4, 2, 4, &unled), Ok(11));
        assert!(rejected(check(12, 4, 2, 4, &unled)));

        // Lookahead 5: the vote window of view 4 ends at 12. The notarization of
        // view 10 leads the term start 11, the proposal for 11 stamps 12, and the
        // proposal for 12 stamps 13.
        let led = anchored([1, 2, 3, 10]);
        assert_eq!(check(13, 4, 2, 5, &led), Ok(13));
        assert!(rejected(check(14, 4, 2, 5, &led)));

        // The notarization of view 8 opens the issuance window of 13 but leads
        // neither 11 nor 12.
        let unled = anchored([1, 2, 3, 8]);
        assert_eq!(check(12, 4, 2, 5, &unled), Ok(12));
        assert!(rejected(check(13, 4, 2, 5, &unled)));
    }

    #[test]
    fn the_floor_still_bounds_a_voter_with_certificates() {
        // Second-highest finalization 38: the floor is 28, and the vote window of
        // view 40 ends at 44, above every certificate window. One more round is a
        // round kept below the floor.
        let certified = anchored(1..=39);
        assert_eq!(check(17, 40, 38, 2, &certified), Ok(17));
        assert!(rejected(check(18, 40, 38, 2, &certified)));
    }

    #[test]
    fn anchors_are_the_valid_notarizations_and_finalizations() {
        let schemes = cert_mock::fixture(&mut test_rng(), b"state-bounds-anchors", 4).schemes;
        let proposal = |view: u64| {
            Proposal::new(
                Round::new(Epoch::new(EPOCH), View::new(view)),
                View::new(view - 1),
                Sha256Digest::from([view as u8; 32]),
            )
        };
        let notarization = |view: u64| {
            let votes: Vec<_> = schemes[..3]
                .iter()
                .map(|scheme| {
                    Notarize::sign(scheme, proposal(view)).expect("mock signing succeeds")
                })
                .collect();
            Notarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential)
                .expect("three of four votes form a notarization")
        };
        let finalization = |view: u64| {
            let votes: Vec<_> = schemes[..3]
                .iter()
                .map(|scheme| {
                    Finalize::sign(scheme, proposal(view)).expect("mock signing succeeds")
                })
                .collect();
            Finalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential)
                .expect("three of four votes form a finalization")
        };
        let vote = Notarize::sign(&schemes[1], proposal(40)).expect("mock signing succeeds");
        let events: Vec<RecordedEvent<MockScheme, Sha256Digest>> = [
            (true, Activity::Notarization(notarization(7))),
            (true, Activity::Finalization(finalization(5))),
            (true, Activity::Notarize(vote)),
            (false, Activity::Notarization(notarization(30))),
            (false, Activity::Finalization(finalization(31))),
        ]
        .into_iter()
        .enumerate()
        .map(|(sequence, (valid, activity))| RecordedEvent {
            sequence: sequence as u64,
            generation: 0,
            event: Event::Activity { valid, activity },
        })
        .collect();
        assert_eq!(anchors(&events), anchored([5, 7]));
    }
}
