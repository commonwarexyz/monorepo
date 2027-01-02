use commonware_codec::{Encode, Read};
use commonware_consensus::{
    Handoff, Reporter as _,
    simplex::{
        elector::{Config as Elector, Elector as ElectorInstance, Mode as _},
        mocks::reporter::Reporter,
        scheme,
        scheme::Scheme,
        types::{Activity, Finalize, Notarize, Nullify, Proposal},
    },
    types::{Attributable, Epoch, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    Configuration, JournaledVotes, block_relay, bounds,
    durability::{ReportedArtifacts, check_reported_durable},
    reach,
    simplex::Simplex,
    simplex_audit::{
        AuditLog, AutomatonEvent, Completion, Event, RecordingReporter, VoterTraceKind, summaries,
    },
    types::{Finalization, Notarization, Nullification, ReplicaState},
};
use commonware_cryptography::{
    certificate::{self, Signers},
    sha256::Digest as Sha256Digest,
};
use commonware_utils::{Participant, ordered::Quorum};
use rand_core::CryptoRng;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, btree_map::Entry},
    hash::Hash,
    time::{Duration, SystemTime},
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ExactVoteScope {
    Own(u32),
    Peer,
}

type ExactVotes = BTreeMap<(ExactVoteScope, Round, Vec<u8>), BTreeSet<Proposal<Sha256Digest>>>;

/// The exact proposals of one vote kind by round, honest signer and scope.
type HonestProposals = BTreeMap<(Round, usize, ExactVoteScope), BTreeSet<Proposal<Sha256Digest>>>;

/// Safety-observation forms accepted by [`check`].
///
/// Extracted replica states and consensus mock Reporter slices run the basic
/// certificate-state invariants. RecordingReporter slices, supplied by the
/// dedicated audit targets, additionally run invariants requiring append-only
/// activity and automaton history.
pub trait SafetyObservations<P: Simplex> {
    fn check_safety(
        self,
        configuration: Configuration,
        term_length: TermLength,
        optimistic_views: ViewDelta,
    );
}

/// Checks Simplex safety using the provided observations.
///
/// This remains the single entrypoint: the concrete observation type determines
/// whether only the basic invariants or also the audit-history
/// invariants are observable. `configuration` gates the certificate-derived
/// invariants: each one encodes a safety argument that requires an honest
/// participant in the quorum intersection (see [`Configuration::can_finalize`]).
/// `optimistic_views` is the largest optimistic lookahead any honest engine
/// was started with; when nonzero under a multi-view term, the view-entry
/// invariants accept an intra-term notarization or notarize vote inside that
/// lookahead's issuance window. Nullify and finalize votes, and their
/// certificates, still need certified entry.
pub fn check<P: Simplex>(
    configuration: Configuration,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    observations: impl SafetyObservations<P>,
) {
    observations.check_safety(configuration, term_length, optimistic_views);
}

impl<P: Simplex> SafetyObservations<P> for Vec<ReplicaState> {
    fn check_safety(
        self,
        configuration: Configuration,
        term_length: TermLength,
        optimistic_views: ViewDelta,
    ) {
        check_basic_invariants::<P>(configuration, term_length, optimistic_views, self);
    }
}

impl<P, E, L> SafetyObservations<P> for &[Reporter<E, P::Scheme, L, Sha256Digest>]
where
    P: Simplex,
    E: CryptoRng,
    P::Scheme: Scheme<Sha256Digest>,
    L: Elector<P::Scheme>,
{
    fn check_safety(
        self,
        configuration: Configuration,
        term_length: TermLength,
        optimistic_views: ViewDelta,
    ) {
        check_basic_invariants::<P>(
            configuration,
            term_length,
            optimistic_views,
            extract(self, configuration.n as usize),
        );
    }
}

impl<P, E, L> SafetyObservations<P> for &[RecordingReporter<E, P::Scheme, L, Sha256Digest>]
where
    P: Simplex,
    E: CryptoRng + Send + Sync + 'static,
    P::Scheme: Scheme<Sha256Digest>,
    L: Elector<P::Scheme>,
{
    fn check_safety(
        self,
        configuration: Configuration,
        term_length: TermLength,
        optimistic_views: ViewDelta,
    ) {
        check_at_stops::<P, E, L>(configuration, term_length, optimistic_views, self, &[]);
    }
}

/// [`check`] over recording reporters that also judges, at earlier stop points,
/// the audit checks whose verdict a later event can reverse: that a node which
/// advanced past a timeout trigger nullified it, and that every certificate is
/// backed by its correct signers' application decisions. Each runs on the
/// prefix of every log recorded by the stop point, so it fails exactly as a
/// full check run at that stop point would. `stops[i]` lists the length of
/// reporter `i`'s audit log at each stop point, in order, and every reporter
/// lists the same stop points. The end of the logs is always a stop point.
pub fn check_at_stops<P, E, L>(
    configuration: Configuration,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    reporters: &[RecordingReporter<E, P::Scheme, L, Sha256Digest>],
    stops: &[Vec<usize>],
) where
    P: Simplex,
    E: CryptoRng + Send + Sync + 'static,
    P::Scheme: Scheme<Sha256Digest>,
    L: Elector<P::Scheme>,
{
    // The recording reporters carry the lookahead their engines ran.
    let audited = audited_lookahead(reporters);
    debug_assert_eq!(
        effective_lookahead(term_length, optimistic_views),
        audited,
        "supplied optimistic lookahead disagrees with the audited electors"
    );
    check_fuzz_invariants_at(term_length, reporters, stops);
    check_basic_invariants::<P>(
        configuration,
        term_length,
        audited,
        extract(summaries(reporters), configuration.n as usize),
    );
}

/// The history invariants of [`check`] over recording reporters alone, for a
/// driver that judges the certificate state from states it extracts itself.
/// `reporters` holds correct engines only. A log that records no application
/// result (see `AuditLog::records_application`) skips the checks that read
/// one as evidence and is judged by every other history check. `handoff` is the
/// run-wide handoff decision: such a log holds no handoff answer, so a vote it
/// records counts as a pipelined handoff vote only when the decision of its
/// node lets that node vote early (`block_relay::may_vote_early_for`).
pub fn check_history<E, S, L>(
    term_length: TermLength,
    handoff: Handoff<()>,
    reporters: &[RecordingReporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    check_fuzz_invariants_at_from(None, term_length, Some(handoff), reporters, &[]);
}

/// A finalization that a driver builds before the run and hands to every
/// honest engine as its `Floor::Finalized`: no engine of the run proposed,
/// verified, certified or voted for it, and no nullification of the views its
/// parent skips exists in the run. A floor that the run itself finalized (a
/// late joiner's) is not an anchor: its history is in the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorAnchor {
    /// The finalized proposal.
    pub proposal: Proposal<Sha256Digest>,
}

impl FloorAnchor {
    /// The anchor's view.
    pub fn view(&self) -> u64 {
        self.proposal.round.view().get()
    }

    /// Whether the proposal `(view, payload, parent)` is the anchor's.
    fn matches(&self, view: u64, payload: &Sha256Digest, parent: u64) -> bool {
        view == self.view()
            && *payload == self.proposal.payload
            && parent == self.proposal.parent.get()
    }
}

/// [`check`] over the recording reporters of a run whose honest engines all
/// started from the finalized floor `anchor` (see [`FloorAnchor`]); with `None`
/// it is [`check`] itself. The anchor is exempt from exactly three checks,
/// each for that one proposal only: the nullification coverage of its
/// parent's gap (finalization_ancestry), the notarization that backs a
/// finalization (finalization_requires_notarization, both forms), and the
/// certification that backs a finalization certificate
/// (finalization_certificate_quorum_certified). Every other finalization,
/// including a conflicting one at the anchor's view, is judged as in [`check`].
/// `stops` are stop points as in [`check_at_stops`] (none: `&[]`), such as a
/// restart, so the audit checks a later event can reverse also judge the log
/// prefix each one ends.
pub fn check_with_floor<P, E, L>(
    configuration: Configuration,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    reporters: &[RecordingReporter<E, P::Scheme, L, Sha256Digest>],
    stops: &[Vec<usize>],
    anchor: Option<&FloorAnchor>,
) where
    P: Simplex,
    E: CryptoRng + Send + Sync + 'static,
    P::Scheme: Scheme<Sha256Digest>,
    L: Elector<P::Scheme>,
{
    let audited = audited_lookahead(reporters);
    debug_assert_eq!(
        effective_lookahead(term_length, optimistic_views),
        audited,
        "supplied optimistic lookahead disagrees with the audited electors"
    );
    check_fuzz_invariants_at_from(anchor, term_length, None, reporters, stops);
    check_basic_invariants_from::<P>(
        anchor,
        configuration,
        term_length,
        audited,
        extract(summaries(reporters), configuration.n as usize),
    );
}

/// [`check_recorded_vote_invariants_with_observers`] for a run whose honest
/// engines all started from the finalized floor `anchor` (see
/// [`FloorAnchor`]); with `None` it is that check itself. The anchor's signers
/// signed it before the run, so its certificate carries no implicit finalize
/// votes of the run, and no certificate at its view needs entry evidence
/// (certificate progression starts there). Every vote and every other
/// certificate is judged as there.
#[allow(clippy::too_many_arguments)]
pub fn check_recorded_vote_invariants_with_floor<E, S, L>(
    byzantine: &HashSet<usize>,
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
    observers: &[Reporter<E, S, L, Sha256Digest>],
    anchor: Option<&FloorAnchor>,
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    #[cfg(test)]
    if planted(Plant::VoteWithoutEntry) {
        plant_vote_without_entry(recorders);
    }
    let mut reporters = summaries(recorders);
    reporters.extend(observers.iter().cloned());
    check_vote_invariants_with_byzantine_from(
        anchor,
        byzantine,
        elector,
        epoch,
        term_length,
        optimistic_views,
        handoff,
        &reporters,
    );
    check_correct_exact_proposals(recorders, byzantine);
    check_no_honest_accusations(recorders, byzantine, &HashSet::new());
}

/// The start of the failure message of an own vote at or below a floor
/// ([`check_floor_invariants`]).
pub const FLOOR_NO_BELOW_VOTE: &str = "FLOOR-NO-BELOW-VOTE violated";

/// The start of the failure message of an application request at or below a
/// floor ([`check_floor_invariants`]).
pub const FLOOR_NO_BELOW_CONTEXT: &str = "FLOOR-NO-BELOW-CONTEXT violated";

/// The start of the failure message of an application context whose parent
/// lies below a floor ([`check_floor_invariants`]).
pub const FLOOR_NO_BELOW_PARENT: &str = "FLOOR-NO-BELOW-PARENT violated";

/// The start of the failure message of a certificate that conflicts with a
/// floor ([`check_floor_invariants`]).
pub const FLOOR_NO_CONFLICTING_FLOOR: &str = "FLOOR-NO-CONFLICTING-FLOOR violated";

/// The start of the failure message of a journal that lost a floor
/// ([`check_floor_journal_persisted`]).
pub const FLOOR_JOURNAL_PERSISTED: &str = "FLOOR-JOURNAL-PERSISTED violated";

/// Invariants of engines started from a finalized floor, `floor` the floor's
/// finalized proposal at view `f`:
///
/// - FLOOR-NO-BELOW-VOTE: no log of `floored` (every incarnation of an engine
///   started from the floor) holds an own notarize, nullify or finalize vote
///   at a view at or below `f`.
/// - FLOOR-NO-BELOW-CONTEXT: no log of `floored` holds a prepare, propose,
///   verify or certify request for a round at or below `f`.
/// - FLOOR-NO-BELOW-PARENT: every prepare, propose and verify request in a log
///   of `floored` names a parent at or above `f`.
/// - FLOOR-NO-CONFLICTING-FLOOR: no reporter of `honest` (every honest
///   engine) retains a finalization at `f` other than `floor`; with
///   `cold_start` (every honest engine started from the floor) none retains a
///   notarization or nullification at or below `f`, nor a finalization below
///   `f`.
///
/// Only valid activities are judged.
///
/// Source: the engine configuration's `Floor` documentation: an engine started
/// from a finalized floor starts at the view after it, and a later start over
/// the same storage resumes from the highest floor or finalization recorded
/// there even when configured with a lower floor. Below its floor an engine
/// therefore never votes, and the floor is final, so its application is asked
/// about nothing at or below it and every chain it extends passes through it.
/// Under `cold_start` no honest participant ever signs at or below `f`, and a
/// valid certificate needs a quorum, more signers than the Byzantine
/// participants of a configuration that can finalize.
pub fn check_floor_invariants<E, S, L>(
    floor: &Proposal<Sha256Digest>,
    floored: &[RecordingReporter<E, S, L, Sha256Digest>],
    honest: &[RecordingReporter<E, S, L, Sha256Digest>],
    cold_start: bool,
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let f = floor.round.view();
    for reporter in floored {
        let audit = reporter.audit();
        let observer = audit.observer();
        let participants = &reporter.inner().participants;
        let me = participants
            .index(observer)
            .expect("fuzz reporter observer must be a participant");
        let observer_bytes = observer.as_ref().to_vec();
        for recorded in audit.events() {
            let generation = recorded.generation;
            match &recorded.event {
                Event::Activity {
                    valid: true,
                    activity,
                } => {
                    let (kind, view) = match activity {
                        Activity::Notarize(vote) if vote.signer() == me => {
                            ("notarize", vote.proposal.round.view())
                        }
                        Activity::Nullify(vote) if vote.signer() == me => {
                            ("nullify", vote.round.view())
                        }
                        Activity::Finalize(vote) if vote.signer() == me => {
                            ("finalize", vote.proposal.round.view())
                        }
                        _ => continue,
                    };
                    assert!(
                        view > f,
                        "{FLOOR_NO_BELOW_VOTE}: observer {observer_bytes:?} (generation {generation}) cast an own {kind} vote in view {view} at or below its floor {f}"
                    );
                }
                Event::Activity { valid: false, .. } => {}
                Event::VoterTrace { .. } => {}
                Event::Automaton(event) => {
                    let (kind, round, parent) = match event {
                        AutomatonEvent::PrepareRequested { context } => {
                            ("prepare", context.round, Some(context.parent.0))
                        }
                        AutomatonEvent::ProposeRequested { context } => {
                            ("propose", context.round, Some(context.parent.0))
                        }
                        AutomatonEvent::VerifyRequested { context, .. } => {
                            ("verify", context.round, Some(context.parent.0))
                        }
                        AutomatonEvent::CertifyRequested { round, .. } => ("certify", *round, None),
                        _ => continue,
                    };
                    assert!(
                        round.view() > f,
                        "{FLOOR_NO_BELOW_CONTEXT}: observer {observer_bytes:?} (generation {generation}) requested {kind} in round {round:?} at or below its floor {f}"
                    );
                    if let Some(parent) = parent {
                        assert!(
                            parent >= f,
                            "{FLOOR_NO_BELOW_PARENT}: observer {observer_bytes:?} (generation {generation}) requested {kind} in round {round:?} on parent view {parent} below its floor {f}"
                        );
                    }
                }
            }
        }
    }

    for (index, reporter) in honest.iter().enumerate() {
        let inner = reporter.inner();
        let finalizations: BTreeMap<View, Proposal<Sha256Digest>> = inner
            .finalizations
            .lock()
            .iter()
            .map(|(view, (finalization, _))| (*view, finalization.proposal.clone()))
            .collect();
        for (view, proposal) in finalizations.range(..=f) {
            if *view == f {
                assert!(
                    proposal == floor,
                    "{FLOOR_NO_CONFLICTING_FLOOR}: reporter {index} retains finalization {proposal:?} at the floor view {f}, not the floor {floor:?}"
                );
            } else if cold_start {
                panic!(
                    "{FLOOR_NO_CONFLICTING_FLOOR}: reporter {index} retains finalization {proposal:?} below the floor view {f}"
                );
            }
        }
        if !cold_start {
            continue;
        }
        if let Some((view, notarization)) = inner
            .notarizations
            .lock()
            .iter()
            .filter(|(view, _)| **view <= f)
            .min_by_key(|(view, _)| **view)
        {
            panic!(
                "{FLOOR_NO_CONFLICTING_FLOOR}: reporter {index} retains notarization {:?} in view {view} at or below the floor view {f}",
                notarization.proposal
            );
        }
        if let Some(view) = inner
            .nullifications
            .lock()
            .keys()
            .filter(|view| **view <= f)
            .min()
        {
            panic!(
                "{FLOOR_NO_CONFLICTING_FLOOR}: reporter {index} retains a nullification in view {view} at or below the floor view {f}"
            );
        }
    }
}

/// Invariant: floor_journal_persisted
/// The voter journal of validator `me`, read after a crash of an engine that
/// started from a finalized floor at view `floor`, holds a finalization at or
/// above `floor`, so a later start over it with a lower floor resumes from
/// there. Panics with `FLOOR-JOURNAL-PERSISTED violated: ...` otherwise.
///
/// Source: the voter journals its floor finalization at startup unless the
/// journal already holds one at or above it (the engine configuration's
/// `Floor` documentation).
pub fn check_floor_journal_persisted<N: std::fmt::Debug>(
    me: &N,
    floor: View,
    journaled: &JournaledVotes,
) {
    assert!(
        journaled.max_finalized.is_some_and(|view| view >= floor),
        "{FLOOR_JOURNAL_PERSISTED}: validator {me:?} started from floor {floor} but its journal's highest finalization is {:?}",
        journaled.max_finalized
    );
}

// Intentionally restates View::covers with independent integer arithmetic:
// the fuzz oracle must not delegate to the production term predicates
// (same_term, term_start) or a bug in them could hide from the fuzzer.
// View 0 (genesis) is its own term; for views >= 1, term boundaries are
// [1, term_length], [term_length + 1, 2 * term_length], ...
fn nullification_conflicts(
    nullified_view: u64,
    finalized_view: u64,
    term_length: TermLength,
) -> bool {
    if nullified_view > finalized_view {
        return false;
    }
    if nullified_view == 0 {
        return finalized_view == 0;
    }
    let term_length = term_length.get();
    (nullified_view - 1) / term_length == (finalized_view - 1) / term_length
}

// Keep the fuzz oracle independent of the production term predicates. Genesis
// is term 0; view 1 begins term 1.
fn term_of(view: u64, term_length: TermLength) -> u64 {
    match view {
        0 => 0,
        view => 1 + (view - 1) / term_length.get(),
    }
}

// A term starts at genesis or immediately after a complete term.
fn is_term_start(view: u64, term_length: TermLength) -> bool {
    view == 0 || (view - 1).is_multiple_of(term_length.get())
}

// First view of the term containing `view`, with the same independent
// integer arithmetic as `nullification_conflicts`. Genesis (view 0) is its
// own term.
fn term_start(view: u64, term_length: TermLength) -> u64 {
    if view == 0 {
        return 0;
    }
    let term_length = term_length.get();
    ((view - 1) / term_length) * term_length + 1
}

fn rejection_is_effective(
    key: (Round, Sha256Digest),
    failed_generation: u32,
    generation: u32,
    effective: &BTreeSet<(Round, Sha256Digest, u32)>,
    requests: &BTreeMap<(Round, Sha256Digest), BTreeSet<u32>>,
) -> bool {
    if failed_generation == generation {
        return effective.contains(&(key.0, key.1, generation));
    }
    !requests.get(&key).is_some_and(|requests| {
        requests
            .iter()
            .any(|&requested| requested > failed_generation)
    })
}

fn rejected_round_covers(rejected: Round, candidate: Round, term_length: TermLength) -> bool {
    rejected.epoch() == candidate.epoch()
        && candidate.view() >= rejected.view()
        && term_of(candidate.view().get(), term_length)
            == term_of(rejected.view().get(), term_length)
}

fn finalized_past_rejection(rejected: Round, finalized: &BTreeSet<Round>) -> bool {
    finalized
        .iter()
        .any(|round| round.epoch() == rejected.epoch() && round.view() >= rejected.view())
}

// First view of the term after the one containing `view`: the view a
// nullification of `view` advances entry to. The term after genesis starts
// at view 1.
fn next_term_start(view: u64, term_length: TermLength) -> u64 {
    if view == 0 {
        return 1;
    }
    let term_length = term_length.get();
    ((view - 1) / term_length + 1) * term_length + 1
}

// Whether a nullification at `nullified` covers `view`: one nullification
// covers its own view through the end of its term, so a single certificate
// legalizes skipping the whole term tail.
fn nullification_covers(nullified: u64, view: u64, term_length: TermLength) -> bool {
    nullified != 0 && nullified <= view && {
        let term_length = term_length.get();
        (nullified - 1) / term_length == (view - 1) / term_length
    }
}

// Whether some nullification in `nullified` advances entry directly to
// `view`: a nullification of `u` advances to `next_term_start(u)`, so the
// candidates lie in the immediately preceding term.
fn entered_via_nullification(
    view: u64,
    nullified: &BTreeSet<u64>,
    term_length: TermLength,
) -> bool {
    nullified
        .range(view.saturating_sub(term_length.get())..view)
        .any(|&nullified| next_term_start(nullified, term_length) == view)
}

// Round-keyed variant of `entered_via_nullification` for the append-only
// audit history (single-epoch: candidates share the entry view's epoch).
fn entered_round_via_nullification(
    view: u64,
    epoch: Epoch,
    observed: &BTreeSet<Round>,
    term_length: TermLength,
) -> bool {
    observed
        .range(
            Round::new(epoch, View::new(view.saturating_sub(term_length.get())))
                ..Round::new(epoch, View::new(view)),
        )
        .any(|nullified| next_term_start(nullified.view().get(), term_length) == view)
}

// Keeps the first stop point at which `key` was seen.
fn first_step<K: Ord>(steps: &mut BTreeMap<K, usize>, key: K, step: usize) {
    steps
        .entry(key)
        .and_modify(|first| *first = (*first).min(step))
        .or_insert(step);
}

/// Invariant: timeout_triggers_make_progress
/// A dropped proposal, rejected verification, or rejected certification arms a
/// timeout for its view. Once same-incarnation evidence proves the node
/// advanced, it must have emitted its own nullify vote unless a certificate
/// moved it out of the view. A trigger in the run's final active view remains a
/// legal prefix; bounded liveness checks detect a node that stays silent there.
/// A restart terminates the prior incarnation, so only triggers from the latest
/// `generation` of the judged log prefix remain actionable.
///
/// Every map is keyed by generation. `exits` holds the observed nullifications,
/// observed finalizations and successful certifications that move a node out of
/// a view. A later exit can exempt an earlier trigger, so the verdict holds
/// only for the prefix judged.
fn check_timeout_triggers(
    observer_bytes: &[u8],
    generation: u32,
    term_length: TermLength,
    timeout_triggers: &BTreeMap<u32, BTreeMap<Round, BTreeSet<&'static str>>>,
    own_nullified: &BTreeMap<u32, BTreeSet<Round>>,
    exits: [&BTreeMap<u32, BTreeSet<Round>>; 3],
    own_votes: &BTreeMap<u32, BTreeSet<Round>>,
) {
    let Some(triggers) = timeout_triggers.get(&generation) else {
        return;
    };
    let empty = BTreeSet::new();
    let [nullifications, finalizations, certifications] =
        exits.map(|exit| exit.get(&generation).unwrap_or(&empty));
    let own_nullified = own_nullified.get(&generation).unwrap_or(&empty);
    let own_votes = own_votes.get(&generation).unwrap_or(&empty);
    for (round, reasons) in triggers {
        let exempted = timeout_trigger_exempted(
            *round,
            term_length,
            nullifications,
            finalizations,
            certifications,
        );
        let advanced = own_votes.iter().any(|voted| voted > round);
        if !advanced {
            continue;
        }
        assert!(
            own_nullified.contains(round) || exempted,
            "Invariant violation: advanced past timeout trigger without nullify: observer {observer_bytes:?}, generation {generation}, round {round:?}, triggers {reasons:?}"
        );
    }
}

fn timeout_trigger_exempted(
    round: Round,
    term_length: TermLength,
    observed_nullifications: &BTreeSet<Round>,
    observed_finalizations: &BTreeSet<Round>,
    successful_certifications: &BTreeSet<Round>,
) -> bool {
    observed_nullifications.iter().any(|nullified| {
        nullified.epoch() == round.epoch()
            && next_term_start(nullified.view().get(), term_length) > round.view().get()
    }) || observed_finalizations
        .iter()
        .any(|finalized| finalized >= &round)
        || successful_certifications
            .iter()
            .any(|certified| certified >= &round)
}

// Lookahead the engines actually run: single-view terms have no optimistic
// window (`Terms::rotating`), whatever lookahead they were configured with.
pub(crate) fn effective_lookahead(
    term_length: TermLength,
    optimistic_views: ViewDelta,
) -> ViewDelta {
    if term_length.get() == 1 {
        ViewDelta::zero()
    } else {
        optimistic_views
    }
}

// Lowest view whose direct notarization (an observed notarization or
// finalization certificate) can anchor a notarize vote at `view` cast before
// its parent certifies, or `None` when `view` is never voted that way: the
// lookahead is zero, or `view` starts a term, which needs certified ancestry
// (or a pipelined handoff vote). The vote may run at most `optimistic_views`
// views above the anchor's child, so `view - anchor <= optimistic_views + 1`.
// The window is not clamped to the term start: an anchor in the previous term
// counts. Genesis is an anchor, so a floor of 0 always holds. Restates the
// voter's issuance window (`Optimistic Validation` in the simplex docs) with
// the independent integer arithmetic of the term helpers above. Callers pass
// an effective lookahead. Nullify and finalize votes are never optimistic.
fn optimistic_issuance_floor(
    view: u64,
    term_length: TermLength,
    optimistic_views: ViewDelta,
) -> Option<u64> {
    if optimistic_views.is_zero() || is_term_start(view, term_length) {
        return None;
    }
    Some(
        view.saturating_sub(optimistic_views.get())
            .saturating_sub(1),
    )
}

/// Largest optimistic lookahead any audited engine was started with: each
/// recording reporter carries a built copy of its engine's elector.
fn audited_lookahead<E, S, L>(reporters: &[RecordingReporter<E, S, L, Sha256Digest>]) -> ViewDelta
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    reporters
        .iter()
        .map(|reporter| reporter.elector().terms().optimistic_views())
        .max()
        .unwrap_or(ViewDelta::zero())
}

fn check_basic_invariants<P: Simplex>(
    configuration: Configuration,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    replicas: Vec<ReplicaState>,
) {
    check_basic_invariants_from::<P>(None, configuration, term_length, optimistic_views, replicas);
}

/// [`check_basic_invariants`] for a run whose honest engines all started from
/// the finalized floor `anchor` (see [`FloorAnchor`]), or from genesis when it
/// is `None`.
fn check_basic_invariants_from<P: Simplex>(
    anchor: Option<&FloorAnchor>,
    configuration: Configuration,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    replicas: Vec<ReplicaState>,
) {
    let anchored = |view: u64, payload: &Sha256Digest, parent: u64| {
        anchor.is_some_and(|anchor| anchor.matches(view, payload, parent))
    };
    let optimistic_views = effective_lookahead(term_length, optimistic_views);
    let threshold = bounds::quorum(configuration.n) as usize;

    // Invariant: agreement
    // All replicas that finalized a given view must have the same digest for
    // that view. The parent is only compared when an honest quorum exists
    // (can_finalize): a Byzantine quorum can jointly mint a certificate with
    // a mutated parent view alongside the honest one, which would trip the
    // parent comparison without a real safety violation.
    let all_views: HashSet<u64> = replicas
        .iter()
        .flat_map(|(_, _, finalizations)| finalizations.keys().cloned())
        .collect();
    for view in all_views {
        let finalizations_for_view: Vec<(usize, (Sha256Digest, u64))> = replicas
            .iter()
            .enumerate()
            .filter_map(|(idx, (_, _, finalizations))| {
                finalizations
                    .get(&view)
                    .map(|d| (idx, (d.payload, d.parent)))
            })
            .collect();

        if let Some((first_idx, (first_payload, first_parent))) = finalizations_for_view.first() {
            for (idx, (payload, parent)) in &finalizations_for_view[1..] {
                assert_eq!(
                    payload, first_payload,
                    "Invariant violation: finalized digest mismatch in view {view}: replica {idx} has ({payload:?}, {parent}) but replica {first_idx} has ({first_payload:?}, {first_parent})",
                );
                if configuration.can_finalize() {
                    assert_eq!(
                        parent, first_parent,
                        "Invariant violation: finalized parent mismatch in view {view}: replica {idx} has ({payload:?}, {parent}) but replica {first_idx} has ({first_payload:?}, {first_parent})",
                    );
                }
            }
        }
    }

    // Invariant: finalization_ancestry
    // A finalized view's parent must be an earlier view, and no view may
    // finalize strictly between a parent and its child (such a block would be
    // forked around). A parent may also only skip views the protocol allows to
    // be skipped. Gated on `can_finalize` for the reason given above.
    if configuration.can_finalize() {
        let finalized_parents: BTreeMap<u64, u64> = replicas
            .iter()
            .flat_map(|(_, _, finalizations)| {
                finalizations.iter().map(|(&view, d)| (view, d.parent))
            })
            .collect();
        // The view of the floor anchor, when some replica finalized exactly it
        // (agreement above makes every finalization at that view the same).
        let anchor_view = anchor.map(FloorAnchor::view).filter(|&view| {
            replicas.iter().any(|(_, _, finalizations)| {
                finalizations
                    .get(&view)
                    .is_some_and(|d| anchored(view, &d.payload, d.parent))
            })
        });
        // Views any replica nullified. Taking the union across replicas is
        // deliberately permissive: a skip is accepted when the nullification
        // that justifies it was observed anywhere, not necessarily by the
        // replica that finalized. That can only weaken the check below.
        let nullified_views: BTreeSet<u64> = replicas
            .iter()
            .flat_map(|(_, nullifications, _)| nullifications.keys().copied())
            .collect();

        // In ascending view order, each parent must be strictly below its
        // child and at or above the previous finalized view (otherwise that
        // predecessor was forked around).
        let mut previous: Option<u64> = None;
        for (&view, &parent) in &finalized_parents {
            assert!(
                parent < view,
                "Invariant violation: view {view} finalized with parent {parent} not strictly below it",
            );
            if let Some(previous) = previous {
                assert!(
                    parent >= previous,
                    "Invariant violation: view {previous} finalized strictly between parent {parent} and finalized child {view}",
                );
            }
            previous = Some(view);

            // Only a term start may skip views, and then only over terms the
            // network agreed to abandon.
            if !is_term_start(view, term_length) {
                assert_eq!(
                    parent + 1,
                    view,
                    "Invariant violation: intra-term view {view} finalized with non-immediate parent {parent}",
                );
                continue;
            }
            // The floor anchor's gap lies below every honest engine's start,
            // so the run holds no nullification for it.
            if anchor_view == Some(view) {
                continue;
            }
            // A nullification abandons its own view and the rest of that
            // view's term, so each term touched by the gap needs a
            // nullification at or below its first skipped view.
            let mut cursor = parent + 1;
            while cursor < view {
                let term = term_of(cursor, term_length);
                let covered = nullified_views
                    .range(..=cursor)
                    .next_back()
                    .is_some_and(|&nullified| term_of(nullified, term_length) == term);
                assert!(
                    covered,
                    "Invariant violation: view {view} finalized over view {cursor} (parent {parent}) with no nullification",
                );
                cursor = term * term_length.get() + 1;
            }
        }
    }

    // The remaining certificate-derived invariants are likewise gated on
    // `can_finalize`: each one encodes a safety argument that requires an
    // honest participant in the quorum intersection.
    if configuration.can_finalize() {
        // Invariant: no_nullification_in_finalized_view
        // If any replica finalized view v, no replica may have a nullification
        // that covers v (a nullification covers the rest of its term).
        let finalized_views: HashMap<u64, (Sha256Digest, u64)> = replicas
            .iter()
            .flat_map(|(_, _, finalizations)| {
                finalizations
                    .iter()
                    .map(|(&view, d)| (view, (d.payload, d.parent)))
            })
            .collect();
        let nullified: HashSet<u64> = replicas
            .iter()
            .flat_map(|(_, nulls, _)| nulls.keys().cloned())
            .collect();
        for finalized_view in finalized_views.keys() {
            for nullified_view in &nullified {
                assert!(
                    !nullification_conflicts(*nullified_view, *finalized_view, term_length),
                    "Invariant violation: view {nullified_view} is nullified but view {finalized_view} is finalized in the same term",
                );
            }
        }

        // Invariant: no_conflicting_notarization_in_finalized_view
        // If any replica finalized view v for a proposal, no replica may have a
        // notarization for a different proposal. Certificates sign the parent
        // alongside the payload, so a differing parent is a different proposal.
        for (idx, (notarizations, _, _)) in replicas.iter().enumerate() {
            for (&view, data) in notarizations.iter() {
                if let Some(&(finalized_payload, finalized_parent)) = finalized_views.get(&view) {
                    assert_eq!(
                        (finalized_payload, finalized_parent),
                        (data.payload, data.parent),
                        "Invariant violation: replica {idx} notarized view {view} with ({:?}, {}) but finalized with ({finalized_payload:?}, {finalized_parent})",
                        data.payload,
                        data.parent
                    );
                }
            }
        }

        // Invariant: no_conflicting_quorum_notarizations
        // In any view, there cannot be quorum notarizations for multiple proposals.
        let mut per_view: HashMap<u64, HashSet<(Sha256Digest, u64)>> = HashMap::new();
        for (notarizations, _, _) in replicas.iter() {
            for (v, d) in notarizations {
                let is_quorum = d.signature_count.is_none_or(|c| c >= threshold);
                if is_quorum {
                    per_view
                        .entry(*v)
                        .or_default()
                        .insert((d.payload, d.parent));
                }
            }
        }
        for (v, proposals) in per_view {
            assert!(
                proposals.len() <= 1,
                "Invariant violation: conflicting quorum notarizations in view {v}: {proposals:?}"
            );
        }

        // Invariant: finalization_requires_notarization
        // Any finalization must be backed by some notarization for the same
        // (view, payload, parent).
        let notarized: HashSet<(u64, Sha256Digest, u64)> = replicas
            .iter()
            .flat_map(|(notarizations, _, _)| {
                notarizations.iter().map(|(&v, d)| (v, d.payload, d.parent))
            })
            .collect();
        for (_, _, finalizations) in replicas.iter() {
            for (&v, d) in finalizations.iter() {
                assert!(
                    notarized.contains(&(v, d.payload, d.parent))
                        || anchored(v, &d.payload, d.parent),
                    "Invariant violation: finalization without notarization: view {v}, payload={:?}, parent={}",
                    d.payload,
                    d.parent
                );
            }
        }

        // Invariant: no_nullification_and_finalization_in_the_same_view
        for (_, nullifications, finalizations) in replicas.iter() {
            for view in nullifications.keys() {
                assert!(
                    !finalizations.contains_key(view),
                    "Invariant violation: view {view} has both nullification and finalization",
                );
            }
        }
    }

    // Invariant: certificates_are_valid
    // Certificates have the correct number of signatures. Signature validity
    // does not depend on the fault count, so this is never gated.
    for (notarizations, nullifications, finalizations) in replicas.iter() {
        for (view, data) in nullifications.iter() {
            if <P::Scheme as certificate::Attester>::is_attributable() {
                let count = data
                    .signature_count
                    .expect("Attributable scheme must have signature count");
                assert!(
                    count >= threshold,
                    "Invariant violation: nullification in view {view} has {count} < {threshold} signatures"
                );
            } else {
                assert!(
                    data.signature_count.is_none(),
                    "Invariant violation: non-attributable scheme should not expose signature count"
                );
            }
        }

        for (view, data) in notarizations.iter() {
            if <P::Scheme as certificate::Attester>::is_attributable() {
                let count = data
                    .signature_count
                    .expect("Attributable scheme must have signature count");
                assert!(
                    count >= threshold,
                    "Invariant violation: notarization in view {view} has {count} < {threshold} signatures"
                );
            } else {
                assert!(
                    data.signature_count.is_none(),
                    "Invariant violation: non-attributable scheme should not expose signature count"
                );
            }
        }

        for (view, data) in finalizations.iter() {
            if <P::Scheme as certificate::Attester>::is_attributable() {
                let count = data
                    .signature_count
                    .expect("Attributable scheme must have signature count");
                assert!(
                    count >= threshold,
                    "Invariant violation: finalization in view {view} has {count} < {threshold} signatures"
                );
            } else {
                assert!(
                    data.signature_count.is_none(),
                    "Invariant violation: non-attributable scheme should not expose signature count"
                );
            }
        }
    }

    // The structural invariants below are certificate-derived too, so they are
    // gated like the block above.
    if !configuration.can_finalize() {
        return;
    }

    // Invariants:
    // - no_conflicting_quorum_notarizations (structural form)
    // - no_conflicting_quorum_finalizations
    //
    // Across all reported certificates, at most one (parent, payload) may be
    // notarized in a view, and at most one (parent, payload) may be finalized in
    // a view. Replicas without a certificate observation for that view impose no
    // requirement.
    type Identity = (u64, Sha256Digest);
    let mut notarized_by_view: BTreeMap<u64, (usize, Identity)> = BTreeMap::new();
    let mut nullified_by_view: BTreeMap<u64, usize> = BTreeMap::new();
    let mut finalized_by_view: BTreeMap<u64, (usize, Identity)> = BTreeMap::new();
    for (idx, (notarizations, nullifications, finalizations)) in replicas.iter().enumerate() {
        for (&view, d) in notarizations.iter() {
            let proposal = (d.parent, d.payload);
            match notarized_by_view.entry(view) {
                Entry::Vacant(entry) => {
                    entry.insert((idx, proposal));
                }
                Entry::Occupied(entry) => {
                    let &(first_idx, first_proposal) = entry.get();
                    assert_eq!(
                        proposal, first_proposal,
                        "Invariant violation: conflicting quorum notarizations in view {view}: replica {idx} has {proposal:?} but replica {first_idx} has {first_proposal:?}",
                    );
                }
            }
        }
        for &view in nullifications.keys() {
            nullified_by_view.entry(view).or_insert(idx);
        }
        for (&view, d) in finalizations.iter() {
            let proposal = (d.parent, d.payload);
            match finalized_by_view.entry(view) {
                Entry::Vacant(entry) => {
                    entry.insert((idx, proposal));
                }
                Entry::Occupied(entry) => {
                    let &(first_idx, first_proposal) = entry.get();
                    assert_eq!(
                        proposal, first_proposal,
                        "Invariant violation: finalized proposal mismatch in view {view}: replica {idx} has {proposal:?} but replica {first_idx} has {first_proposal:?}",
                    );
                }
            }
        }
    }

    // Invariant: no_nullification_at_genesis
    // Genesis (view 0) is implicitly finalized and voting begins at view 1, so
    // no nullification certificate can exist for it (a quorum would require
    // correct signers to have voted nullify(0)). Notarizations and
    // finalizations at view 0 are already rejected by the parent < view and
    // finalization-requires-notarization checks.
    if let Some(&idx) = nullified_by_view.get(&0) {
        panic!(
            "Invariant violation: replica {idx} has nullification certificate at genesis view 0"
        );
    }

    // Invariant: finalization_requires_notarization
    // Any finalization must be backed by a notarization with the same
    // (parent, payload); combined with per-view uniqueness above this also
    // forbids any notarization conflicting with a finalized proposal.
    for (&view, &(idx, proposal)) in finalized_by_view.iter() {
        let notarized_proposal = notarized_by_view.get(&view).map(|&(_, p)| p);
        assert!(
            notarized_proposal == Some(proposal) || anchored(view, &proposal.1, proposal.0),
            "Invariant violation: finalization without notarization in view {view}: replica {idx} finalized {proposal:?} but notarized is {notarized_proposal:?}"
        );
    }

    // Invariant: chain_consistency
    // A notarization at view v with parent p must reference genesis or a view
    // with a recorded notarization/finalization certificate, and every view in
    // (p, v) must be covered by a recorded nullification: one nullification
    // covers its own view through the end of its term, so the covering
    // certificate for a skipped view may sit at any earlier view of the same
    // term, including at the notarized parent itself. Skipping a finalized
    // view is caught without a dedicated scan: the skipped view needs a
    // covering nullification, which finalized/nullified disjointness forbids.
    // This checks only the global extracted certificate graph; it does not
    // reconstruct unreported history or prove local possession or event ordering.
    // Only notarized links are walked: finalization_requires_notarization has
    // already forced every finalized view onto an identical notarized link.
    //
    // Under a nonzero optimistic lookahead a mid-term view's correct signers
    // may vote before its parent certifies, so the certified-parent rule
    // becomes the issuance-window rule there: some view in
    // [optimistic_issuance_floor, v) holds a notarization or finalization, or
    // the floor is genesis. The correct signer that `can_finalize` puts in
    // every notarization had such an anchor: inside the window its vote needed
    // one, and outside it the vote needed a certified parent, which is an
    // anchor too. This is a necessary condition on the aggregate graph only;
    // the audit form in `check_fuzz_invariants` checks each node's ordered
    // local evidence. Term starts are never voted optimistically and keep the
    // certified-parent rule, as does a view that is also finalized or
    // nullified: the correct signer in such a certificate held the preceding
    // view certified or finalized, because a mid-term finalize vote is gated
    // on it and a nullify vote is cast only in the current view, which a
    // mid-term view becomes only that way.
    //
    // Invariant: intra_term_proposals_never_skip
    // Entry into a mid-term view is only sequential (a nullification advances
    // directly to the next term start), so a proposal at a view other than its
    // term start must extend exactly the preceding view, regardless of
    // nullification coverage.
    for &view in nullified_by_view.keys() {
        if !is_term_start(view, term_length) {
            reach::record(NULLIFIED_INSIDE_TERM);
        }
    }
    let certified =
        |view: u64| notarized_by_view.contains_key(&view) || finalized_by_view.contains_key(&view);
    for (&view, &(idx, (parent, _))) in notarized_by_view.iter() {
        assert!(
            parent < view,
            "Invariant violation: replica {idx} has notarization in view {view} with parent {parent}"
        );
        let floor = optimistic_issuance_floor(view, term_length, optimistic_views).filter(|_| {
            !finalized_by_view.contains_key(&view) && !nullified_by_view.contains_key(&view)
        });
        match floor {
            None => assert!(
                parent == 0 || certified(parent),
                "Invariant violation: replica {idx} has notarization in view {view} with uncertified parent {parent}"
            ),
            Some(floor) => assert!(
                floor == 0
                    || notarized_by_view.range(floor..view).next().is_some()
                    || finalized_by_view.range(floor..view).next().is_some(),
                "Invariant violation: replica {idx} has optimistic notarization in view {view} (parent {parent}) without a direct certificate anchor in {floor}..{view} (optimistic lookahead {optimistic_views})"
            ),
        }
        assert!(
            term_start(view, term_length) == view || parent + 1 == view,
            "Invariant violation: replica {idx} has mid-term notarization in view {view} with parent {parent} (term start {})",
            term_start(view, term_length)
        );
        for skipped in parent + 1..view {
            assert!(
                nullified_by_view
                    .keys()
                    .any(|&nullified| nullification_covers(nullified, skipped, term_length)),
                "Invariant violation: replica {idx} has notarization in view {view} with parent {parent} but view {skipped} has no covering nullification"
            );
        }
    }
}

/// Checks the invariants that require per-signer information over a driver's
/// recorders: the vote and fault-evidence invariants over their summaries, then
/// exact_proposal_non_equivocation over their histories. `faults` is the number
/// of Byzantine nodes by participant index (`0..faults`); only correct nodes
/// (`faults..n`) are checked for equivocation. See
/// [`check_recorded_vote_invariants_with_byzantine`] for the other arguments.
pub fn check_recorded_vote_invariants<E, S, L>(
    faults: usize,
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    #[cfg(test)]
    if planted(Plant::VoteWithoutEntry) {
        plant_vote_without_entry(recorders);
    }
    check_vote_invariants(
        faults,
        elector,
        epoch,
        term_length,
        optimistic_views,
        handoff,
        &summaries(recorders),
    );
    check_correct_exact_proposals(recorders, &(0..faults).collect());
    check_no_honest_accusations(recorders, &(0..faults).collect(), &HashSet::new());
}

/// [`check_recorded_vote_invariants`] with an explicit set of Byzantine
/// participant indices instead of the positional `0..faults` prefix. Every
/// recorder is an observer, a Byzantine engine's included.
///
/// `elector` must be the same configured instance the harness hands to engines
/// and reporters (the twins wrapper for Twins runs). `optimistic_views` is the
/// largest optimistic lookahead any honest engine in the run was started with.
/// `handoff` is the decision every honest application returns for a term-start
/// proposal whose parent is not yet certified.
pub fn check_recorded_vote_invariants_with_byzantine<E, S, L>(
    byzantine: &HashSet<usize>,
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    check_recorded_vote_invariants_with_observers(
        byzantine,
        elector,
        epoch,
        term_length,
        optimistic_views,
        handoff,
        recorders,
        &[],
    );
}

/// [`check_recorded_vote_invariants_with_byzantine`] with additional summary
/// `observers` whose engines have no recording reporter.
///
/// The observers join the per-signer vote invariants only. Their engines'
/// application events stay out of the exact-proposal audit, so an engine whose
/// application deliberately disagrees with the correct ones (the audit
/// rejection campaign's faulty slot) still contributes the votes and
/// certificates it observed, including its own.
#[allow(clippy::too_many_arguments)]
pub fn check_recorded_vote_invariants_with_observers<E, S, L>(
    byzantine: &HashSet<usize>,
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
    observers: &[Reporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    #[cfg(test)]
    if planted(Plant::VoteWithoutEntry) {
        plant_vote_without_entry(recorders);
    }
    let mut reporters = summaries(recorders);
    reporters.extend(observers.iter().cloned());
    check_vote_invariants_with_byzantine(
        byzantine,
        elector,
        epoch,
        term_length,
        optimistic_views,
        handoff,
        &reporters,
    );
    check_correct_exact_proposals(recorders, byzantine);
    check_no_honest_accusations(recorders, byzantine, &HashSet::new());
}

/// [`check_recorded_vote_invariants_with_byzantine`] for a run whose harness may
/// corrupt the packets of the participants in `corrupted` (a corrupt packet
/// fault): an unverifiable fault report naming one of them is not judged (see
/// [`check_no_honest_accusations`]); everything else is judged as there.
#[allow(clippy::too_many_arguments)]
pub fn check_recorded_vote_invariants_with_corrupted<E, S, L>(
    byzantine: &HashSet<usize>,
    corrupted: &HashSet<usize>,
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    #[cfg(test)]
    if planted(Plant::VoteWithoutEntry) {
        plant_vote_without_entry(recorders);
    }
    check_vote_invariants_with_byzantine(
        byzantine,
        elector,
        epoch,
        term_length,
        optimistic_views,
        handoff,
        &summaries(recorders),
    );
    check_correct_exact_proposals(recorders, byzantine);
    check_no_honest_accusations(recorders, byzantine, corrupted);
}

/// The start of the failure message of [`check_no_honest_accusations`].
pub const HONEST_ACCUSE: &str = "HONEST-ACCUSE violated";

/// Invariant: no_accusations_of_correct_signers
/// No recorder holds a fault report (`ConflictingNotarize`,
/// `ConflictingFinalize`, `NullifyFinalize`) naming a signer outside
/// `byzantine`, valid or not, except an unverifiable one naming a signer in
/// `corrupted`: the harness may corrupt that signer's packets, and a corrupted
/// vote that still decodes can pair with its next honest vote into such a
/// report. `no_fault_evidence_against_correct_signers`
/// judges only the reports the reporter verified and kept; an unverifiable one
/// is counted as an invalid vote, and that count is not judged under a
/// Byzantine plan.
///
/// Source: the batcher reports a fault only for a vote whose signer is the
/// authenticated sender (`batcher::Round::add_network`), and an honest node
/// signs one vote of each kind per view, so no report can name it.
pub fn check_no_honest_accusations<E, S, L>(
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
    byzantine: &HashSet<usize>,
    corrupted: &HashSet<usize>,
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    for (index, recorder) in recorders.iter().enumerate() {
        for recorded in recorder.audit().events() {
            let Event::Activity { valid, activity } = recorded.event else {
                continue;
            };
            let signer = match &activity {
                Activity::ConflictingNotarize(fault) => fault.signer(),
                Activity::ConflictingFinalize(fault) => fault.signer(),
                Activity::NullifyFinalize(fault) => fault.signer(),
                _ => continue,
            };
            let signer = usize::from(signer);
            assert!(
                byzantine.contains(&signer) || (!valid && corrupted.contains(&signer)),
                "{HONEST_ACCUSE}: recorder {index} holds a fault report (valid: {valid}) naming correct signer {signer}",
            );
        }
    }
}

/// The start of the failure messages of [`check_honest_local`].
pub const HONEST_LOCAL: &str = "HONEST-LOCAL violated";

/// Invariant: honest_local_rules
/// The rules every honest engine keeps on its own, whatever the other
/// participants do: the safety checks of a committee whose Byzantine
/// participants can form a quorum without an honest one
/// ([`Configuration::is_valid`] is false), where conflicting certificates can
/// exist and no cross-node agreement or progress holds. Over the honest
/// `recorders`, with every participant outside `byzantine` honest:
///
/// 1. No honest engine reported a certificate (notarization, certification,
///    nullification or finalization) that does not verify under the run's
///    scheme: its audit log, which records the mock reporter's verdict on each
///    activity, holds no certificate judged invalid (that check names the kind
///    and view), and its reporter counted none
///    ([`check_no_invalid_certificates`]).
/// 2. No honest signer equivocates, in the votes any honest audit log holds as
///    valid and, for an attributable scheme, in the signers of the
///    certificates it holds: two notarized or two finalized proposals in one
///    round, where a proposal is its round, parent and payload, or a nullify
///    and a finalize in one round. A notarize and a nullify in one round is
///    legal (a timeout after the notarize). A signer's evidence in every other
///    honest log and in its own log's last recorded incarnation is judged
///    together; its own evidence of an incarnation a later one replaced is
///    judged in that incarnation alone, as in `check_exact_proposals`.
/// 3. No fault report names an honest signer ([`check_no_honest_accusations`]).
///
/// Source: an honest engine verifies every certificate before it reports one,
/// or builds it from verified votes, and never votes both nullify and finalize
/// in one view (`consensus/src/simplex/actors/voter/round.rs`, `Decision`);
/// the batcher reports a fault only for a vote whose signer is the
/// authenticated sender. None of this depends on how many participants are
/// Byzantine.
pub fn check_honest_local<E, S, L>(
    byzantine: &HashSet<usize>,
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    for recorder in recorders {
        let me = usize::from(recorder.me().expect("an honest engine signs"));
        for recorded in recorder.audit().events() {
            let Event::Activity {
                valid: false,
                activity,
            } = recorded.event
            else {
                continue;
            };
            let (kind, view) = match &activity {
                Activity::Notarization(certificate) => {
                    ("notarization", certificate.proposal.round.view())
                }
                Activity::Certification(certificate) => {
                    ("certification", certificate.proposal.round.view())
                }
                Activity::Nullification(certificate) => ("nullification", certificate.round.view()),
                Activity::Finalization(certificate) => {
                    ("finalization", certificate.proposal.round.view())
                }
                _ => continue,
            };
            panic!(
                "{HONEST_LOCAL}: honest participant {me} reported a {kind} at view {view} that does not verify"
            );
        }
    }
    check_no_invalid_certificates(recorders);

    // The exact proposals each honest signer notarized and finalized, and the
    // rounds it nullified, from the valid activities of every honest audit
    // log. The voter publishes a vote only after its journal sync, so a
    // copy in another log, and the signer's own evidence of the last
    // incarnation its log recorded, meet in one scope. Its own evidence of an
    // incarnation a later one replaced keeps that incarnation's scope, as in
    // `check_exact_proposals`.
    let mut notarized: HonestProposals = BTreeMap::new();
    let mut finalized: HonestProposals = BTreeMap::new();
    let mut nullified: BTreeSet<(Round, usize, ExactVoteScope)> = BTreeSet::new();
    for recorder in recorders {
        let me = recorder.me().map(usize::from);
        let participants = recorder.inner().participants.len();
        let events = recorder.audit().events();
        let last = events
            .iter()
            .map(|recorded| recorded.generation)
            .max()
            .unwrap_or(0);
        for recorded in events {
            let Event::Activity {
                valid: true,
                activity,
            } = recorded.event
            else {
                continue;
            };
            let scope = |signer: usize| {
                if Some(signer) == me && recorded.generation < last {
                    ExactVoteScope::Own(recorded.generation)
                } else {
                    ExactVoteScope::Peer
                }
            };
            let signers_of = |certificate: &S::Certificate| {
                get_signers::<S>(certificate, participants)
                    .map(|signers| signers.iter().map(usize::from).collect::<Vec<_>>())
                    .unwrap_or_default()
            };
            let (votes, signers, proposal) = match &activity {
                Activity::Notarize(vote) => (
                    &mut notarized,
                    vec![usize::from(vote.signer())],
                    &vote.proposal,
                ),
                Activity::Notarization(certificate) | Activity::Certification(certificate) => (
                    &mut notarized,
                    signers_of(&certificate.certificate),
                    &certificate.proposal,
                ),
                Activity::Finalize(vote) => (
                    &mut finalized,
                    vec![usize::from(vote.signer())],
                    &vote.proposal,
                ),
                Activity::Finalization(certificate) => (
                    &mut finalized,
                    signers_of(&certificate.certificate),
                    &certificate.proposal,
                ),
                Activity::Nullify(vote) => {
                    let signer = usize::from(vote.signer());
                    if !byzantine.contains(&signer) {
                        nullified.insert((vote.round, signer, scope(signer)));
                    }
                    continue;
                }
                Activity::Nullification(certificate) => {
                    for signer in signers_of(&certificate.certificate) {
                        if !byzantine.contains(&signer) {
                            nullified.insert((certificate.round, signer, scope(signer)));
                        }
                    }
                    continue;
                }
                _ => continue,
            };
            for signer in signers {
                if !byzantine.contains(&signer) {
                    votes
                        .entry((proposal.round, signer, scope(signer)))
                        .or_default()
                        .insert(proposal.clone());
                }
            }
        }
    }
    for (votes, kind) in [(&notarized, "notarized"), (&finalized, "finalized")] {
        if let Some(((round, signer, scope), proposals)) =
            votes.iter().find(|(_, proposals)| proposals.len() > 1)
        {
            panic!(
                "{HONEST_LOCAL}: honest signer {signer} {kind} {} proposals in round {round} ({scope:?}): {proposals:?}",
                proposals.len()
            );
        }
    }
    if let Some((round, signer, scope)) = finalized.keys().find(|key| nullified.contains(key)) {
        panic!(
            "{HONEST_LOCAL}: honest signer {signer} nullified and finalized round {round} ({scope:?})"
        );
    }
    check_no_honest_accusations(recorders, byzantine, &HashSet::new());
}

/// [`check_exact_proposals`] for every participant whose index is not in
/// `byzantine`.
fn check_correct_exact_proposals<E, S, L>(
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
    byzantine: &HashSet<usize>,
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let Some(first) = recorders.first() else {
        return;
    };
    let correct = first
        .inner()
        .participants
        .iter()
        .enumerate()
        .filter(|(index, _)| !byzantine.contains(index))
        .map(|(_, key)| key.as_ref().to_vec())
        .collect();
    check_exact_proposals(recorders, &correct);
}

/// Checks invariants that require per-signer information (votes and fault
/// evidence). `faults` is the number of Byzantine nodes by participant index
/// (`0..faults`); only correct nodes (`faults..n`) are checked for equivocation.
/// See [`check_vote_invariants_with_byzantine`] for `optimistic_views` and
/// `handoff`.
pub(crate) fn check_vote_invariants<E, S, L>(
    faults: usize,
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    reporters: &[Reporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let byzantine: HashSet<usize> = (0..faults).collect();
    check_vote_invariants_with_byzantine(
        &byzantine,
        elector,
        epoch,
        term_length,
        optimistic_views,
        handoff,
        reporters,
    );
}

/// Invariant: per_certificate_leader_derivation_coherence
/// Re-derives leader election from every retained certificate, not only the
/// first certificate each reporter observed (which is all `leaders` records).
/// Every certificate retained for a view must elect one participant for the
/// view it advances entry to, and that participant must equal the recorded
/// leader schedule wherever any reporter retained an entry. Notarizations and
/// finalizations advance to the following view; a nullification advances
/// directly to the next term start.
///
/// `elector` must be the same configured instance the harness hands to both
/// engines and reporters for the checked target (`P::elector`).
/// Elector configs are contractually deterministic, and for seed-carrying
/// schemes any valid certificate for a view embeds the unique threshold seed,
/// so the choice of certificate cannot legally change the elected leader.
///
/// Source: the `simplex::elector` configuration contract requires all honest
/// participants to agree on each round's leader, and the instantiated
/// protocol's "Embedded VRF" documentation guarantees one seed per view
/// regardless of certificate type.
///
/// Every retained certificate additionally requires that the SAME reporter
/// recorded a leader at the derived target view, and that it matches: the
/// mock records an election for every certificate it retains, so a missing
/// target key means the recording used the wrong view (e.g. the rotation
/// target instead of the term anchor) and must not pass silently just
/// because the derived and recorded key sets are disjoint.
///
/// Derivations are keyed by `View`, matching the summary Reporter's per-view
/// maps. This collapses epochs, so the check is sound only for the current
/// single-epoch harnesses; a multi-epoch backend needs `Round`-keyed summaries
/// first. The summary maps also retain only the latest certificate of each kind
/// per view, so overwrites can hide a conflict but cannot create one.
pub fn check_certificate_leader_derivation<E, S, L>(
    elector: L,
    term_length: TermLength,
    reporters: &[Reporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let Some(first) = reporters.first() else {
        return;
    };
    let elector = elector.build(&first.participants);
    let mut derived: BTreeMap<u64, (S::Name, &'static str)> = BTreeMap::new();
    for reporter in reporters {
        let mut derive = |round: Round, certificate: &_, kind: &'static str, target: u64| {
            let next = Round::new(round.epoch(), View::new(target));
            let input = <L::Elector as ElectorInstance<S>>::Mode::input(Some(certificate));
            let leader = elector.elect(next, input);
            let leader = first
                .participants
                .key(leader)
                .expect("elected leader must be a participant")
                .clone();
            match derived.entry(next.view().get()) {
                Entry::Vacant(entry) => {
                    entry.insert((leader.clone(), kind));
                }
                Entry::Occupied(entry) => {
                    let (existing, existing_kind) = entry.get();
                    assert!(
                        existing == &leader,
                        "Invariant violation: retained certificates derive conflicting leaders for view {}: {existing_kind} derives {:?} but {kind} derives {:?}",
                        next.view().get(),
                        existing.as_ref(),
                        leader.as_ref()
                    );
                }
            }
            let recorded = reporter.leaders.lock();
            match recorded.get(&next.view()) {
                None => panic!(
                    "Invariant violation: {kind} for view {} lacks a recorded leader at its target view {}: every retained certificate must record its election at the derived target",
                    round.view().get(),
                    next.view().get()
                ),
                Some(recorded_leader) => assert!(
                    recorded_leader == &leader,
                    "Invariant violation: certificate-derived leader disagrees with recorded leader for view {}: {kind} derives {:?} but recorded is {:?}",
                    next.view().get(),
                    leader.as_ref(),
                    recorded_leader.as_ref()
                ),
            }
        };
        for certificate in reporter.notarizations.lock().values() {
            derive(
                certificate.round(),
                &certificate.certificate,
                "notarization",
                certificate.round().view().get() + 1,
            );
        }
        for certificate in reporter.nullifications.lock().values() {
            derive(
                certificate.round,
                &certificate.certificate,
                "nullification",
                next_term_start(certificate.round.view().get(), term_length),
            );
        }
        for (certificate, _) in reporter.finalizations.lock().values() {
            derive(
                certificate.round(),
                &certificate.certificate,
                "finalization",
                certificate.round().view().get() + 1,
            );
        }
    }
    for reporter in reporters {
        let recorded = reporter.leaders.lock();
        for (view, leader) in recorded.iter() {
            if let Some((derived_leader, kind)) = derived.get(&view.get()) {
                assert!(
                    derived_leader == leader,
                    "Invariant violation: certificate-derived leader disagrees with recorded leader for view {}: {kind} derives {:?} but recorded is {:?}",
                    view.get(),
                    derived_leader.as_ref(),
                    leader.as_ref()
                );
            }
        }
    }
}

pub fn check_no_invalid_reports<E, S, L>(reporters: &[Reporter<E, S, L, Sha256Digest>])
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    for reporter in reporters {
        reporter.assert_no_invalid();
    }
}

/// Invariant: reported_votes_durable
///
/// `reporter` holds what an engine reported (it may span several incarnations on the same
/// storage); `journaled` is that engine's voter journal read after a crash. An engine started
/// from a finalized floor reports the floor before its journal holds it (the voter journals the
/// floor after replay), so it is judged only after its startup completed. The own votes of
/// `me` (notarize, nullify, finalize), every notarization,
/// nullification and finalization certificate, and every successful certification in `reporter`
/// are judged by [`check_reported_durable`]:
/// nothing reported passes; something reported with an empty journal panics; every vote,
/// certificate and certification at a view at or above `journaled.floor` must be in the
/// journal; and the journal's
/// highest finalization must be at or above the highest reported one. A missing own vote, in the
/// order (view, then notarize, nullify, finalize), panics with `Invariant violation: validator
/// {me:?} reported its own {kind} vote in view {v} before it was durable (journal floor {f})`.
pub fn check_reported_votes_durable<E, S, L>(
    me: &S::Name,
    reporter: &Reporter<E, S, L, Sha256Digest>,
    journaled: &JournaledVotes,
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    check_reported_durable(me, &reported_artifacts(me, reporter), journaled);
}

/// The own votes of `me` (notarize, nullify, finalize), every notarization,
/// nullification and finalization certificate, and every successful
/// certification that `reporter` holds.
pub fn reported_artifacts<E, S, L>(
    me: &S::Name,
    reporter: &Reporter<E, S, L, Sha256Digest>,
) -> ReportedArtifacts<Sha256Digest>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let mut reported = ReportedArtifacts::default();
    for (view, payloads) in reporter.notarizes.lock().iter() {
        for (payload, signers) in payloads {
            if signers.contains(me) {
                reported.notarizes.insert((*view, *payload));
            }
        }
    }
    for (view, signers) in reporter.nullifies.lock().iter() {
        if signers.contains(me) {
            reported.nullifies.insert(*view);
        }
    }
    for (view, payloads) in reporter.finalizes.lock().iter() {
        for (payload, signers) in payloads {
            if signers.contains(me) {
                reported.finalizes.insert((*view, *payload));
            }
        }
    }
    for (view, certificate) in reporter.notarizations.lock().iter() {
        reported
            .notarizations
            .insert((*view, certificate.proposal.payload));
    }
    for view in reporter.nullifications.lock().keys() {
        reported.nullifications.insert(*view);
    }
    for view in reporter.certifications.lock().keys() {
        reported.certifications.insert(*view);
    }
    for (view, (certificate, _)) in reporter.finalizations.lock().iter() {
        reported
            .finalizations
            .insert((*view, certificate.proposal.payload));
    }
    reported
}

pub fn check_no_invalid_reports_if_no_faults<E, S, L>(
    faults: u32,
    reporters: &[Reporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    if faults == 0 {
        check_no_invalid_reports(reporters);
    }
}

/// The views each reporter holds a nullification certificate for, sorted
/// ascending, one entry per reporter in input order. Reads certificates only,
/// never `nullify` votes.
pub fn nullified_views<E, S, L>(reporters: &[Reporter<E, S, L, Sha256Digest>]) -> Vec<Vec<u64>>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    reporters
        .iter()
        .map(|reporter| {
            let mut views: Vec<u64> = reporter
                .nullifications
                .lock()
                .keys()
                .map(|view| view.get())
                .collect();
            views.sort_unstable();
            views
        })
        .collect()
}

/// The start of the failure message of [`check_no_honest_blocks`].
pub const HONEST_BLOCK: &str = "HONEST-BLOCK violated";

/// The start of the failure message of [`check_engines_running`].
pub const ENGINE_RETURNED: &str = "ENGINE-RETURNED violated";

/// A fault a negative control of a runner's checks plants into the recording
/// reporters a check is given ([`plant`]).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plant {
    /// [`returned_engines`] counts the engine of its last reporter as returned.
    EngineReturned,
    /// [`check_no_invalid_certificates`] first has its last reporter count one
    /// invalid certificate, as [`install_certificate_probe`] plants it.
    InvalidCertificate,
    /// The vote checks over recording reporters
    /// (`check_recorded_vote_invariants` and its forms) first have their last
    /// reporter report a notarize vote its own participant signed for a view it
    /// never entered ([`plant_vote_without_entry`]).
    VoteWithoutEntry,
    /// The history checks of one log at a time ([`check_history`] and the forms
    /// of [`check`] over recording reporters) first plant the vote of
    /// [`Plant::VoteWithoutEntry`] in their last reporter.
    HistoryVoteWithoutEntry,
    /// The state-bound checks of the drivers first log, in the audit history of
    /// their last engine, the vote of [`Plant::VoteWithoutEntry`] with another
    /// participant as its signer: a peer vote beyond any admission bound.
    PeerVoteBeyondAdmission,
    /// The state-bound checks of the drivers first read the tracked-rounds
    /// gauge of the first engine they measure that restarted since its start
    /// as [`TRACKED_BEYOND_RETENTION`] rounds, above any retained bound.
    TrackedBeyondRetention,
}

/// The rounds [`Plant::TrackedBeyondRetention`] reads a restarted engine as
/// tracking.
#[cfg(test)]
pub(crate) const TRACKED_BEYOND_RETENTION: u64 = 1 << 40;

#[cfg(test)]
thread_local! {
    static PLANT: std::cell::Cell<Option<(Plant, usize)>> = const { std::cell::Cell::new(None) };
}

/// Removes an unspent plant of [`plant`] when dropped.
#[cfg(test)]
pub(crate) struct PlantGuard(());

#[cfg(test)]
impl Drop for PlantGuard {
    fn drop(&mut self) {
        PLANT.set(None);
    }
}

/// Plants `fault` on this thread in the call of its check numbered `skip`,
/// counted from 0 among the calls that follow; that call spends it. The guard
/// removes the plant if no call spent it.
#[cfg(test)]
pub(crate) fn plant(fault: Plant, skip: usize) -> PlantGuard {
    PLANT.set(Some((fault, skip)));
    PlantGuard(())
}

/// Whether the current call of the check of `fault` spends the plant.
#[cfg(test)]
pub(crate) fn planted(fault: Plant) -> bool {
    match PLANT.get() {
        Some((armed, 0)) if armed == fault => {
            PLANT.set(None);
            true
        }
        Some((armed, skip)) if armed == fault => {
            PLANT.set(Some((armed, skip - 1)));
            false
        }
        _ => false,
    }
}

/// A notarize vote, signed by the participant of `reporter`, for view 1,000,000 of
/// [`commonware_consensus_fuzz_core::EPOCH`] on parent 999,999, a view no run
/// enters.
#[cfg(test)]
pub(crate) fn unentered_notarize<E, S, L>(
    reporter: &RecordingReporter<E, S, L, Sha256Digest>,
) -> Notarize<S, Sha256Digest>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let view = 1_000_000;
    let proposal = Proposal::new(
        Round::new(
            Epoch::new(commonware_consensus_fuzz_core::EPOCH),
            View::new(view),
        ),
        View::new(view - 1),
        Sha256Digest::from([0x5e; 32]),
    );
    Notarize::sign(reporter.scheme(), proposal).expect("an honest engine signs")
}

/// Has the last of `reporters` report [`unentered_notarize`].
#[cfg(test)]
fn plant_vote_without_entry<E, S, L>(reporters: &[RecordingReporter<E, S, L, Sha256Digest>])
where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let mut reporter = reporters.last().expect("a plant needs a reporter").clone();
    let vote = unentered_notarize(&reporter);
    reporter.report(Activity::Notarize(vote));
}

/// Invariant: honest_engines_run_to_the_end
/// The engine of a correct participant runs until the run stops it. It returns
/// on its own only when one of its actors stops, and nothing a correct run does
/// stops one, so such a return is a failure even when the other participants
/// keep the run making progress. `returned` lists the correct participants
/// an engine of which returned on its own, in any incarnation (an aborted
/// engine, as a crash leaves it, did not), by index.
///
/// Source: the Simplex engine runs its actors until its context stops and
/// stops early only when one of them does.
pub fn check_engines_running(returned: &[usize]) {
    assert!(
        returned.is_empty(),
        "{ENGINE_RETURNED}: the engines of participants {returned:?} returned before the run ended"
    );
}

/// The participants whose engine, kept by their recording reporter
/// ([`RecordingReporter::keep_engine`]), returned on its own, by index.
pub fn returned_engines<E, S, L>(
    reporters: &[RecordingReporter<E, S, L, Sha256Digest>],
) -> Vec<usize>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    #[cfg(test)]
    if planted(Plant::EngineReturned) {
        return reporters
            .iter()
            .enumerate()
            .filter(|(index, reporter)| *index + 1 == reporters.len() || reporter.engine_returned())
            .map(|(_, reporter)| usize::from(reporter.me().expect("an honest engine signs")))
            .collect();
    }
    reporters
        .iter()
        .filter(|reporter| reporter.engine_returned())
        .map(|reporter| usize::from(reporter.me().expect("an honest engine signs")))
        .collect()
}

/// Label a run of [`check_no_honest_blocks`] counts under ([`reach`]).
pub const HONEST_BLOCKS_CHECKED: &str = "honest_blocks_checked";

/// Label each pair [`check_no_honest_blocks`] sees of an honest participant
/// blocking a Byzantine one counts under ([`reach`]).
pub const BYZANTINE_BLOCKED: &str = "byzantine_blocked";

/// Invariant: no_honest_blocks
/// No honest participant blocks another honest participant through the p2p
/// blocker. `blocked` holds the network's (blocker, blocked) pairs as
/// participant indices, and `byzantine` the indices of the participants that
/// are not honest; a pair whose blocker or blocked participant is in
/// `byzantine` is not judged. Neither is a block of a participant in
/// `corrupted`, whose packets the harness may corrupt; a block by it is.
///
/// Source: a Simplex engine blocks only the sender of a message it rejects
/// (an unknown or mismatched signer, a bad signature, conflicting or
/// contradicting votes, a decoding or epoch error, an invalid certificate,
/// invalid resolver data) or the signer of verified equivocation evidence. The
/// simulated network authenticates every sender, and an honest participant
/// sends only messages it signed or verified, so whatever the Byzantine
/// participants send, a block of an honest participant blames it falsely.
///
/// Panics with `HONEST-BLOCK violated: participant {blocker} blocked honest
/// participant {blocked}` on the first judged pair, in the order of `blocked`.
pub fn check_no_honest_blocks(
    byzantine: &HashSet<usize>,
    corrupted: &HashSet<usize>,
    blocked: &[(usize, usize)],
) {
    reach::record(HONEST_BLOCKS_CHECKED);
    for (blocker, blocked) in blocked {
        if !byzantine.contains(blocker) && byzantine.contains(blocked) {
            reach::record(BYZANTINE_BLOCKED);
        }
    }
    if let Some((blocker, blocked)) = blocked.iter().find(|(blocker, blocked)| {
        !byzantine.contains(blocker) && !byzantine.contains(blocked) && !corrupted.contains(blocked)
    }) {
        panic!("{HONEST_BLOCK}: participant {blocker} blocked honest participant {blocked}");
    }
}

/// The start of the failure message of [`check_honest_terms_finalize`].
pub const HONEST_TERM: &str = "HONEST-TERM violated";

/// Label each term [`check_honest_terms_finalize`] judges counts under ([`reach`]).
pub const HONEST_TERM_JUDGED: &str = "honest_term_judged";

/// Label each nullified view other than its term's first counts under
/// ([`reach`]): a nullification inside a stable term, which covers the rest of
/// the term. Counted once per view of the certificate union.
pub const NULLIFIED_INSIDE_TERM: &str = "nullified_inside_term";

/// Label an honest node's notarize vote cast before it entered the view counts
/// under ([`reach`]), at a mid-term view: an optimistic vote ahead of its
/// parent's certification. Counted per log, so a vote a durable restart
/// re-reports counts again, as do the reach labels below.
pub const OPTIMISTIC_VOTE: &str = "optimistic_vote";

/// Label an honest leader's pipelined handoff vote counts under ([`reach`]): its
/// notarize at a term start cast before it entered the view.
pub const EARLY_HANDOFF_VOTE: &str = "early_handoff_vote";

/// Label a pipelined handoff vote counts under ([`reach`]) when, by the end of
/// its node's log, a nullification covers the vote's parent view: the vote is
/// stranded and its term times out.
pub const STRANDED_EARLY_VOTE: &str = "stranded_early_vote";

/// Label an honest node's nullify vote at a view where it had voted notarize
/// counts under ([`reach`]): a notarize vote leaves the view's certification
/// deadline armed, so the view was not certified in time, its certification
/// failed, or the term's stall timeout fired.
pub const NULLIFY_AFTER_NOTARIZE: &str = "nullify_after_notarize";

/// The start of the failure message of [`check_progress_gaps`].
pub const PROGRESS_GAP: &str = "PROGRESS-GAP violated";

/// Label each node counts under ([`reach`]) when [`check_progress_gaps`] judges
/// at least one gap between two of its advances.
pub const PROGRESS_GAPS_JUDGED: &str = "progress_gaps_judged";

/// Checks that no watched node went longer than `bound` between two advances of
/// its finalized view inside a progress window that opens at `since`.
/// `advances` holds each node's participant index and the times its finalized
/// view advanced. The stretch from `since` to a node's first advance is not
/// judged: a node may still be catching up there, and the window's own deadline
/// bounds it. With [`crate::FUZZ_LOG_ENV`] set it prints the longest gap.
///
/// # Panics
///
/// Panics with [`PROGRESS_GAP`], the node, the gap, where it starts and the bound
/// when one gap is longer than `bound`.
pub fn check_progress_gaps(
    advances: &[(usize, Vec<SystemTime>)],
    since: SystemTime,
    bound: Duration,
) {
    let mut longest = Duration::ZERO;
    for (node, times) in advances {
        let judged: Vec<_> = times.iter().filter(|time| **time >= since).collect();
        if judged.len() >= 2 {
            reach::record(PROGRESS_GAPS_JUDGED);
        }
        for pair in judged.windows(2) {
            let gap = pair[1].duration_since(*pair[0]).unwrap_or_default();
            longest = longest.max(gap);
            assert!(
                gap <= bound,
                "{PROGRESS_GAP}: node {node} finalized no new view for {gap:?} from {:?} \
                 after the window opened, above the bound of {bound:?}",
                pair[0].duration_since(since).unwrap_or_default(),
            );
        }
    }
    if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
        eprintln!("progress gaps: longest {longest:?} of {bound:?}");
    }
}

/// The leader of each term start that `reporters` recorded, as a participant
/// index: from the certificates each reporter observed (the first reporter that
/// recorded a view wins; conflicts are judged by
/// `certificate_derived_leader_agreement`), and for view 1, which no
/// certificate unlocks, from `elector` at `epoch`.
pub fn term_leaders<E, S, L>(
    reporters: &[Reporter<E, S, L, Sha256Digest>],
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
) -> BTreeMap<u64, usize>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let mut leaders = BTreeMap::new();
    let Some(first) = reporters.first() else {
        return leaders;
    };
    let elected = elector.build(&first.participants).elect(
        Round::new(epoch, View::new(1)),
        <L::Elector as ElectorInstance<S>>::Mode::input(None),
    );
    leaders.insert(1, usize::from(elected));
    for reporter in reporters {
        for (view, leader) in reporter.leaders.lock().iter() {
            let view = view.get();
            if view == 0 || (view - 1) % term_length.get() != 0 {
                continue;
            }
            if let Some(index) = reporter.participants.index(leader) {
                leaders.entry(view).or_insert(usize::from(index));
            }
        }
    }
    leaders
}

/// The lowest of the highest views `reporters` hold a finalization for, or 0
/// when a reporter holds none.
pub fn lowest_finalized_view<E, S, L>(reporters: &[Reporter<E, S, L, Sha256Digest>]) -> u64
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    reporters
        .iter()
        .map(|reporter| {
            reporter
                .finalizations
                .lock()
                .keys()
                .map(|view| view.get())
                .max()
                .unwrap_or(0)
        })
        .min()
        .unwrap_or(0)
}

/// The highest view any of `reporters` holds a notarization, nullification or
/// finalization of, or 0 when they hold none.
pub fn certificate_frontier<E, S, L>(reporters: &[Reporter<E, S, L, Sha256Digest>]) -> u64
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    reporters
        .iter()
        .flat_map(|reporter| {
            [
                reporter.notarizations.lock().keys().max().copied(),
                reporter.nullifications.lock().keys().max().copied(),
                reporter.finalizations.lock().keys().max().copied(),
            ]
        })
        .flatten()
        .map(|view| view.get())
        .max()
        .unwrap_or(0)
}

/// The highest view any of `reporters` holds a notarize, nullify or finalize
/// vote of, or 0 when they hold none.
pub fn vote_frontier<E, S, L>(reporters: &[Reporter<E, S, L, Sha256Digest>]) -> u64
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    reporters
        .iter()
        .flat_map(|reporter| {
            [
                reporter.notarizes.lock().keys().max().copied(),
                reporter.nullifies.lock().keys().max().copied(),
                reporter.finalizes.lock().keys().max().copied(),
            ]
        })
        .flatten()
        .map(|view| view.get())
        .max()
        .unwrap_or(0)
}

/// A summary reporter paired with the index of the participant it belongs to.
pub type OwnedReporter<E, S, L> = (usize, Reporter<E, S, L, Sha256Digest>);

/// Whether the reporter of every honest participant (`reporters` pairs each
/// reporter with its participant's index; the indices in `byzantine` are not
/// honest) holds a notarize or finalize vote of every other honest participant
/// for a view above `view`. A nullify does not count: a node votes it on a
/// timeout, without its application, so it does not show that the node keeps
/// up.
pub fn heard_after<E, S, L>(
    reporters: &[OwnedReporter<E, S, L>],
    byzantine: &HashSet<usize>,
    view: u64,
) -> bool
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let honest = || {
        reporters
            .iter()
            .map(|(index, _)| *index)
            .filter(|index| !byzantine.contains(index))
    };
    reporters
        .iter()
        .filter(|(owner, _)| !byzantine.contains(owner))
        .all(|(owner, reporter)| {
            let mut heard = HashSet::new();
            let mut hear = |signers: &HashSet<S::Name>| {
                heard.extend(
                    signers
                        .iter()
                        .filter_map(|signer| reporter.participants.index(signer))
                        .map(usize::from),
                );
            };
            for (_, by_payload) in reporter
                .notarizes
                .lock()
                .iter()
                .filter(|(v, _)| v.get() > view)
            {
                by_payload.values().for_each(&mut hear);
            }
            for (_, by_payload) in reporter
                .finalizes
                .lock()
                .iter()
                .filter(|(v, _)| v.get() > view)
            {
                by_payload.values().for_each(&mut hear);
            }
            honest().all(|index| index == *owner || heard.contains(&index))
        })
}

/// Invariant: honest_terms_finalize
/// After the sync point of a run, every term led by an honest participant
/// finalizes: no honest reporter holds a nullification of any of its views.
///
/// The sync point comes after the run's progress gate is met (every honest node
/// has finalized its target, on a network with no fault left: after GST, or from
/// the start of a connected run). It is the first moment after the gate at
/// which every honest node holds a notarize or finalize of every other honest
/// node for a view above every certificate and vote any reporter held at the
/// gate (see [`heard_after`], [`certificate_frontier`] and [`vote_frontier`]).
/// Such a vote was cast at or after the gate, so its signer's application had
/// worked through every earlier request, and every honest receiver recorded
/// the signer as active for its skip timeout. From then on each honest node
/// receives every later certificate within one link delay, since an honest node
/// broadcasts each certificate it first holds. The gate alone gives none of
/// this: a node healed at GST can finalize its target from certificates alone,
/// send nothing, and have its first view as leader skipped for inactivity, a
/// nullification the protocol accepts. `after` is one term past every
/// certificate and vote any reporter holds at the sync point.
///
/// Drivers judge only runs with no Byzantine participant. With one, Simplex
/// does not promise this: a Byzantine node that votes can let an honest leader
/// and one honest peer run ahead of a third honest node, beyond the vote window
/// that node's batcher admits (it is sized for a leader that still depends on
/// that node's votes). The third node then drops the leader's one-shot
/// notarize, and when the Byzantine node stops voting, the leader's view has no
/// quorum and is nullified on a correct run.
///
/// Judged terms: a term `s..=s + term_length - 1` (`s` a term start in `leaders`,
/// `s > after`) whose leader is honest (not in `byzantine`) and that is not in
/// `exempt` (term starts a documented cause may lose). A nullification of any
/// of its views fails the check, whether or not the run passed the term; a term
/// the run passed (every honest reporter has finalized a view at or above its
/// last view, `finalized`, see [`lowest_finalized_view`]) and that holds no
/// nullification is also in the finalized chain. A term whose leader may have
/// cast a pipelined handoff vote for its start (`handoff_vote` of the term start
/// and the leader's index, see [`block_relay::may_vote_early`]) and whose
/// previous term is not judged (it starts at or below `after`, is exempt, or
/// has a Byzantine or unknown leader) is not judged either: its leader voted for
/// its term-start proposal before the outgoing term's last view certified, and
/// an outgoing term that loses that view strands the vote, so the term times out
/// (see "Pipelined Handoff" in the Simplex docs).
///
/// Source: a nullification covering view `v` forms only if `f+1` honest
/// participants vote `nullify` at one view of `v`'s term prefix, and an honest
/// participant votes `nullify` only on a timeout or a local failure
/// ("Forced Inclusion" in the Simplex docs). With every participant honest,
/// correct applications that always certify, and nodes that all passed the gate
/// on loss-free links far below the timeouts, no such trigger fires: the honest
/// votes alone reach every quorum, and every certificate an honest node builds
/// reaches the others within one link delay. A judged term that is not
/// nullified and that every honest reporter passed with a finalization is in
/// the finalized chain:
/// inside a term each view's parent is the view before it, and only a
/// nullification lets a later proposal skip a view.
///
/// `nullified` holds one list per honest reporter, as [`nullified_views`] gives.
/// Panics with `HONEST-TERM violated: reporter {index} holds a nullification of
/// view {view} of term {s}..={e} led by honest participant {leader}`.
#[allow(clippy::too_many_arguments)]
pub fn check_honest_terms_finalize(
    term_length: TermLength,
    after: u64,
    leaders: &BTreeMap<u64, usize>,
    byzantine: &HashSet<usize>,
    handoff_vote: impl Fn(u64, usize) -> bool,
    exempt: &BTreeSet<u64>,
    finalized: u64,
    nullified: &[Vec<u64>],
) {
    let length = term_length.get();
    for (&start, leader) in leaders.range(after.saturating_add(1)..) {
        let end = start + length - 1;
        if byzantine.contains(leader) || exempt.contains(&start) {
            continue;
        }
        if handoff_vote(start, *leader)
            && start > length
            && (start - length <= after
                || exempt.contains(&(start - length))
                || leaders
                    .get(&(start - length))
                    .is_none_or(|previous| byzantine.contains(previous)))
        {
            continue;
        }
        for (index, views) in nullified.iter().enumerate() {
            if let Some(view) = views.iter().find(|view| (start..=end).contains(*view)) {
                panic!(
                    "{HONEST_TERM}: reporter {index} holds a nullification of view {view} of term {start}..={end} led by honest participant {leader}"
                );
            }
        }
        if end <= finalized {
            reach::record(HONEST_TERM_JUDGED);
        }
    }
}

/// No nullification certificate in a quiet run, except for `startup_view`:
/// panics when any entry of `nullified` (one per honest reporter, as
/// [`nullified_views`] gives) holds a view other than `startup_view`. The
/// message starts with `quiet run: reporter <index>` and lists the judged
/// views only. Returns when no entry holds such a view. A term start that a
/// pipelined handoff vote lost together with the startup view is removed from
/// `nullified` before this check (see [`handoff_vote_on_startup_view`] and
/// [`without_handoff_loss`]).
pub fn check_no_nullification_in_quiet_run(nullified: &[Vec<u64>], startup_view: u64) {
    for (idx, views) in nullified.iter().enumerate() {
        let judged: Vec<u64> = views
            .iter()
            .copied()
            .filter(|view| *view != startup_view)
            .collect();
        assert!(
            judged.is_empty(),
            "quiet run: reporter {idx} observed nullifications at views {judged:?}"
        );
    }
}

/// One entry of a node's audit history, as [`handoff_vote_proven`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffRecord {
    /// A notarization, certification or finalization certificate of a view.
    Certified(u64),
    /// A nullification certificate of a view.
    Nullified(u64),
    /// The incoming leader's own valid notarize vote, recorded in that
    /// leader's own history: the voted view and its proposal parent.
    LeaderNotarize { view: u64, parent: u64 },
}

/// Whether the histories prove that the leader of `term_start` voted for it on
/// the nullified startup ancestry, the documented cause of losing that view.
///
/// `histories` holds one history per node, in recording order. Returns true
/// only when both hold:
/// - some history holds a [`HandoffRecord::LeaderNotarize`] for `term_start`
///   whose parent is `term_start - 1`, the last view of the outgoing term
///   `startup_view..term_start` (the only parent a pipelined handoff may
///   use), and that history holds no earlier certificate of that parent and
///   no earlier nullification of a view in `startup_view..term_start`;
/// - no history holds a [`HandoffRecord::Certified`] of `startup_view`.
///
/// Returns false otherwise. Reads only its arguments.
pub fn handoff_vote_proven(
    histories: &[Vec<HandoffRecord>],
    startup_view: u64,
    term_start: u64,
) -> bool {
    let outgoing = startup_view..term_start;
    let mut voted = false;
    for history in histories {
        let mut certified = BTreeSet::new();
        let mut term_nullified = false;
        for record in history {
            match *record {
                HandoffRecord::Nullified(view) => term_nullified |= outgoing.contains(&view),
                HandoffRecord::Certified(view) => {
                    certified.insert(view);
                }
                HandoffRecord::LeaderNotarize { view, parent } if view == term_start => {
                    voted |= parent.checked_add(1) == Some(term_start)
                        && outgoing.contains(&parent)
                        && !certified.contains(&parent)
                        && !term_nullified;
                }
                HandoffRecord::LeaderNotarize { .. } => {}
            }
        }
        if certified.contains(&startup_view) {
            return false;
        }
    }
    voted
}

/// The records of one recorder's history that [`handoff_vote_proven`] reads,
/// in recording order. A notarize vote becomes a
/// [`HandoffRecord::LeaderNotarize`] only when the recorder is `leader`, the
/// vote is valid and `leader` signed it; other votes are left out.
fn handoff_records<E, S, L>(
    recorder: &RecordingReporter<E, S, L, Sha256Digest>,
    leader: Participant,
) -> Vec<HandoffRecord>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let own = recorder.me() == Some(leader);
    recorder
        .audit()
        .events()
        .iter()
        .filter_map(|recorded| {
            let Event::Activity { valid, activity } = &recorded.event else {
                return None;
            };
            match activity {
                Activity::Nullification(certificate) => {
                    Some(HandoffRecord::Nullified(certificate.round.view().get()))
                }
                Activity::Notarization(certificate) | Activity::Certification(certificate) => Some(
                    HandoffRecord::Certified(certificate.proposal.round.view().get()),
                ),
                Activity::Finalization(certificate) => Some(HandoffRecord::Certified(
                    certificate.proposal.round.view().get(),
                )),
                Activity::Notarize(vote) if own && *valid && vote.signer() == leader => {
                    Some(HandoffRecord::LeaderNotarize {
                        view: vote.proposal.round.view().get(),
                        parent: vote.proposal.parent.get(),
                    })
                }
                _ => None,
            }
        })
        .collect()
}

/// The term start that a pipelined handoff vote lost together with the startup
/// view, if the recorded run proves that cause.
///
/// Returns `startup_view + term_length` when the elector names the leader of
/// that view early (before the certificate that unlocks it exists), that leader
/// may have voted early there ([`block_relay::may_vote_early`] with the run-wide
/// `handoff`, or that leader's own decision under per-node decisions), and [`handoff_vote_proven`] holds over the recorders' histories
/// for that leader. Returns `None` otherwise.
///
/// Other validators verify a term-start proposal only on certified ancestry,
/// and the leader, having voted, cannot propose again, so such a view ends in
/// a timeout (see "Pipelined Handoff" in the Simplex docs).
pub fn handoff_vote_on_startup_view<E, S, L>(
    recorders: &[RecordingReporter<E, S, L, Sha256Digest>],
    epoch: Epoch,
    term_length: TermLength,
    handoff: Handoff<()>,
    startup_view: u64,
) -> Option<u64>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    if !matches!(handoff, Handoff::Vote(()))
        && !block_relay::per_request_armed()
        && !block_relay::any_node_votes_early()
    {
        return None;
    }
    let term_start = startup_view + term_length.get();
    let input = <L::Elector as ElectorInstance<S>>::Mode::early()?;
    let first = recorders.first()?;
    let leader = first
        .elector()
        .elect(Round::new(epoch, View::new(term_start)), input);
    let key = first.inner().participants.key(leader)?;
    if !block_relay::may_vote_early(handoff, key.as_ref(), term_start) {
        return None;
    }
    let histories: Vec<_> = recorders
        .iter()
        .map(|recorder| handoff_records(recorder, leader))
        .collect();
    handoff_vote_proven(&histories, startup_view, term_start).then_some(term_start)
}

/// `nullified` (one list per reporter, as [`nullified_views`] gives) with
/// `lost` removed from each list that also holds `startup_view`. Lists without
/// `startup_view` and a `lost` of `None` stay unchanged.
pub fn without_handoff_loss(
    nullified: Vec<Vec<u64>>,
    startup_view: u64,
    lost: Option<u64>,
) -> Vec<Vec<u64>> {
    nullified
        .into_iter()
        .map(|mut views| {
            if views.contains(&startup_view) {
                views.retain(|view| Some(*view) != lost);
            }
            views
        })
        .collect()
}

/// One honest reporter as [`check_no_invalid_certificates`] judged it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judged {
    pub participant: u32,
    pub invalid_votes: usize,
    pub invalid_certificates: usize,
}

/// What [`install_certificate_probe`] asked for and what each check judged since.
struct CertificateProbe {
    plant: bool,
    planted: bool,
    log: Vec<Vec<Judged>>,
}

thread_local! {
    static CERTIFICATE_PROBE: RefCell<Option<CertificateProbe>> = const { RefCell::new(None) };
}

/// Installs an empty probe of [`check_no_invalid_certificates`] on this thread,
/// replacing any installed one. For negative controls only: no fuzz target or
/// driver calls it.
///
/// With `plant`, the first check that runs afterwards reports one certificate with
/// a changed subject to the inner reporter of the last reporter it judges, so that
/// reporter counts one invalid certificate. Nothing else of the reporters changes.
pub fn install_certificate_probe(plant: bool) {
    CERTIFICATE_PROBE.with(|probe| {
        *probe.borrow_mut() = Some(CertificateProbe {
            plant,
            planted: false,
            log: Vec::new(),
        });
    });
}

/// Removes this thread's probe and returns one entry per check call, each holding
/// the judged reporters in slice order (`None` if no probe was installed). For
/// negative controls only.
pub fn take_certificate_probe() -> Option<Vec<Vec<Judged>>> {
    CERTIFICATE_PROBE.with(|probe| probe.borrow_mut().take().map(|probe| probe.log))
}

/// `payload` with every byte XORed with `0xff`.
fn flip(payload: &Sha256Digest) -> Sha256Digest {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(payload.as_ref());
    for byte in &mut bytes {
        *byte ^= 0xff;
    }
    Sha256Digest::from(bytes)
}

/// Reports one recorded certificate of `reporter` with a changed subject to its
/// inner reporter, bypassing the audit log: the notarization with the lowest view
/// (payload flipped), else the finalization with the lowest view (payload flipped),
/// else the nullification with the lowest view (moved to the next view).
fn plant_invalid_certificate<E, S, L>(reporter: &RecordingReporter<E, S, L, Sha256Digest>)
where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let mut inner = reporter.inner().clone();
    let notarization = inner
        .notarizations
        .lock()
        .iter()
        .min_by_key(|(view, _)| **view)
        .map(|(_, notarization)| notarization.clone());
    if let Some(mut planted) = notarization {
        planted.proposal.payload = flip(&planted.proposal.payload);
        inner.report(Activity::Notarization(planted));
        return;
    }
    let finalization = inner
        .finalizations
        .lock()
        .iter()
        .min_by_key(|(view, _)| **view)
        .map(|(_, (finalization, _))| finalization.clone());
    if let Some(mut planted) = finalization {
        planted.proposal.payload = flip(&planted.proposal.payload);
        inner.report(Activity::Finalization(planted));
        return;
    }
    let nullification = inner
        .nullifications
        .lock()
        .iter()
        .min_by_key(|(view, _)| **view)
        .map(|(_, nullification)| nullification.clone());
    if let Some(mut planted) = nullification {
        planted.round = Round::new(planted.round.epoch(), planted.round.view().next());
        inner.report(Activity::Nullification(planted));
        return;
    }
    panic!(
        "certificate plant vacuous: participant {} recorded no certificate",
        usize::from(reporter.me().expect("an honest engine signs"))
    );
}

/// Checks that no honest reporter counted an invalid certificate.
///
/// An honest engine verifies every certificate before it reports one, or builds
/// it from verified votes, whatever its peers send. So this holds in runs with
/// Byzantine participants too, unlike the invalid-vote counter, which
/// [`check_no_invalid_reports`] asserts only where no participant runs Byzantine
/// code. `reporters` must hold honest reporters only.
pub fn check_no_invalid_certificates<E, S, L>(
    reporters: &[RecordingReporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    if let Some(last) = reporters.last() {
        let plant = CERTIFICATE_PROBE.with(|probe| {
            probe
                .borrow_mut()
                .as_mut()
                .is_some_and(|probe| probe.plant && !std::mem::replace(&mut probe.planted, true))
        });
        #[cfg(test)]
        let plant = planted(Plant::InvalidCertificate) || plant;
        if plant {
            plant_invalid_certificate(last);
        }
    }
    CERTIFICATE_PROBE.with(|probe| {
        if let Some(probe) = probe.borrow_mut().as_mut() {
            probe.log.push(
                reporters
                    .iter()
                    .map(|reporter| Judged {
                        participant: reporter.me().expect("an honest engine signs").get(),
                        invalid_votes: *reporter.inner().invalid_votes.lock(),
                        invalid_certificates: *reporter.inner().invalid_certificates.lock(),
                    })
                    .collect(),
            );
        }
    });
    for reporter in reporters {
        let count = *reporter.inner().invalid_certificates.lock();
        assert!(
            count == 0,
            "Invariant violation: honest reporter {} counted {count} invalid certificates",
            usize::from(reporter.me().expect("an honest engine signs"))
        );
    }
}

/// Like [`check_vote_invariants`], but accepts an explicit set of Byzantine
/// participant indices instead of assuming a positional `0..faults` prefix.
///
/// Used by twins-style harnesses where the compromised set is sampled by the
/// scenario generator and may occupy arbitrary indices. `elector` must be the
/// same configured instance the harness hands to engines and reporters (the
/// twins wrapper for Twins runs), so per-certificate leader derivation runs
/// on adversarial paths too.
///
/// `optimistic_views` is the largest optimistic lookahead any honest engine
/// in the run was started with (the summary reporter keeps its engine's
/// elector private, so callers supply it). When nonzero under a multi-view
/// term, the view-entry invariants accept an intra-term notarization or
/// notarize vote inside that lookahead's issuance window; nullify and
/// finalize votes and their certificates still need certified entry.
///
/// `handoff` is the decision every honest application returns for a
/// term-start proposal whose parent is not yet certified. Under
/// [`Handoff::Vote`] the incoming leader's own term-start notarize vote may
/// precede its predecessor's certificate.
fn check_vote_invariants_with_byzantine<E, S, L>(
    byzantine: &HashSet<usize>,
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    reporters: &[Reporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    check_vote_invariants_with_byzantine_from(
        None,
        byzantine,
        elector,
        epoch,
        term_length,
        optimistic_views,
        handoff,
        reporters,
    );
}

/// [`check_vote_invariants_with_byzantine`] for a run whose honest engines all
/// started from the finalized floor `anchor` (see [`FloorAnchor`]), or from
/// genesis when it is `None`.
#[allow(clippy::too_many_arguments)]
fn check_vote_invariants_with_byzantine_from<E, S, L>(
    anchor: Option<&FloorAnchor>,
    byzantine: &HashSet<usize>,
    elector: L,
    epoch: Epoch,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    reporters: &[Reporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let optimistic_views = effective_lookahead(term_length, optimistic_views);

    // Invariant: certificate_derived_leader_agreement
    // Every reporter that derives a leader for the same view must derive the
    // same participant. Missing entries are deliberately ignored: Reporter
    // records a leader only after observing a certificate for the preceding
    // view, so incomplete observation can suppress this check but cannot make
    // two present observations disagree.
    //
    // Source: the `simplex::elector` configuration contract requires all
    // honest participants to agree on each round's leader. The instantiated
    // protocol's "Embedded VRF" documentation additionally requires every
    // certificate type for a view to yield the same seed, which selects the
    // following view's leader.
    let mut leaders: HashMap<u64, S::Name> = HashMap::new();
    let mut leader_conflicts: BTreeMap<u64, BTreeSet<Vec<u8>>> = BTreeMap::new();
    for reporter in reporters {
        let observed = reporter.leaders.lock();
        for (view, leader) in observed.iter() {
            let view = view.get();
            match leaders.entry(view) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(leader.clone());
                }
                std::collections::hash_map::Entry::Occupied(entry) if entry.get() != leader => {
                    leader_conflicts
                        .entry(view)
                        .or_default()
                        .extend([entry.get().as_ref().to_vec(), leader.as_ref().to_vec()]);
                }
                std::collections::hash_map::Entry::Occupied(_) => {}
            }
        }
    }
    if let Some((view, conflicting)) = leader_conflicts.first_key_value() {
        panic!(
            "Invariant violation: reporters derived conflicting leaders in view {view}: {conflicting:?}; all conflicts: {leader_conflicts:?}"
        );
    }

    // View 1 is entered from the genesis floor without a certificate, so no
    // reporter ever records a leader for it; derive it directly from the
    // configured elector at the harness epoch so the view-1 leader always
    // participates in the constancy and payload-coherence checks below, even
    // when only raw votes and no certificates were retained.
    if let Some(first) = reporters.first() {
        let elected = elector.clone().build(&first.participants).elect(
            Round::new(epoch, View::new(1)),
            <L::Elector as ElectorInstance<S>>::Mode::input(None),
        );
        leaders.insert(
            1,
            first
                .participants
                .key(elected)
                .expect("elected leader must be a participant")
                .clone(),
        );
    }

    // Invariant: stable_term_leader_constancy
    // All certificate-derived leaders recorded inside one leader term must
    // name the same participant: a term has exactly one leader, and only a
    // term boundary may rotate it. Views are grouped with the same
    // independent term arithmetic as the coverage checks. Leader records are
    // keyed by `View`, so this is sound only for the single-epoch harnesses.
    let mut term_leaders: BTreeMap<u64, (u64, S::Name)> = BTreeMap::new();
    for (&view, leader) in &leaders {
        if view == 0 {
            continue;
        }
        match term_leaders.entry((view - 1) / term_length.get()) {
            Entry::Vacant(entry) => {
                entry.insert((view, leader.clone()));
            }
            Entry::Occupied(entry) => {
                let (first_view, first_leader) = entry.get();
                assert!(
                    first_leader == leader,
                    "Invariant violation: leader changes inside a stable term: view {first_view} has {:?} but view {view} has {:?}",
                    first_leader.as_ref(),
                    leader.as_ref()
                );
            }
        }
    }

    // Invariant: contiguous_certificate_progression
    // With a genesis floor, observing a certificate at view v > 1 implies
    // that entry into v was possible: either a value certificate
    // (notarization or finalization) exists at v-1, or some nullification
    // advances directly to v. A nullification of u covers the rest of u's
    // term and advances entry to the next term start, never to an
    // intermediate view; under one-view terms this reduces to the classic
    // any-certificate-at-v-1 rule. This says nothing about block ancestry,
    // which legally skips covered views and is checked by chain_consistency.
    //
    // Source: the Simplex paper's protocol and safety proof advance a process
    // from a view only with a block or dummy-block certificate; the
    // stable-leader extension advances a nullified view directly to the next
    // term ("Specification for View v", "Joining Consensus").
    //
    // Under a nonzero optimistic lookahead a mid-term view can be notarized
    // before its predecessor certifies, so a notarization alone there needs
    // only an issuance-window anchor: a value certificate in
    // [optimistic_issuance_floor, v), or a genesis floor. A nullification or
    // finalization at v keeps the rule above: correct nodes cast nullify and
    // finalize votes only after entering v. Like the rest of this check, it
    // is a necessary condition on the certificate union, not a proof of local
    // possession or order. Term starts are never voted optimistically.
    let mut certified_views = BTreeSet::new();
    let mut value_progress_views = BTreeSet::new();
    let mut nullified_views: BTreeSet<u64> = BTreeSet::new();
    let mut finalized_views: BTreeSet<u64> = BTreeSet::new();
    for reporter in reporters {
        certified_views.extend(reporter.certified.lock().iter().map(|view| view.get()));
        value_progress_views.extend(reporter.notarizations.lock().keys().map(|view| view.get()));
        finalized_views.extend(reporter.finalizations.lock().keys().map(|view| view.get()));
        nullified_views.extend(reporter.nullifications.lock().keys().map(|view| view.get()));
    }
    value_progress_views.extend(&finalized_views);
    // A certified view with no recorded nullification can only carry a value
    // certificate: the mock pairs every `certified` insert with a map insert,
    // so the fallback fires only for value-certified views (and for fixtures
    // that model prior history through `certified` alone).
    for &view in &certified_views {
        if !nullified_views.contains(&view) {
            value_progress_views.insert(view);
        }
    }
    for &view in &certified_views {
        // The floor anchor's view is entered from below every honest
        // engine's start: its finalization is where the run begins.
        if view <= 1 || anchor.is_some_and(|anchor| anchor.view() == view) {
            continue;
        }
        let floor = optimistic_issuance_floor(view, term_length, optimistic_views)
            .filter(|_| !nullified_views.contains(&view) && !finalized_views.contains(&view));
        match floor {
            None => assert!(
                value_progress_views.contains(&(view - 1))
                    || entered_via_nullification(view, &nullified_views, term_length),
                "Invariant violation: certificate progression reaches view {view} without a value certificate at view {} or a nullification advancing to it",
                view - 1
            ),
            Some(floor) => assert!(
                floor == 0 || value_progress_views.range(floor..view).next().is_some(),
                "Invariant violation: certificate progression reaches optimistic view {view} without a value certificate anchor in {floor}..{view} (optimistic lookahead {optimistic_views})"
            ),
        }
    }

    // Invariant: no_fault_evidence_against_correct_signers
    // Fault proofs (ConflictingNotarize, ConflictingFinalize, NullifyFinalize)
    // are signature-verified by the reporter before being recorded. For
    // attributable schemes, verified fault evidence identifies the signer.
    // Non-attributable schemes do not provide safe per-signer attribution.
    // Byzantine signers are expected to equivocate and are excluded. Evidence
    // against a key outside the participant set is flagged rather than skipped.
    //
    // This complements no_vote_equivocation below: fault proofs preserve a
    // conflicting vote rejected from the ordinary vote map, while global vote
    // aggregation detects conflicts observed by different reporters.
    for reporter in reporters {
        let faults = reporter.faults.lock();
        let mut offenders: Vec<_> = faults
            .iter()
            .filter(|&(pk, _)| {
                reporter
                    .participants
                    .index(pk)
                    .is_none_or(|idx| !byzantine.contains(&usize::from(idx)))
            })
            .map(|(pk, by_view)| {
                let mut views: Vec<u64> = by_view.keys().map(|view| view.get()).collect();
                views.sort_unstable();
                let kinds: BTreeSet<&'static str> = by_view
                    .values()
                    .flatten()
                    .map(|activity| match activity {
                        Activity::ConflictingNotarize(_) => "conflicting_notarize",
                        Activity::ConflictingFinalize(_) => "conflicting_finalize",
                        Activity::NullifyFinalize(_) => "nullify_finalize",
                        _ => "unexpected",
                    })
                    .collect();
                (pk.as_ref().to_vec(), views, kinds)
            })
            .collect();
        offenders.sort_unstable();
        assert!(
            offenders.is_empty(),
            "Invariant violation: fault evidence against correct signers: {offenders:?}",
        );
    }

    // Invariant: no_vote_equivocation
    // A correct node cannot sign multiple payloads of the same vote kind in a
    // view, or both nullify and finalize in the same view.
    // Aggregate across all reporters to get a global view of who sent what.
    // Hash iteration may change which represented violation is reported first,
    // but detection of conflicts retained by Reporter is order-independent.
    //
    // Certificates are carriers of votes: for attributable schemes the signer
    // set embedded in a verified certificate is unforgeable proof that each
    // listed signer cast that vote, so those implicit votes join the same
    // sweep. This catches a double-sign whose second signature exists only
    // inside an aggregated certificate. Notarize+nullify by one signer in one
    // view is legal (timeout after notarizing) and is never flagged.
    //
    // Invariant: genesis_is_vote_free
    // Genesis (view 0) is implicitly finalized and voting begins at view 1,
    // so a correct signer can never produce a vote for view 0 and no quorum
    // certificate of any kind can exist there. Byzantine signers can sign
    // anything, so their view-0 votes are ignored. Checked inline below.
    let mut seen_nullify: HashMap<u64, HashSet<S::Name>> = HashMap::new();
    let mut seen_finalize: HashMap<u64, HashSet<S::Name>> = HashMap::new();
    let mut seen_notarize_payload: HashMap<(u64, S::Name), Sha256Digest> = HashMap::new();
    let mut seen_finalize_payload: HashMap<(u64, S::Name), Sha256Digest> = HashMap::new();
    let mut notarize_conflicts: BTreeMap<(u64, Vec<u8>), BTreeSet<Sha256Digest>> = BTreeMap::new();
    let mut finalize_conflicts: BTreeMap<(u64, Vec<u8>), BTreeSet<Sha256Digest>> = BTreeMap::new();
    let mut correct_vote_views: BTreeSet<(u64, Vec<u8>)> = BTreeSet::new();
    // The payloads each correct signer notarized in each view.
    let mut correct_notarize_views: BTreeMap<(u64, Vec<u8>), BTreeSet<Sha256Digest>> =
        BTreeMap::new();
    let mut correct_entry_votes: BTreeSet<(u64, Vec<u8>)> = BTreeSet::new();
    let mut correct_raw_notarize_payloads: BTreeMap<u64, BTreeSet<Sha256Digest>> = BTreeMap::new();
    let mut notarization_cert_payloads: BTreeMap<u64, BTreeSet<Sha256Digest>> = BTreeMap::new();
    let mut nullification_cert_views: BTreeSet<u64> = BTreeSet::new();
    let mut finalization_cert_payloads: BTreeMap<u64, BTreeSet<Sha256Digest>> = BTreeMap::new();
    for reporter in reporters {
        let correct = |pk: &S::Name| {
            reporter
                .participants
                .index(pk)
                .is_some_and(|idx| !byzantine.contains(&usize::from(idx)))
        };

        let notarizes = reporter.notarizes.lock();
        for (view, by_digest) in notarizes.iter() {
            for (digest, signers) in by_digest {
                for pk in signers {
                    if !correct(pk) {
                        continue;
                    }
                    assert!(
                        view.get() != 0,
                        "Invariant violation: correct signer {:?} has notarize vote at genesis view 0",
                        pk.as_ref()
                    );
                    correct_vote_views.insert((view.get(), pk.as_ref().to_vec()));
                    correct_notarize_views
                        .entry((view.get(), pk.as_ref().to_vec()))
                        .or_default()
                        .insert(*digest);
                    correct_raw_notarize_payloads
                        .entry(view.get())
                        .or_default()
                        .insert(*digest);
                    record_payload_conflict(
                        &mut seen_notarize_payload,
                        &mut notarize_conflicts,
                        view.get(),
                        pk,
                        *digest,
                    );
                }
            }
        }
        drop(notarizes);

        let nullifies = reporter.nullifies.lock();
        for (view, signers) in nullifies.iter() {
            for pk in signers {
                if correct(pk) {
                    assert!(
                        view.get() != 0,
                        "Invariant violation: correct signer {:?} has nullify vote at genesis view 0",
                        pk.as_ref()
                    );
                    correct_vote_views.insert((view.get(), pk.as_ref().to_vec()));
                    correct_entry_votes.insert((view.get(), pk.as_ref().to_vec()));
                    seen_nullify
                        .entry(view.get())
                        .or_default()
                        .insert(pk.clone());
                }
            }
        }
        drop(nullifies);

        // Also collapse across digests to track whether this signer finalized
        // anything in this view.
        let finalizes = reporter.finalizes.lock();
        for (view, by_digest) in finalizes.iter() {
            for (digest, signers) in by_digest {
                for pk in signers {
                    if !correct(pk) {
                        continue;
                    }
                    assert!(
                        view.get() != 0,
                        "Invariant violation: correct signer {:?} has finalize vote at genesis view 0",
                        pk.as_ref()
                    );
                    correct_vote_views.insert((view.get(), pk.as_ref().to_vec()));
                    correct_entry_votes.insert((view.get(), pk.as_ref().to_vec()));
                    seen_finalize
                        .entry(view.get())
                        .or_default()
                        .insert(pk.clone());
                    record_payload_conflict(
                        &mut seen_finalize_payload,
                        &mut finalize_conflicts,
                        view.get(),
                        pk,
                        *digest,
                    );
                }
            }
        }
        drop(finalizes);

        // Invariant: certificate_signers_vote_consistency
        // Fold each certificate's embedded signer set (attributable schemes
        // only) into the vote maps as implicit votes by the listed correct
        // signers, and reject any certificate recorded at genesis view 0.
        let max_participants = reporter.participants.len();
        let notarizations = reporter.notarizations.lock();
        for (view, notarization) in notarizations.iter() {
            let view = view.get();
            assert!(
                view != 0,
                "Invariant violation: notarization certificate at genesis view 0"
            );
            let payload = notarization.proposal.payload;
            notarization_cert_payloads
                .entry(view)
                .or_default()
                .insert(payload);
            let Some(signers) = get_signers::<S>(&notarization.certificate, max_participants)
            else {
                continue;
            };
            for signer in signers.iter() {
                let pk = reporter
                    .participants
                    .key(signer)
                    .expect("certificate signer must be a participant");
                if !correct(pk) {
                    continue;
                }
                correct_vote_views.insert((view, pk.as_ref().to_vec()));
                correct_notarize_views
                    .entry((view, pk.as_ref().to_vec()))
                    .or_default()
                    .insert(payload);
                record_payload_conflict(
                    &mut seen_notarize_payload,
                    &mut notarize_conflicts,
                    view,
                    pk,
                    payload,
                );
            }
        }
        drop(notarizations);

        let nullifications = reporter.nullifications.lock();
        for (view, nullification) in nullifications.iter() {
            let view = view.get();
            assert!(
                view != 0,
                "Invariant violation: nullification certificate at genesis view 0"
            );
            nullification_cert_views.insert(view);
            let Some(signers) = get_signers::<S>(&nullification.certificate, max_participants)
            else {
                continue;
            };
            for signer in signers.iter() {
                let pk = reporter
                    .participants
                    .key(signer)
                    .expect("certificate signer must be a participant");
                if !correct(pk) {
                    continue;
                }
                correct_vote_views.insert((view, pk.as_ref().to_vec()));
                correct_entry_votes.insert((view, pk.as_ref().to_vec()));
                seen_nullify.entry(view).or_default().insert(pk.clone());
            }
        }
        drop(nullifications);

        let finalizations = reporter.finalizations.lock();
        for (view, (finalization, _)) in finalizations.iter() {
            let view = view.get();
            assert!(
                view != 0,
                "Invariant violation: finalization certificate at genesis view 0"
            );
            let payload = finalization.proposal.payload;
            finalization_cert_payloads
                .entry(view)
                .or_default()
                .insert(payload);
            // The floor anchor's signers signed it before the run: their
            // finalize votes are not votes cast in it.
            if anchor.is_some_and(|anchor| anchor.proposal == finalization.proposal) {
                continue;
            }
            let Some(signers) = get_signers::<S>(&finalization.certificate, max_participants)
            else {
                continue;
            };
            for signer in signers.iter() {
                let pk = reporter
                    .participants
                    .key(signer)
                    .expect("certificate signer must be a participant");
                if !correct(pk) {
                    continue;
                }
                correct_vote_views.insert((view, pk.as_ref().to_vec()));
                correct_entry_votes.insert((view, pk.as_ref().to_vec()));
                seen_finalize.entry(view).or_default().insert(pk.clone());
                record_payload_conflict(
                    &mut seen_finalize_payload,
                    &mut finalize_conflicts,
                    view,
                    pk,
                    payload,
                );
            }
        }
        drop(finalizations);
    }

    // Invariant: no_finalized_view_nullified (all-observer certificate form)
    // The basic-invariant checker enforces this over extracted honest states,
    // but adversarial harnesses (Twins, ByzzFuzz, Mallory) extract only
    // correct observers there. Verified certificates retained by ANY observer
    // are unforgeable, so a nullification and a later-or-equal finalization
    // in the same term conflict regardless of which observer retained them.
    for &nullified in &nullification_cert_views {
        for &finalized in finalization_cert_payloads.keys() {
            assert!(
                !nullification_conflicts(nullified, finalized, term_length),
                "Invariant violation: view {nullified} is nullified but view {finalized} is finalized in the same term",
            );
        }
    }

    // Invariant: certificate_vote_quorum_intersection
    // A verified certificate proves >= quorum distinct signers cast its vote,
    // and a correct node never casts the opposing vote in the same view
    // (finalize vs nullify; a second notarize/finalize payload). At most
    // max_faults correct signers can therefore legally oppose any recorded
    // certificate. Exceeding that bound proves a correct node double-signed,
    // even for non-attributable schemes, without relying on certificate signer
    // identities.
    if let Some(first) = reporters.first() {
        let max_faults = bounds::max_faults(first.participants.len() as u32) as usize;
        for &view in finalization_cert_payloads.keys() {
            let opposing = seen_nullify.get(&view).map_or(0, |signers| signers.len());
            assert!(
                opposing <= max_faults,
                "Invariant violation: finalization certificate at view {view} coexists with {opposing} correct nullify signers (max {max_faults})"
            );
        }
        for &view in nullification_cert_views.iter() {
            let opposing = seen_finalize.get(&view).map_or(0, |signers| signers.len());
            assert!(
                opposing <= max_faults,
                "Invariant violation: nullification certificate at view {view} coexists with {opposing} correct finalize signers (max {max_faults})"
            );
        }
        let mut notarize_votes: HashMap<u64, HashMap<Sha256Digest, usize>> = HashMap::new();
        for ((view, _), payload) in seen_notarize_payload.iter() {
            *notarize_votes
                .entry(*view)
                .or_default()
                .entry(*payload)
                .or_default() += 1;
        }
        let mut finalize_votes: HashMap<u64, HashMap<Sha256Digest, usize>> = HashMap::new();
        for ((view, _), payload) in seen_finalize_payload.iter() {
            *finalize_votes
                .entry(*view)
                .or_default()
                .entry(*payload)
                .or_default() += 1;
        }
        let opposing_count = |votes: &HashMap<u64, HashMap<Sha256Digest, usize>>,
                              view: u64,
                              payload: &Sha256Digest| {
            votes.get(&view).map_or(0, |by_payload| {
                by_payload
                    .iter()
                    .filter(|(p, _)| *p != payload)
                    .map(|(_, count)| *count)
                    .sum::<usize>()
            })
        };
        for (&view, payloads) in notarization_cert_payloads.iter() {
            for payload in payloads {
                let opposing = opposing_count(&notarize_votes, view, payload);
                assert!(
                    opposing <= max_faults,
                    "Invariant violation: notarization certificate at view {view} coexists with {opposing} correct conflicting notarize signers (max {max_faults})"
                );
            }
        }
        for (&view, payloads) in finalization_cert_payloads.iter() {
            for payload in payloads {
                let opposing = opposing_count(&finalize_votes, view, payload);
                assert!(
                    opposing <= max_faults,
                    "Invariant violation: finalization certificate at view {view} coexists with {opposing} correct conflicting finalize signers (max {max_faults})"
                );
            }
        }
    }
    if let Some(((view, signer), payloads)) = notarize_conflicts.first_key_value() {
        panic!(
            "Invariant violation: correct signer notarized multiple payloads in view {view}: signer {signer:?} signed {payloads:?}; all conflicts: {notarize_conflicts:?}"
        );
    }
    if let Some(((view, signer), payloads)) = finalize_conflicts.first_key_value() {
        panic!(
            "Invariant violation: correct signer finalized multiple payloads in view {view}: signer {signer:?} signed {payloads:?}; all conflicts: {finalize_conflicts:?}"
        );
    }
    for (v, nullifiers) in &seen_nullify {
        if let Some(finalizers) = seen_finalize.get(v) {
            let mut equivocators: Vec<_> = nullifiers
                .intersection(finalizers)
                .map(|pk| pk.as_ref().to_vec())
                .collect();
            equivocators.sort_unstable();
            assert!(
                equivocators.is_empty(),
                "Invariant violation: vote equivocation in view {v}: {equivocators:?} both nullified and finalized",
            );
        }
    }

    // Invariant: same_term_finalize_after_nullify_requires_healing
    // (summary form of own_nullify_gates_same_term_finalize) A correct signer
    // that nullified view u may cast a finalize vote at a later view v of the
    // same term only if a healing finalization certificate is retained in
    // [u, v). A correct node's current view never decreases, so u < v implies
    // the nullify came first even without the append-only log. Unlike the
    // audit form this cannot see observation order, so any retained healing
    // evidence excuses the pair; same-view pairs stay with the unconditional
    // equivocation check above, and cross-term pairs need no healing.
    let mut unhealed: BTreeMap<(u64, u64), Vec<Vec<u8>>> = BTreeMap::new();
    for (&nullified_view, nullifiers) in seen_nullify.iter() {
        for (&finalized_view, finalizers) in seen_finalize.iter() {
            if nullified_view >= finalized_view
                || !nullification_conflicts(nullified_view, finalized_view, term_length)
            {
                continue;
            }
            if finalization_cert_payloads
                .range(nullified_view..finalized_view)
                .next()
                .is_some()
            {
                continue;
            }
            let mut offenders: Vec<_> = nullifiers
                .intersection(finalizers)
                .map(|pk| pk.as_ref().to_vec())
                .collect();
            if offenders.is_empty() {
                continue;
            }
            offenders.sort_unstable();
            unhealed.insert((nullified_view, finalized_view), offenders);
        }
    }
    if let Some(((nullified_view, finalized_view), offenders)) = unhealed.first_key_value() {
        panic!(
            "Invariant violation: correct signer finalized view {finalized_view} after nullifying view {nullified_view} in the same term without healing finalization: {offenders:?}; all violations: {unhealed:?}"
        );
    }

    // Invariant: correct_view_entry_requires_predecessor_certificate
    // Every vote attributed to a correct signer above view 1 proves that the
    // signer entered that view, which requires a value certificate at the
    // preceding view or a nullification advancing entry directly to it (the
    // next term start). Direct votes and signers exposed by attributable
    // certificates are both evidence of participation. The evidence is
    // required only in the aggregate certificate union: this does not infer
    // local possession, observation order, or signers for non-attributable
    // certificates.
    //
    // Source: the Simplex paper's view-transition protocol permits voting in a
    // new view only after leaving the prior view with a value or skip
    // certificate; the stable-leader extension advances a nullified view
    // directly to the next term ("Specification for View v", "Joining
    // Consensus").
    //
    // Under a nonzero optimistic lookahead a correct signer may cast a
    // mid-term notarize vote before entering its view. That vote is accepted
    // when the union holds an issuance-window anchor: a value certificate in
    // [optimistic_issuance_floor, v), or a genesis floor. The voter reports
    // that certificate in the synchronous step that publishes the vote or in
    // an earlier one, so the anchor is in the union whenever the vote is. The
    // signer's own vote at
    // v-1 is not required here: the voter hands each vote to the peers and to
    // its batcher together, and a crash or a view change can stop the batcher
    // before it reports the vote at v-1 while a peer still reports the vote at
    // v. The audit form in `check_fuzz_invariants` checks the parent evidence
    // and the order over each node's own log, which its batcher fills in
    // order. Nullify and finalize votes are never optimistic and keep the rule
    // above at every view. This is a necessary condition on the aggregate
    // union only.
    //
    // Term starts are never voted optimistically, except for a pipelined
    // handoff vote: under Handoff::Vote and a Scheduled elector, the incoming
    // leader of term start v casts its own notarize vote on v-1 held as
    // optimistic ancestry, so that vote is exempt while the leader's own
    // notarize at v-1 is in the union (an observed notarization at v-1 is
    // already entry evidence). Under per-request answers only a vote for a
    // candidate whose request its application answered with Vote is exempt.
    // Its nullify and finalize at v still need entry evidence, as do all other
    // signers' votes; a Dynamic elector never pipelines.
    let handoff_elector = reporters
        .first()
        .filter(|_| {
            matches!(handoff, Handoff::Vote(()))
                || block_relay::per_request_armed()
                || block_relay::any_node_votes_early()
        })
        .map(|first| {
            (
                elector.clone().build(&first.participants),
                &first.participants,
            )
        });
    let pipelined_handoff_vote = |view: u64, signer: &Vec<u8>| {
        let Some((built, participants)) = &handoff_elector else {
            return false;
        };
        if !is_term_start(view, term_length) {
            return false;
        }
        let Some(input) = <L::Elector as ElectorInstance<S>>::Mode::early() else {
            return false;
        };
        let leader = built.elect(Round::new(epoch, View::new(view)), input);
        participants
            .key(leader)
            .is_some_and(|key| key.as_ref() == signer.as_slice())
            && correct_notarize_views
                .get(&(view, signer.clone()))
                .is_some_and(|payloads| {
                    payloads.iter().all(|payload| {
                        block_relay::may_vote_early_for(handoff, signer, view, payload)
                    })
                })
            && correct_notarize_views.contains_key(&(view - 1, signer.clone()))
            && !correct_entry_votes.contains(&(view, signer.clone()))
    };
    let mut premature_votes = BTreeSet::new();
    for (view, signer) in &correct_vote_views {
        let view = *view;
        if view <= 1
            || value_progress_views.contains(&(view - 1))
            || entered_via_nullification(view, &nullified_views, term_length)
        {
            continue;
        }
        let allowed = !correct_entry_votes.contains(&(view, signer.clone()))
            && match optimistic_issuance_floor(view, term_length, optimistic_views) {
                None => pipelined_handoff_vote(view, signer),
                Some(floor) => {
                    floor == 0 || value_progress_views.range(floor..view).next().is_some()
                }
            };
        if !allowed {
            premature_votes.insert((view, signer.clone()));
        }
    }
    if let Some((view, signer)) = premature_votes.first() {
        panic!(
            "Invariant violation: correct signer {signer:?} voted in view {view} without entry evidence at predecessor view {} (optimistic lookahead {optimistic_views}); all violations: {premature_votes:?}",
            view - 1
        );
    }

    // Invariant: honest_leader_payload_coherence
    // When the uniquely derived leader is correct, all raw notarize votes from
    // correct participants and every observed notarization/certification
    // certificate in that view must concern one payload. A Byzantine, missing,
    // or conflicting leader is outside this predicate; conflicting leaders
    // have already been rejected by certificate_derived_leader_agreement.
    //
    // Source: the Simplex paper's proposal rule accepts a value from the
    // designated leader and its quorum-intersection safety proof excludes two
    // notarized non-dummy values. The instantiated voter round strengthens the
    // observable premise: its proposal is the leader's first notarize vote,
    // and its equivocation handling prevents a correct leader from supplying
    // multiple proposal payloads.
    let leader_is_correct = |leader: &S::Name| {
        reporters.first().is_some_and(|reporter| {
            reporter
                .participants
                .index(leader)
                .is_some_and(|idx| !byzantine.contains(&usize::from(idx)))
        })
    };
    let mut honest_leader_conflicts: BTreeMap<u64, BTreeSet<Sha256Digest>> = BTreeMap::new();
    for (&view, leader) in &leaders {
        if !leader_is_correct(leader) {
            continue;
        }
        let mut payloads = correct_raw_notarize_payloads
            .get(&view)
            .cloned()
            .unwrap_or_default();
        if let Some(certified) = notarization_cert_payloads.get(&view) {
            payloads.extend(certified);
        }
        if payloads.len() > 1 {
            honest_leader_conflicts.insert(view, payloads);
        }
    }
    if let Some((view, payloads)) = honest_leader_conflicts.first_key_value() {
        panic!(
            "Invariant violation: correct leader has conflicting proposal payloads in view {view}: {payloads:?}; all conflicts: {honest_leader_conflicts:?}"
        );
    }

    // Invariant: finalize_vote_requires_notarization
    // Every recorded finalize vote attributed to a correct signer must have a
    // matching (view, payload) notarization in the union of checked reporter
    // snapshots. For attributable schemes, finalization-certificate signers
    // are included as implicit votes, so their certificates are checked here
    // as well.
    // This checks global recorded evidence, not signer-local possession
    // or event ordering. Reporter merges Notarization and Certification, drops the
    // finalize parent, and retains only one notarization per view; therefore this
    // cannot check successful certification, exact proposal identity, or
    // overwritten history. Exact proposal agreement is checked if a finalization
    // certificate forms.
    let mut notarized: HashSet<(u64, Sha256Digest)> = HashSet::new();
    for reporter in reporters {
        let notarizations = reporter.notarizations.lock();
        for (view, notarization) in notarizations.iter() {
            notarized.insert((view.get(), notarization.proposal.payload));
        }
    }
    let mut unbacked: BTreeMap<(u64, Vec<u8>), Sha256Digest> = BTreeMap::new();
    for (key, payload) in &seen_finalize_payload {
        let (view, pk) = key;
        if !notarized.contains(&(*view, *payload)) {
            unbacked.insert((*view, pk.as_ref().to_vec()), *payload);
        }
    }
    if let Some(((view, signer), payload)) = unbacked.first_key_value() {
        panic!(
            "Invariant violation: finalize vote without notarization in view {view}: signer {signer:?} finalized {payload:?}; all violations: {unbacked:?}"
        );
    }

    check_certificate_leader_derivation(elector, term_length, reporters);
}

/// [`check_fuzz_invariants_at`] with the end of the logs as the only stop point.
#[cfg(test)]
fn check_fuzz_invariants<E, S, L>(
    term_length: TermLength,
    reporters: &[RecordingReporter<E, S, L, Sha256Digest>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    check_fuzz_invariants_at(term_length, reporters, &[]);
}

/// Checks invariants that require the append-only activity and automaton history
/// collected by the dedicated audit targets. Every reporter in this slice must
/// belong to a correct engine; adversarial observers remain available to the
/// separate vote/fault checker, but must not be passed to [`check`] as safety
/// observations. The timeout-trigger and certificate-backing invariants are
/// also judged at the stop points `stops` (see [`check_at_stops`]).
fn check_fuzz_invariants_at<E, S, L>(
    term_length: TermLength,
    reporters: &[RecordingReporter<E, S, L, Sha256Digest>],
    stops: &[Vec<usize>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    check_fuzz_invariants_at_from(None, term_length, None, reporters, stops);
}

/// [`check_fuzz_invariants_at`] for a run whose honest engines all started from
/// the finalized floor `anchor` (see [`FloorAnchor`]), or from genesis when it
/// is `None`. `handoff` is the run-wide handoff decision, which a log that
/// records no application result needs (see [`check_history`]); every
/// reporter that runs without it must record application results.
fn check_fuzz_invariants_at_from<E, S, L>(
    anchor: Option<&FloorAnchor>,
    term_length: TermLength,
    handoff: Option<Handoff<()>>,
    reporters: &[RecordingReporter<E, S, L, Sha256Digest>],
    stops: &[Vec<usize>],
) where
    E: CryptoRng + Send + Sync + 'static,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    type ApplicationProposal = (Round, (View, Sha256Digest), Sha256Digest);
    // Each certificate and each piece of evidence maps to the first stop point
    // whose log prefix holds it.
    type CertificateBacking = BTreeMap<(Proposal<Sha256Digest>, Option<Vec<Vec<u8>>>), usize>;
    type CertifyEvidence = BTreeMap<Vec<u8>, BTreeMap<(Round, Sha256Digest), usize>>;
    type AcceptanceEvidence = BTreeMap<Vec<u8>, BTreeMap<(Round, View, Sha256Digest), usize>>;

    #[cfg(test)]
    if planted(Plant::HistoryVoteWithoutEntry) {
        plant_vote_without_entry(reporters);
    }
    let correct_observers: HashSet<Vec<u8>> = reporters
        .iter()
        .map(|reporter| reporter.audit().observer().as_ref().to_vec())
        .collect();
    let mut notarization_history: BTreeMap<Round, BTreeSet<Proposal<Sha256Digest>>> =
        BTreeMap::new();
    let mut finalization_history: BTreeMap<Round, BTreeSet<Proposal<Sha256Digest>>> =
        BTreeMap::new();
    let mut context_leaders: BTreeMap<Round, BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut genesis_parent_digests: BTreeMap<Sha256Digest, Vec<u8>> = BTreeMap::new();
    let mut notarization_backing: CertificateBacking = BTreeMap::new();
    let mut finalization_backing: CertificateBacking = BTreeMap::new();
    let mut certify_evidence: CertifyEvidence = BTreeMap::new();
    let mut acceptance_evidence: AcceptanceEvidence = BTreeMap::new();

    for (reporter_index, reporter) in reporters.iter().enumerate() {
        let audit = reporter.audit();
        let observer = audit.observer();
        let participants = &reporter.inner().participants;
        let observer_idx = participants
            .index(observer)
            .expect("fuzz reporter observer must be a participant");
        let observer_bytes = observer.as_ref().to_vec();
        let events = audit.events();
        // An activity-only log holds no application result, so the checks that
        // read one as evidence judge only a log that records them.
        let application = audit.records_application();
        assert!(
            application || handoff.is_some(),
            "a log without application results is judged with the run's handoff decision (check_history)"
        );
        let log_stops = stops.get(reporter_index).map_or(&[][..], Vec::as_slice);
        let mut pending_stops = log_stops.iter().copied().peekable();
        // The lookahead this node's own engine runs: an engine without one
        // never votes ahead, whatever the other engines run.
        let optimistic_views =
            effective_lookahead(term_length, reporter.elector().terms().optimistic_views());

        let mut accepted_proposals: BTreeSet<ApplicationProposal> = BTreeSet::new();
        let mut rejected_proposals: BTreeSet<ApplicationProposal> = BTreeSet::new();
        let mut observed_notarizations: BTreeSet<Proposal<Sha256Digest>> = BTreeSet::new();
        let mut observed_nullifications: BTreeSet<Round> = BTreeSet::new();
        let mut successful_certifications: BTreeSet<(Round, Sha256Digest)> = BTreeSet::new();
        // Generation in which each certification was rejected, and every
        // generation that requested each certification. Requests are collected
        // up front: a use of a rejection from an earlier generation can precede
        // the repeated request that leaves the proposal pending.
        let mut failed_certifications: BTreeMap<(Round, Sha256Digest), u32> = BTreeMap::new();
        // A same-generation answer takes effect at the voter's consumption
        // trace, which is ordered with its own requests and vote traces.
        let mut effective_rejections: BTreeSet<(Round, Sha256Digest, u32)> = BTreeSet::new();
        let mut certify_requests: BTreeMap<(Round, Sha256Digest), BTreeSet<u32>> = BTreeMap::new();
        for recorded in &events {
            if let Event::Automaton(AutomatonEvent::CertifyRequested { round, payload }) =
                &recorded.event
            {
                certify_requests
                    .entry((*round, *payload))
                    .or_default()
                    .insert(recorded.generation);
            }
        }
        let mut reported_certifications: BTreeMap<Round, BTreeSet<Proposal<Sha256Digest>>> =
            BTreeMap::new();
        let mut local_finalizes: BTreeMap<Round, BTreeSet<Proposal<Sha256Digest>>> =
            BTreeMap::new();
        let mut certified_activity_views: BTreeSet<u64> = BTreeSet::new();
        let mut predecessor_evidence: BTreeSet<u64> = BTreeSet::new();
        let mut own_nullified: BTreeMap<u32, BTreeSet<Round>> = BTreeMap::new();
        // Finalization observations are durable, order-independent healing
        // evidence. Own Nullify reports are not durability-gated, so the
        // healing gate uses the incarnation-scoped `own_nullified` set.
        let mut observed_finalizations: BTreeSet<Round> = BTreeSet::new();
        let mut timeout_triggers: BTreeMap<u32, BTreeMap<Round, BTreeSet<&'static str>>> =
            BTreeMap::new();
        let mut trigger_observed_nullifications: BTreeMap<u32, BTreeSet<Round>> = BTreeMap::new();
        let mut trigger_observed_finalizations: BTreeMap<u32, BTreeSet<Round>> = BTreeMap::new();
        let mut trigger_successful_certifications: BTreeMap<u32, BTreeSet<Round>> = BTreeMap::new();
        let mut trigger_own_votes: BTreeMap<u32, BTreeSet<Round>> = BTreeMap::new();
        // Successful certifications and propose/verify acceptances, each with
        // the first stop point that holds it: the certificate-backing evidence.
        let mut certify_steps: BTreeMap<(Round, Sha256Digest), usize> = BTreeMap::new();
        let mut acceptance_steps: BTreeMap<(Round, View, Sha256Digest), usize> = BTreeMap::new();
        // Handoff candidates this node's application answered with Vote,
        // keyed by (round, payload) with the uncertified parent, and this
        // node's own notarize votes. Neither is incarnation-scoped: a
        // replayed vote follows its original decision in the log.
        let mut handoff_votes: BTreeMap<(Round, Sha256Digest), (View, Sha256Digest)> =
            BTreeMap::new();
        let mut own_notarized: BTreeSet<(Round, Sha256Digest)> = BTreeSet::new();
        // Optimistic entry evidence, not incarnation-scoped either: rounds
        // with an observed notarization or finalization certificate, and
        // rounds of this node's own notarize votes.
        let mut directly_notarized: BTreeSet<Round> = BTreeSet::new();
        let mut own_notarized_views: BTreeSet<Round> = BTreeSet::new();
        // This log's pipelined handoff votes, for the stranded count.
        let mut early_votes: Vec<Round> = Vec::new();

        // Resolves an attributable certificate's signer bitmap to participant
        // keys; `None` for non-attributable schemes.
        let signer_keys = |certificate: &<S as certificate::Verifier>::Certificate| {
            get_signers::<S>(certificate, participants.len()).map(|signers| {
                signers
                    .iter()
                    .map(|signer| {
                        participants
                            .key(signer)
                            .expect("certificate signer must be a participant")
                            .as_ref()
                            .to_vec()
                    })
                    .collect::<Vec<_>>()
            })
        };

        // Invariant: local_notarize_parent_gaps_are_nullified
        // Before a correct engine emits a notarize vote for a proposal at view
        // v with parent p, it must already have observed a nullification
        // covering every discarded view in (p, v): one nullification covers
        // its own view through the end of its term, and the covering
        // certificate may sit at the notarized parent itself. An engine
        // started from genesis retains every covering certificate. An engine
        // started from a finalized floor never notarizes a proposal whose
        // parent lies below its floor (FLOOR-NO-BELOW-PARENT in
        // `check_floor_invariants`), so every discarded view lies above the
        // floor, where the engine runs, and its covering certificate is in the
        // retained history too.
        //
        // Invariant: intra_term_proposals_never_skip
        // (local-vote form) A proposal at a view other than its term start
        // must extend exactly the preceding view, regardless of coverage.
        //
        // Source: Context's parent documentation states that skipping any view
        // without possessing its nullification could result in a fork; the
        // stable-leader extension advances a nullified view directly to the
        // next term. This is the per-node vote-history strengthening of the
        // certificate-graph chain_consistency invariant.
        let assert_parent_gap_nullified =
            |proposal: &Proposal<Sha256Digest>, observed: &BTreeSet<Round>| {
                let parent = proposal.parent.get();
                let view = proposal.round.view().get();
                // Parent ordering holds unconditionally; a view-0 notarize can
                // never satisfy it (no parent precedes genesis).
                assert!(
                    parent < view,
                    "Invariant violation: local notarize with parent {parent} not below view {view}: observer {observer_bytes:?}, proposal {proposal:?}"
                );
                assert!(
                    term_start(view, term_length) == view || parent + 1 == view,
                    "Invariant violation: local notarize skips a view inside its term: observer {observer_bytes:?}, proposal {proposal:?}"
                );
                let epoch = proposal.round.epoch();
                for skipped in parent.saturating_add(1)..view {
                    let covered = observed
                        .range(
                            Round::new(epoch, View::new(term_start(skipped, term_length)))
                                ..=Round::new(epoch, View::new(skipped)),
                        )
                        .next()
                        .is_some();
                    assert!(
                        covered,
                        "Invariant violation: local notarize skips view {skipped} without covering nullification: observer {observer_bytes:?}, proposal {proposal:?}"
                    );
                }
            };

        for (index, recorded) in events.iter().enumerate() {
            // A stop point that ends here judges the timeout triggers on the
            // log prefix before this event, as a full check run then would.
            let mut at_stop = false;
            while let Some(stop) = pending_stops.next_if(|&stop| stop <= index) {
                at_stop |= stop == index;
            }
            if at_stop && let Some(last) = index.checked_sub(1).map(|last| &events[last]) {
                check_timeout_triggers(
                    &observer_bytes,
                    last.generation,
                    term_length,
                    &timeout_triggers,
                    &own_nullified,
                    [
                        &trigger_observed_nullifications,
                        &trigger_observed_finalizations,
                        &trigger_successful_certifications,
                    ],
                    &trigger_own_votes,
                );
            }
            // The first stop point whose log prefix holds this event.
            let step = log_stops.partition_point(|&stop| stop <= index);

            // A durable restart re-reports journaled activities in their
            // original order under a new generation. Scope order-sensitive
            // state to that incarnation so replay does not appear to reverse
            // prior activity.
            let incarnation_own_nullified = own_nullified.entry(recorded.generation).or_default();
            let incarnation_timeout_triggers =
                timeout_triggers.entry(recorded.generation).or_default();
            let incarnation_trigger_observed_nullifications = trigger_observed_nullifications
                .entry(recorded.generation)
                .or_default();
            let incarnation_trigger_observed_finalizations = trigger_observed_finalizations
                .entry(recorded.generation)
                .or_default();
            let incarnation_trigger_successful_certifications = trigger_successful_certifications
                .entry(recorded.generation)
                .or_default();
            let incarnation_trigger_own_votes =
                trigger_own_votes.entry(recorded.generation).or_default();
            // Invariant: failed_certification_is_never_used
            // A consumed false verdict forbids requests on the rejected
            // proposal and its same-term descendants, including a next-term
            // request naming one as parent, and own notarize votes above the
            // rejected view or naming a rejected-term view as parent. The
            // proposal's own notarize vote may still be constructed after
            // the verdict. An own finalize in that term at or above the
            // rejected view, or a certify request for a same-term
            // descendant, requires certified ancestry, so a false answer is
            // enough to reject either within the same generation.
            //
            // Voter requests and notarize-broadcast traces share task order
            // with the failed-certification trace, which immediately precedes
            // the voter's false verdict. Without that trace, a same-generation
            // false answer cannot govern requests or notarize votes. A
            // rejection from an earlier generation counts only if no later
            // generation requested certification of that proposal again.
            // Closed and canceled results do not reject.
            // A finalization observed at or above the rejected view exempts
            // later actions. This log-order exemption cannot cover a request
            // dispatched before the voter reports a finalization in the same
            // on_end; current audited targets cannot pair a local false
            // verdict with that finalization-only parent path.
            //
            // Source: the Simplex Certification and Same-Term Vote Safety
            // rules, CertifiableAutomaton::certify's restart contract, and
            // the voter's certification_parent_ready and Round::certified.
            match &recorded.event {
                Event::VoterTrace {
                    kind,
                    round,
                    parent,
                } => {
                    let round = *round;
                    if *kind == VoterTraceKind::CertifyFailed {
                        let mut matched = false;
                        for (&(rejected_round, payload), &generation) in &failed_certifications {
                            if rejected_round == round && generation == recorded.generation {
                                effective_rejections.insert((rejected_round, payload, generation));
                                matched = true;
                            }
                        }
                        assert!(
                            matched,
                            "voter rejection trace without a false certification result"
                        );
                    } else {
                        for (&rejected, &failed) in &failed_certifications {
                            let in_rejected_term =
                                rejected_round_covers(rejected.0, round, term_length);
                            let covered_vote = match kind {
                                VoterTraceKind::Notarize => {
                                    (in_rejected_term && round.view() > rejected.0.view())
                                        || parent.as_ref().is_some_and(|parent| {
                                            rejected_round_covers(
                                                rejected.0,
                                                Round::new(round.epoch(), *parent),
                                                term_length,
                                            )
                                        })
                                }
                                VoterTraceKind::Finalize => in_rejected_term,
                                VoterTraceKind::CertifyFailed => unreachable!(),
                            };
                            if covered_vote
                                && !finalized_past_rejection(rejected.0, &observed_finalizations)
                                && ((*kind == VoterTraceKind::Finalize
                                    && failed == recorded.generation)
                                    || rejection_is_effective(
                                        rejected,
                                        failed,
                                        recorded.generation,
                                        &effective_rejections,
                                        &certify_requests,
                                    ))
                            {
                                panic!(
                                    "Invariant violation: failed certification used in vote: observer {observer_bytes:?}, rejected {rejected:?}, vote round {round:?}"
                                );
                            }
                        }
                    }
                }
                Event::Activity { valid: false, .. } => {}
                Event::Activity {
                    valid: true,
                    activity,
                } => {
                    if let Activity::Finalize(vote) = activity
                        && vote.signer() == observer_idx
                    {
                        for (&rejected, &failed) in &failed_certifications {
                            let round = vote.proposal.round;
                            if rejected_round_covers(rejected.0, round, term_length)
                                && !finalized_past_rejection(rejected.0, &observed_finalizations)
                                && (failed == recorded.generation
                                    || rejection_is_effective(
                                        rejected,
                                        failed,
                                        recorded.generation,
                                        &effective_rejections,
                                        &certify_requests,
                                    ))
                            {
                                panic!(
                                    "Invariant violation: failed certification used in vote: observer {observer_bytes:?}, rejected {rejected:?}, vote round {round:?}"
                                );
                            }
                        }
                    }
                    // The observer's own notarize vote for a term-start
                    // candidate its application answered with Vote on the
                    // immediately preceding view, held as its own notarize
                    // vote or an observed notarization. Such a vote precedes
                    // entry into its view. A false certification answer does
                    // not exclude it: the voter may construct this vote before
                    // consuming the answer, even if the batcher reports it later.
                    //
                    // A log without application results holds no Vote answer,
                    // so there a vote counts as a handoff vote when it has the
                    // shape of one (a term start on the immediately preceding
                    // view, held as its own notarize vote or an observed
                    // notarization), the observer is the leader its elector
                    // elects for that view, the elector pipelines a handoff
                    // (`Mode::early`), and the observer's handoff decision lets
                    // it vote early for that candidate
                    // (`block_relay::may_vote_early_for`: under per-request
                    // answers a recorded Vote answer, else its static decision).
                    let handoff_vote = match activity {
                        Activity::Notarize(vote)
                            if vote.signer() == observer_idx && application =>
                        {
                            handoff_votes
                                .get(&(vote.proposal.round, vote.proposal.payload))
                                .is_some_and(|&(parent_view, parent_payload)| {
                                    let parent_round =
                                        Round::new(vote.proposal.round.epoch(), parent_view);
                                    parent_view == vote.proposal.parent
                                        && parent_view.get() + 1 == vote.proposal.round.view().get()
                                        && (own_notarized.contains(&(parent_round, parent_payload))
                                            || observed_notarizations.iter().any(|proposal| {
                                                proposal.round == parent_round
                                                    && proposal.payload == parent_payload
                                            }))
                                })
                        }
                        Activity::Notarize(vote) if vote.signer() == observer_idx => {
                            let view = vote.proposal.round.view().get();
                            let parent_round =
                                Round::new(vote.proposal.round.epoch(), vote.proposal.parent);
                            is_term_start(view, term_length)
                                && vote.proposal.parent.get() + 1 == view
                                && (own_notarized_views.contains(&parent_round)
                                    || observed_notarizations
                                        .iter()
                                        .any(|proposal| proposal.round == parent_round))
                                && handoff.is_some_and(|handoff| {
                                    block_relay::may_vote_early_for(
                                        handoff,
                                        &observer_bytes,
                                        view,
                                        &vote.proposal.payload,
                                    )
                                })
                                && <L::Elector as ElectorInstance<S>>::Mode::early().is_some_and(
                                    |input| {
                                        reporter.elector().elect(vote.proposal.round, input)
                                            == observer_idx
                                    },
                                )
                        }
                        _ => false,
                    };

                    // These sets are deliberately updated while walking the
                    // append-only log so later checks establish prior local
                    // observation rather than eventual or cross-node evidence.
                    match activity {
                        Activity::Notarization(certificate) => {
                            observed_notarizations.insert(certificate.proposal.clone());
                        }
                        Activity::Nullification(certificate) => {
                            observed_nullifications.insert(certificate.round());
                            incarnation_trigger_observed_nullifications.insert(certificate.round());
                        }
                        // An own notarize vote may run up to the optimistic
                        // lookahead ahead of the current view (the admission
                        // window), so it only proves the node reached that
                        // many views below it; a pipelined handoff vote is
                        // admitted from anywhere in the outgoing term, so it
                        // proves only that term's start. Nullify and finalize
                        // votes never run ahead.
                        Activity::Notarize(vote) if vote.signer() == observer_idx => {
                            let round = vote.proposal.round;
                            let reached = if handoff_vote {
                                View::new(term_start(
                                    round.view().get().saturating_sub(1),
                                    term_length,
                                ))
                            } else {
                                round.view().saturating_sub(optimistic_views)
                            };
                            incarnation_trigger_own_votes
                                .insert(Round::new(round.epoch(), reached));
                        }
                        Activity::Nullify(vote) if vote.signer() == observer_idx => {
                            incarnation_trigger_own_votes.insert(vote.round);
                        }
                        Activity::Finalize(vote) if vote.signer() == observer_idx => {
                            incarnation_trigger_own_votes.insert(vote.proposal.round);
                        }
                        _ => {}
                    }

                    match activity {
                        Activity::Notarization(certificate)
                        | Activity::Certification(certificate) => {
                            notarization_history
                                .entry(certificate.proposal.round)
                                .or_default()
                                .insert(certificate.proposal.clone());
                        }
                        Activity::Finalization(certificate) => {
                            finalization_history
                                .entry(certificate.proposal.round)
                                .or_default()
                                .insert(certificate.proposal.clone());
                        }
                        _ => {}
                    }

                    match activity {
                        Activity::Notarize(vote) if vote.signer() == observer_idx => {
                            let matches_vote =
                                |(round, (parent_view, _), payload): &ApplicationProposal| {
                                    *round == vote.proposal.round
                                        && *parent_view == vote.proposal.parent
                                        && *payload == vote.proposal.payload
                                };

                            // Invariant: local_notarize_requires_application_acceptance
                            // Every notarize vote produced by a correct local engine
                            // must follow a successful proposal construction or a
                            // successful verification for the same round, parent view,
                            // and payload under at least one full parent context.
                            // Application outcomes retain both the parent view and
                            // digest. The signed Proposal exposes only the parent view,
                            // so a rejection under one parent digest cannot invalidate
                            // an acceptance under another digest with the same view.
                            //
                            // Source: the Automaton contract says returning a proposal
                            // commits the proposer to accepting it, while the
                            // instantiated voter's proposal lifecycle and round code
                            // require a Verified proposal before constructing a
                            // notarize vote.
                            if application && !accepted_proposals.iter().any(matches_vote) {
                                let rejected_contexts: BTreeSet<_> = rejected_proposals
                                    .iter()
                                    .filter(|proposal| matches_vote(proposal))
                                    .map(|(_, parent, _)| *parent)
                                    .collect();
                                panic!(
                                    "Invariant violation: local notarize without successful propose/verify: observer {observer_bytes:?}, proposal {:?}, rejected parent contexts {rejected_contexts:?}",
                                    vote.proposal
                                );
                            }
                            assert_parent_gap_nullified(&vote.proposal, &observed_nullifications);
                        }
                        Activity::Certification(certificate) => {
                            let key = (certificate.proposal.round, certificate.proposal.payload);

                            // Invariant: certification_activity_requires_successful_result
                            // A Certification activity denotes this node's successful
                            // local decision, so it must be backed by a true automaton
                            // result for the same (round, payload).
                            //
                            // Source: Activity::Certification is documented as a
                            // locally certified notarization, and the instantiated
                            // protocol's "Certification" section reports it only
                            // after CertifiableAutomaton::certify returns true.
                            assert!(
                                !application || successful_certifications.contains(&key),
                                "Invariant violation: successful certification activity without a true automaton result: observer {observer_bytes:?}, proposal {:?}",
                                certificate.proposal
                            );
                            reported_certifications
                                .entry(certificate.proposal.round)
                                .or_default()
                                .insert(certificate.proposal.clone());
                        }
                        Activity::Finalize(vote) if vote.signer() == observer_idx => {
                            let key = (vote.proposal.round, vote.proposal.payload);

                            // Invariant: local_finalize_requires_successful_certification
                            // A correct local engine may finalize a proposal only after
                            // its own automaton returned true for exactly that
                            // (round, payload). Closed, canceled, pending, and false
                            // certification do not authorize a finalize vote.
                            //
                            // Source: the instantiated protocol's "Certification"
                            // section and voter round construction require successful
                            // certification after notarization before finalizing,
                            // including for the node's own proposal.
                            assert!(
                                !application || successful_certifications.contains(&key),
                                "Invariant violation: local finalize without successful certification: observer {observer_bytes:?}, proposal {:?}",
                                vote.proposal
                            );

                            // Invariant: local_finalize_requires_matching_notarization
                            // Before a correct engine emits its finalize vote, its
                            // own history must contain a notarization certificate
                            // for the identical full proposal, including the parent.
                            // This intentionally applies to locally signed Finalize
                            // activities, not received Finalization certificates,
                            // which may be learned without the underlying
                            // notarization being reported locally.
                            //
                            // Source: the instantiated voter round's
                            // construct_finalize path requires a stored
                            // notarization and finalizes that notarization's exact
                            // proposal.
                            assert!(
                                observed_notarizations.contains(&vote.proposal),
                                "Invariant violation: local finalize without prior matching notarization: observer {observer_bytes:?}, proposal {:?}",
                                vote.proposal
                            );
                            local_finalizes
                                .entry(vote.proposal.round)
                                .or_default()
                                .insert(vote.proposal.clone());
                        }
                        _ => {}
                    }

                    match activity {
                        Activity::Notarize(vote) if vote.signer() == observer_idx => {
                            // Invariant: own_nullify_is_terminal_for_view_participation
                            // Once a correct engine abandons a view with its own
                            // nullify vote, it must never sign a notarize vote for
                            // that view. The reverse order (notarize, then time
                            // out and nullify) is legal and never flagged.
                            //
                            // Source: the Simplex paper's dummy-vote rule (after
                            // voting for the dummy block a player never votes for
                            // the leader block of that iteration). The voter round
                            // permanently refuses notarize construction once
                            // broadcast_nullify is set.
                            assert!(
                                !incarnation_own_nullified.contains(&vote.proposal.round),
                                "Invariant violation: local notarize after own nullify: observer {observer_bytes:?}, proposal {:?}",
                                vote.proposal
                            );

                            // Invariant: local_view_entry_requires_certified_predecessor
                            // A correct engine can enter view v only through a
                            // finalization or successful certification of view
                            // v-1, or through an observed nullification that
                            // advances entry directly to v (the next term
                            // start), each reported before any view-v vote can
                            // exist. A bare notarization does not advance the
                            // view, and a nullification inside a stable term
                            // never authorizes the immediately following view.
                            //
                            // Source: the Simplex view-transition rule (leave a
                            // view only with a value or skip certificate),
                            // strengthened by this implementation's
                            // "Notarizations advance the view if-and-only-if the
                            // application certifies them" and the stable-leader
                            // rule that nullification advances to the next term.
                            //
                            // Under this engine's nonzero optimistic lookahead
                            // a mid-term notarize vote may instead precede
                            // entry, as the voter's issuance window allows:
                            // this log must already hold an anchor (an observed
                            // notarization or finalization in
                            // [optimistic_issuance_floor, v), or a genesis
                            // floor) and evidence for the immediate parent
                            // (this node's own notarize at v-1, or an observed
                            // certificate there). The vote itself is recorded
                            // only after this check, so it cannot justify
                            // itself. A rejected certification of the parent
                            // is not excluded, for the reason given at
                            // `handoff_vote`. Term starts are never voted
                            // optimistically, except for a pipelined handoff
                            // vote (`handoff_vote` above): the incoming
                            // leader's own notarize at term start v on v-1
                            // held as optimistic ancestry. Nullify votes still
                            // need entry evidence: the nullify arm below always
                            // runs, as nullify votes are current-view-only, and
                            // the current view still advances only on
                            // certification, finalization, or a nullification.
                            // Mid-term finalize votes and certifications need
                            // the preceding view certified or finalized
                            // locally, checked where they are reported.
                            let view = vote.proposal.round.view().get();
                            if view >= 2 {
                                let epoch = vote.proposal.round.epoch();
                                let entry_evidence = predecessor_evidence.contains(&(view - 1))
                                    || entered_round_via_nullification(
                                        view,
                                        epoch,
                                        &observed_nullifications,
                                        term_length,
                                    );
                                if !entry_evidence && handoff_vote {
                                    reach::record(EARLY_HANDOFF_VOTE);
                                    early_votes.push(vote.proposal.round);
                                } else if !entry_evidence {
                                    reach::record(OPTIMISTIC_VOTE);
                                }
                                let entered = entry_evidence || handoff_vote;
                                let issuance =
                                    optimistic_issuance_floor(view, term_length, optimistic_views)
                                        .map(|floor| {
                                            let parent = Round::new(epoch, View::new(view - 1));
                                            let anchored = floor == 0
                                                || directly_notarized
                                                    .range(
                                                        Round::new(epoch, View::new(floor))
                                                            ..vote.proposal.round,
                                                    )
                                                    .next()
                                                    .is_some();
                                            let parent_held = own_notarized_views.contains(&parent)
                                                || directly_notarized.contains(&parent);
                                            (floor, anchored, parent_held)
                                        });
                                assert!(
                                    entered
                                        || issuance.is_some_and(|(_, anchored, parent_held)| {
                                            anchored && parent_held
                                        }),
                                    "Invariant violation: local notarize without entry evidence for view {view}: observer {observer_bytes:?}, proposal {:?}, optimistic lookahead {optimistic_views}, (issuance floor, anchored, parent held) {issuance:?}",
                                    vote.proposal
                                );
                            }
                            own_notarized.insert((vote.proposal.round, vote.proposal.payload));
                            own_notarized_views.insert(vote.proposal.round);
                        }
                        Activity::Nullify(vote) if vote.signer() == observer_idx => {
                            if own_notarized_views.contains(&vote.round) {
                                reach::record(NULLIFY_AFTER_NOTARIZE);
                            }
                            // Invariant: local_view_entry_requires_certified_predecessor
                            // (see the notarize arm above; nullify votes are
                            // current-view-only in the voter).
                            let view = vote.round.view().get();
                            if view >= 2 {
                                assert!(
                                    predecessor_evidence.contains(&(view - 1))
                                        || entered_round_via_nullification(
                                            view,
                                            vote.round.epoch(),
                                            &observed_nullifications,
                                            term_length,
                                        ),
                                    "Invariant violation: local nullify without entry evidence for view {view}: observer {observer_bytes:?}, round {:?}",
                                    vote.round
                                );
                            }
                            incarnation_own_nullified.insert(vote.round);
                        }
                        Activity::Finalize(vote) if vote.signer() == observer_idx => {
                            // Invariant: own_nullify_gates_same_term_finalize
                            // Inside one term, a correct engine that abandoned a
                            // view with its own nullify vote may finalize a
                            // later view of that term only after observing a
                            // finalization that heals exactly that gap: at or
                            // above the abandoned view and strictly below the
                            // view being finalized. A finalization at or above
                            // the finalize view is no evidence the gap healed.
                            // A nullify in an earlier term needs no healing
                            // (entry moved through a term boundary), and
                            // same-view nullify+finalize is already fault
                            // evidence.
                            let view = vote.proposal.round.view().get();
                            let epoch = vote.proposal.round.epoch();

                            if view >= 1
                                && let Some(nullified) = incarnation_own_nullified
                                    .range(
                                        Round::new(epoch, View::new(term_start(view, term_length)))
                                            ..Round::new(epoch, View::new(view)),
                                    )
                                    .next_back()
                            {
                                let healed = observed_finalizations
                                    .range(*nullified..Round::new(epoch, View::new(view)))
                                    .next()
                                    .is_some();
                                assert!(
                                    healed,
                                    "Invariant violation: local finalize after own same-term nullify without healing finalization: observer {observer_bytes:?}, nullified {nullified:?}, proposal {:?}",
                                    vote.proposal
                                );
                            }

                            // Invariant: local_finalize_requires_certified_predecessor
                            // A correct engine finalizes a mid-term view only
                            // after certifying or finalizing the preceding view
                            // locally, whatever its optimistic lookahead: the
                            // voter's construct_finalize gates on the explicit
                            // ancestry of the previous view in the term, so a
                            // notarize vote cast ahead never takes its finalize
                            // vote along. Term starts are exempt: a recovered
                            // term-start notarization may be certified and
                            // finalized without the predecessor's certificate.
                            if view >= 2 && !is_term_start(view, term_length) {
                                assert!(
                                    predecessor_evidence.contains(&(view - 1)),
                                    "Invariant violation: local finalize without certified predecessor for mid-term view {view}: observer {observer_bytes:?}, proposal {:?}",
                                    vote.proposal
                                );
                            }
                        }
                        Activity::Notarization(certificate) => {
                            directly_notarized.insert(certificate.proposal.round);
                            first_step(
                                &mut notarization_backing,
                                (
                                    certificate.proposal.clone(),
                                    signer_keys(&certificate.certificate),
                                ),
                                step,
                            );
                        }
                        Activity::Certification(certificate) => {
                            let view = certificate.proposal.round.view().get();
                            // Invariant: local_certification_requires_certified_predecessor
                            // The same gate holds for the certification itself
                            // (certification_parent_ready): only this node's
                            // successful certification is reported, and a
                            // mid-term proposal is certified only after the
                            // preceding view is certified or finalized locally.
                            assert!(
                                view < 2
                                    || is_term_start(view, term_length)
                                    || predecessor_evidence.contains(&(view - 1)),
                                "Invariant violation: local certification without certified predecessor for mid-term view {view}: observer {observer_bytes:?}, proposal {:?}",
                                certificate.proposal
                            );
                            directly_notarized.insert(certificate.proposal.round);
                            predecessor_evidence.insert(view);
                            certified_activity_views.insert(view);
                            first_step(
                                &mut notarization_backing,
                                (
                                    certificate.proposal.clone(),
                                    signer_keys(&certificate.certificate),
                                ),
                                step,
                            );
                        }
                        Activity::Finalization(certificate) => {
                            let view = certificate.proposal.round.view().get();
                            directly_notarized.insert(certificate.proposal.round);
                            predecessor_evidence.insert(view);
                            certified_activity_views.insert(view);
                            observed_finalizations.insert(certificate.proposal.round);
                            incarnation_trigger_observed_finalizations
                                .insert(certificate.proposal.round);
                            first_step(
                                &mut finalization_backing,
                                (
                                    certificate.proposal.clone(),
                                    signer_keys(&certificate.certificate),
                                ),
                                step,
                            );
                        }
                        _ => {}
                    }
                }
                Event::Automaton(event) => {
                    if let AutomatonEvent::PrepareCompleted {
                        context,
                        outcome: Completion::Returned(Handoff::Vote(payload)),
                    } = event
                        && &context.leader == observer
                        && is_term_start(context.round.view().get(), term_length)
                    {
                        handoff_votes.insert((context.round, *payload), context.parent);
                    }
                    match event {
                        AutomatonEvent::PrepareRequested { context }
                        | AutomatonEvent::ProposeRequested { context }
                        | AutomatonEvent::VerifyRequested { context, .. } => {
                            context_leaders
                                .entry(context.round)
                                .or_default()
                                .insert(context.leader.as_ref().to_vec());
                            // The recorded parent omits its epoch; the audited fuzz
                            // targets are single-epoch, so it matches the child epoch.
                            let parent = (
                                Round::new(context.round.epoch(), context.parent.0),
                                context.parent.1,
                            );

                            for (&rejected, &failed) in &failed_certifications {
                                let direct_parent = parent == rejected;
                                let same_term_descendant = context.round.epoch()
                                    == rejected.0.epoch()
                                    && context.round.view() > rejected.0.view()
                                    && term_of(context.round.view().get(), term_length)
                                        == term_of(rejected.0.view().get(), term_length);
                                let parent_descendant =
                                    rejected_round_covers(rejected.0, parent.0, term_length)
                                        && parent.0.view() > rejected.0.view();
                                if (direct_parent || same_term_descendant || parent_descendant)
                                    && !finalized_past_rejection(
                                        rejected.0,
                                        &observed_finalizations,
                                    )
                                    && rejection_is_effective(
                                        rejected,
                                        failed,
                                        recorded.generation,
                                        &effective_rejections,
                                        &certify_requests,
                                    )
                                {
                                    panic!(
                                        "Invariant violation: failed certification used as parent: observer {observer_bytes:?}, rejected {rejected:?}, child round {:?}, rejected in generation {failed}, used in generation {}",
                                        context.round, recorded.generation
                                    );
                                }
                            }
                        }
                        AutomatonEvent::CertifyRequested { round, .. } => {
                            for (&rejected, &failed) in &failed_certifications {
                                if rejected_round_covers(rejected.0, *round, term_length)
                                    && round.view() > rejected.0.view()
                                    && !finalized_past_rejection(
                                        rejected.0,
                                        &observed_finalizations,
                                    )
                                    && (failed == recorded.generation
                                        || rejection_is_effective(
                                            rejected,
                                            failed,
                                            recorded.generation,
                                            &effective_rejections,
                                            &certify_requests,
                                        ))
                                {
                                    panic!(
                                        "Invariant violation: failed certification used in certify request: observer {observer_bytes:?}, rejected {rejected:?}, requested {round:?}"
                                    );
                                }
                            }
                        }
                        _ => {}
                    }

                    match event {
                        AutomatonEvent::PrepareRequested { context }
                        | AutomatonEvent::ProposeRequested { context } => {
                            // Invariant: only_the_elected_leader_requests_a_proposal
                            // A correct node asks its application to construct a
                            // proposal only when that node is the leader named in the
                            // consensus context.
                            //
                            // Source: the Simplex paper permits only the designated
                            // leader to propose in a view. The instantiated voter
                            // exposes that decision through Context::leader before
                            // calling Automaton::propose.
                            assert_eq!(
                                &context.leader,
                                observer,
                                "Invariant violation: non-leader requested proposal in round {:?}: observer {observer_bytes:?}, leader {:?}",
                                context.round,
                                context.leader.as_ref()
                            );
                        }
                        AutomatonEvent::ProposeCompleted {
                            context,
                            outcome: Completion::Returned(payload),
                        }
                        | AutomatonEvent::PrepareCompleted {
                            context,
                            outcome:
                                Completion::Returned(Handoff::Vote(payload) | Handoff::Stage(payload)),
                        } => {
                            accepted_proposals.insert((context.round, context.parent, *payload));
                        }
                        AutomatonEvent::ProposeCompleted {
                            context,
                            outcome: Completion::Closed,
                        } => {
                            incarnation_timeout_triggers
                                .entry(context.round)
                                .or_default()
                                .insert("dropped propose");
                        }
                        AutomatonEvent::VerifyCompleted {
                            context,
                            payload,
                            outcome: Completion::Returned(result),
                        } => {
                            let key = (context.round, context.parent, *payload);
                            if *result {
                                accepted_proposals.insert(key);
                            } else {
                                rejected_proposals.insert(key);
                                incarnation_timeout_triggers
                                    .entry(context.round)
                                    .or_default()
                                    .insert("verify false");
                            }
                        }
                        AutomatonEvent::CertifyCompleted {
                            round,
                            payload,
                            outcome: Completion::Returned(result),
                        } => {
                            let key = (*round, *payload);
                            if *result {
                                successful_certifications.insert(key);
                                first_step(&mut certify_steps, key, step);
                                incarnation_trigger_successful_certifications.insert(*round);
                            } else {
                                failed_certifications.insert(key, recorded.generation);
                                incarnation_timeout_triggers
                                    .entry(*round)
                                    .or_default()
                                    .insert("certify false");
                            }
                        }
                        _ => {}
                    }

                    match event {
                        AutomatonEvent::PrepareRequested { context }
                        | AutomatonEvent::ProposeRequested { context }
                        | AutomatonEvent::VerifyRequested { context, .. } => {
                            // Invariant: own_nullify_is_terminal_for_view_participation
                            // A correct engine never dispatches proposal
                            // construction or verification for a view it already
                            // abandoned with its own nullify vote. Certification
                            // is exempt: it legally continues after a nullify.
                            assert!(
                                !incarnation_own_nullified.contains(&context.round),
                                "Invariant violation: application request after own nullify: observer {observer_bytes:?}, round {:?}",
                                context.round
                            );

                            let (parent_view, parent_digest) = context.parent;
                            let child_view = context.round.view().get();
                            // Invariant: context_parent_precedes_child
                            // Parent ordering holds unconditionally, even when
                            // the child sits at a term start where the
                            // sequential-parent rule below would not bind. A
                            // view-0 context can never satisfy it (no parent
                            // precedes genesis).
                            assert!(
                                parent_view.get() < child_view,
                                "Invariant violation: context parent {parent_view:?} not below child round {:?}: observer {observer_bytes:?}",
                                context.round
                            );
                            // Invariant: intra_term_proposals_never_skip
                            // (context form) A context at a view other than its
                            // term start must extend exactly the preceding
                            // view, even when the context never becomes a vote.
                            assert!(
                                term_start(child_view, term_length) == child_view
                                    || parent_view.get() + 1 == child_view,
                                "Invariant violation: mid-term context skips views: observer {observer_bytes:?}, parent view {parent_view:?}, child round {:?}",
                                context.round
                            );
                            // Genesis parents are compared across nodes below.
                            // Scoped to the single-epoch audit targets (the
                            // recorded parent omits its epoch).
                            if parent_view.get() == 0 {
                                genesis_parent_digests
                                    .entry(parent_digest)
                                    .or_insert_with(|| observer_bytes.clone());
                            }
                        }
                        _ => {}
                    }

                    match event {
                        AutomatonEvent::VerifyRequested { context, .. } => {
                            // Invariant: verify_requested_only_for_foreign_leader
                            // A correct node never asks its application to verify
                            // in a round it leads: the leader's own payload is
                            // committed through propose, and the voter round
                            // structurally excludes the leader signer from
                            // verification.
                            assert!(
                                &context.leader != observer,
                                "Invariant violation: verify requested in own leadership round {:?}: observer {observer_bytes:?}",
                                context.round
                            );
                        }
                        AutomatonEvent::PrepareRequested { context }
                        | AutomatonEvent::ProposeRequested { context } => {
                            // Invariant: proposer_never_skips_own_certified_view
                            // A proposer's parent selection stops at the highest
                            // locally certified view, so no Certification or
                            // Finalization already in its log may fall strictly
                            // between the chosen parent and the proposal view.
                            // Verification contexts are exempt: a leader may
                            // legitimately choose a lower parent than this
                            // node's local certification.
                            //
                            // Source: Forced Inclusion (tail-forking resistance):
                            // without a nullification certificate no future
                            // leader can skip a certified view, and the voter's
                            // find_parent stops at the first certified view.
                            let parent_view = context.parent.0.get();
                            let child_view = context.round.view().get();
                            if let Some(&skipped) = certified_activity_views
                                .range(parent_view.saturating_add(1)..child_view)
                                .next()
                            {
                                panic!(
                                    "Invariant violation: proposer skips locally certified view {skipped}: observer {observer_bytes:?}, parent view {parent_view}, child round {:?}",
                                    context.round
                                );
                            }
                        }
                        AutomatonEvent::ProposeCompleted {
                            context,
                            outcome: Completion::Returned(payload),
                        }
                        | AutomatonEvent::PrepareCompleted {
                            context,
                            outcome:
                                Completion::Returned(Handoff::Vote(payload) | Handoff::Stage(payload)),
                        } => {
                            first_step(
                                &mut acceptance_steps,
                                (context.round, context.parent.0, *payload),
                                step,
                            );
                        }
                        AutomatonEvent::VerifyCompleted {
                            context,
                            payload,
                            outcome: Completion::Returned(true),
                        } => {
                            first_step(
                                &mut acceptance_steps,
                                (context.round, context.parent.0, *payload),
                                step,
                            );
                        }
                        _ => {}
                    }
                }
            }
        }

        for round in &early_votes {
            let parent = round.view().get() - 1;
            if observed_nullifications.iter().any(|nullified| {
                nullified.epoch() == round.epoch()
                    && nullification_covers(nullified.view().get(), parent, term_length)
            }) {
                reach::record(STRANDED_EARLY_VOTE);
            }
        }

        // Invariant: timeout_triggers_make_progress, at the end of the log.
        if let Some(last) = events.last() {
            check_timeout_triggers(
                &observer_bytes,
                last.generation,
                term_length,
                &timeout_triggers,
                &own_nullified,
                [
                    &trigger_observed_nullifications,
                    &trigger_observed_finalizations,
                    &trigger_successful_certifications,
                ],
                &trigger_own_votes,
            );
        }

        // Invariant: certification_finalize_exact_proposal_coherence
        // When a correct reporter retains both its successful Certification
        // activity and its own finalize vote for a round, the full proposals
        // must match, including the parent. Observation order is deliberately
        // irrelevant because the batcher and voter share the Reporter.
        //
        // Source: the instantiated protocol's "Certification" section permits a
        // finalize vote only for the notarized proposal accepted by the
        // certification decision; Proposal signatures commit to the parent.
        for (round, finalizes) in &local_finalizes {
            let Some(certifications) = reported_certifications.get(round) else {
                continue;
            };
            for proposal in finalizes {
                assert!(
                    certifications.contains(proposal),
                    "Invariant violation: certification/finalize proposal mismatch in round {round:?}: observer {observer_bytes:?}, certifications {certifications:?}, finalize {proposal:?}"
                );
            }
        }

        certify_evidence.insert(observer_bytes.clone(), certify_steps);
        acceptance_evidence.insert(observer_bytes, acceptance_steps);
    }

    check_exact_proposals(reporters, &correct_observers);

    // Extended invariant observation:
    // - no_conflicting_quorum_notarizations
    // - no_conflicting_quorum_finalizations
    //
    // The append-only history closes the summary Reporter's overwrite gap:
    // every valid certificate retained at a round participates, rather than
    // only the last certificate stored in each per-view map.
    //
    // Source: the Simplex paper's quorum-intersection lemmas exclude two
    // conflicting value certificates in one view. The instantiated
    // protocol's notarization and finalization certificates commit to the full
    // proposal, including its parent.
    if let Some((round, proposals)) = notarization_history
        .iter()
        .find(|(_, proposals)| proposals.len() > 1)
    {
        panic!(
            "Invariant violation: conflicting notarization history in round {round:?}: {proposals:?}"
        );
    }
    if let Some((round, proposals)) = finalization_history
        .iter()
        .find(|(_, proposals)| proposals.len() > 1)
    {
        panic!(
            "Invariant violation: conflicting finalization history in round {round:?}: {proposals:?}"
        );
    }

    // Invariant: automaton_context_leaders_agree
    // Every correct engine that requests application work for the same round
    // must name the same elected leader. Missing contexts are ignored.
    //
    // Source: the Simplex paper assumes one designated leader per view, and the
    // instantiated elector contract requires all honest participants to agree
    // on the elected participant.
    if let Some((round, leaders)) = context_leaders
        .iter()
        .find(|(_, leaders)| leaders.len() > 1)
    {
        panic!(
            "Invariant violation: correct automaton contexts disagree on leader in round {round:?}: {leaders:?}"
        );
    }

    // Invariant: stable_term_context_leader_constancy
    // Application contexts inside one leader term must all name the same
    // leader: a term has exactly one leader, and only a term boundary may
    // rotate it. Terms are grouped per epoch with the same independent term
    // arithmetic as the coverage checks.
    let mut term_context_leaders: BTreeMap<(u64, u64), (Round, Vec<u8>)> = BTreeMap::new();
    for (round, leaders) in &context_leaders {
        let view = round.view().get();
        if view == 0 {
            continue;
        }
        let leader = leaders
            .first()
            .expect("context leader sets are non-empty by construction");
        match term_context_leaders.entry((round.epoch().get(), (view - 1) / term_length.get())) {
            Entry::Vacant(entry) => {
                entry.insert((*round, leader.clone()));
            }
            Entry::Occupied(entry) => {
                let (first_round, first_leader) = entry.get();
                assert!(
                    first_leader == leader,
                    "Invariant violation: context leader changes inside a stable term: round {first_round:?} has {first_leader:?} but round {round:?} has {leader:?}"
                );
            }
        }
    }

    // Invariant: context_leader_matches_certificate_derived_leader
    // Bridges the two observation models: every leader named in a correct
    // application context must equal the certificate-derived leader recorded by
    // any summary reporter for that view. The per-model checks above only
    // compare each stream against itself, so a systematic election bug that
    // keeps engines and reporters internally consistent while diverging from
    // each other is invisible to them. When no reporter recorded an entry for
    // the view (view 1 is the normal case: it is entered from the genesis
    // floor and no certificate unlocks it), the leader is derived directly
    // from the configured elector with no certificate, so consistently wrong
    // initial contexts cannot pass by key absence. A certificate-driven elector
    // (no early election) names a leader after view 1 only from the certificate
    // that unlocks the view, and an engine requests application work for that
    // view before its reporter sees that certificate, so a run can end between
    // the two: such a round has nothing to compare against and is skipped.
    // automaton_context_leaders_agree still covers it.
    //
    // Source: the elector contract requires all honest participants to agree on
    // each round's leader, and both sides apply the same deterministic elector
    // to a verified certificate for the preceding view.
    for (round, leaders) in &context_leaders {
        let context_leader = leaders
            .first()
            .expect("context leader sets are non-empty by construction");
        let mut compared = false;
        for reporter in reporters {
            let recorded = reporter.inner().leaders.lock();
            if let Some(leader) = recorded.get(&round.view()) {
                assert!(
                    leader.as_ref() == context_leader.as_slice(),
                    "Invariant violation: automaton context leader disagrees with certificate-derived leader in round {round:?}: context {context_leader:?}, derived {:?}",
                    leader.as_ref()
                );
                compared = true;
            }
        }
        if compared {
            continue;
        }
        if round.view() != View::new(1)
            && <L::Elector as ElectorInstance<S>>::Mode::early::<S::Certificate>().is_none()
        {
            continue;
        }
        let Some(first) = reporters.first() else {
            continue;
        };
        let elected = first.elector().elect(
            *round,
            <L::Elector as ElectorInstance<S>>::Mode::input(None),
        );
        let expected = first
            .inner()
            .participants
            .key(elected)
            .expect("elected leader must be a participant");
        assert!(
            expected.as_ref() == context_leader.as_slice(),
            "Invariant violation: automaton context leader disagrees with elector-derived leader in round {round:?}: context {context_leader:?}, derived {:?}",
            expected.as_ref()
        );
    }

    // Invariant: context_genesis_parents_agree
    // Every correct engine is configured with the identical genesis, so all
    // parent-view-0 context digests must agree.
    if genesis_parent_digests.len() > 1 {
        panic!(
            "Invariant violation: correct contexts disagree on the genesis parent digest: {genesis_parent_digests:?}"
        );
    }

    // Invariants:
    // - finalization_certificate_quorum_certified
    // - notarization_certificate_quorum_accepted
    //
    // Certificates are backed by the application decisions of the correct
    // participants whose votes formed them. The automaton proxy delivers the
    // result to consensus and records the completion in the same scheduling
    // step, with no yield between the send and the record, so under the
    // deterministic runtime the dependent vote cannot be constructed or
    // broadcast before the completion is in the log. Any observed certificate
    // therefore implies the evidence already exists in each correct signer's
    // log at every stop point: each certificate is judged at the first stop
    // point whose log prefixes hold it, and evidence recorded after that stop
    // point does not count.
    //
    // For attributable schemes every certificate signer that is an audited
    // correct node must hold matching evidence: successful certification for
    // finalization signers, and a propose/verify acceptance for notarization
    // signers. Acceptance matches the signed fields only (round, parent view,
    // payload): a signed Proposal does not carry the parent digest, so the
    // match is existential across the recorded full application contexts.
    //
    // For non-attributable schemes signer identities are unavailable; the
    // sound lower bound is that at least quorum(n) - f distinct correct
    // reporters hold matching evidence. The audited reporter set is exactly
    // the correct participants, so at most `n - reporters.len()` signers of
    // any certificate fall outside it and every valid certificate carries at
    // least `quorum - (n - reporters.len())` audited correct signers.
    //
    // Source: "a payload can only be finalized if a quorum of participants
    // certify it" and the Simplex voting rule that honest nodes vote only for
    // proposals they verified (or proposed).
    //
    // The evidence is application results, so the backing is judged only when
    // every correct log records them.
    if let Some(first) = reporters.first()
        && reporters
            .iter()
            .all(|reporter| reporter.audit().records_application())
    {
        let n = first.inner().participants.len();
        let threshold =
            (bounds::quorum(n as u32) as usize).saturating_sub(n.saturating_sub(reporters.len()));
        for ((proposal, signers), &step) in &finalization_backing {
            // No engine certified the floor anchor: it was finalized before
            // the run.
            if anchor.is_some_and(|anchor| &anchor.proposal == proposal) {
                continue;
            }
            let key = (proposal.round, proposal.payload);
            let holds = |evidence: &BTreeMap<(Round, Sha256Digest), usize>| {
                evidence.get(&key).is_some_and(|&held| held <= step)
            };
            if let Some(signers) = signers {
                for signer in signers {
                    if !correct_observers.contains(signer) {
                        continue;
                    }
                    assert!(
                        certify_evidence.get(signer).is_some_and(holds),
                        "Invariant violation: finalization signer without successful certification: signer {signer:?}, proposal {proposal:?}"
                    );
                }
            }
            let holders = certify_evidence
                .values()
                .filter(|evidence| holds(evidence))
                .count();
            assert!(
                holders >= threshold,
                "Invariant violation: finalization certificate lacks quorum certification backing: proposal {proposal:?}, holders {holders}, required {threshold}"
            );
        }
        for ((proposal, signers), &step) in &notarization_backing {
            let key = (proposal.round, proposal.parent, proposal.payload);
            let holds = |evidence: &BTreeMap<(Round, View, Sha256Digest), usize>| {
                evidence.get(&key).is_some_and(|&held| held <= step)
            };
            if let Some(signers) = signers {
                for signer in signers {
                    if !correct_observers.contains(signer) {
                        continue;
                    }
                    assert!(
                        acceptance_evidence.get(signer).is_some_and(holds),
                        "Invariant violation: notarization signer without application acceptance: signer {signer:?}, proposal {proposal:?}"
                    );
                }
            }
            let holders = acceptance_evidence
                .values()
                .filter(|evidence| holds(evidence))
                .count();
            assert!(
                holders >= threshold,
                "Invariant violation: notarization certificate lacks quorum acceptance backing: proposal {proposal:?}, holders {holders}, required {threshold}"
            );
        }
    }
}

/// Collects proposals whose recorded notarization and quorum of valid finalize
/// votes lack both an exact finalization and a higher finalized floor.
pub fn unresolved_finalize_recoveries<E, S, L>(
    reporter: &RecordingReporter<E, S, L, Sha256Digest>,
) -> BTreeMap<Proposal<Sha256Digest>, usize>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let audit = reporter.audit();
    let quorum = bounds::quorum(
        u32::try_from(reporter.inner().participants.len()).expect("participant count exceeds u32"),
    ) as usize;

    let mut leader_notarizes = BTreeSet::new();
    let mut notarizations = BTreeSet::new();
    let mut finalize_signers: BTreeMap<Proposal<Sha256Digest>, BTreeSet<Participant>> =
        BTreeMap::new();
    let mut finalizations = BTreeSet::new();
    let mut finalized_floor = View::new(0);

    for recorded in audit.events() {
        let Event::Activity {
            valid: true,
            activity,
        } = recorded.event
        else {
            continue;
        };

        match activity {
            Activity::Notarize(vote) => {
                let round = vote.proposal.round;
                let input = <L::Elector as ElectorInstance<S>>::Mode::input(None);
                if reporter.elector().elect(round, input) == vote.signer() {
                    leader_notarizes.insert(round);
                }
            }
            Activity::Notarization(certificate) => {
                notarizations.insert(certificate.proposal);
            }
            Activity::Finalize(vote) => {
                let signer = vote.signer();
                finalize_signers
                    .entry(vote.proposal)
                    .or_default()
                    .insert(signer);
            }
            Activity::Finalization(certificate) => {
                finalized_floor = finalized_floor.max(certificate.proposal.round.view());
                finalizations.insert(certificate.proposal);
            }
            _ => {}
        }
    }

    let mut pending = BTreeMap::new();
    for proposal in notarizations {
        let signers = finalize_signers.get(&proposal).map_or(0, BTreeSet::len);
        if leader_notarizes.contains(&proposal.round) || signers < quorum {
            continue;
        }
        if finalizations.contains(&proposal) || finalized_floor > proposal.round.view() {
            continue;
        }
        pending.insert(proposal, signers);
    }
    pending
}

/// A locally observed notarization makes its exact proposal authoritative for
/// finalization recovery. If the node also retains a quorum of valid finalize
/// votes for that proposal, it must recover a finalization even when it never
/// observed a proposal from the round's leader.
///
/// Scoped to the node whose inbound leader proposals and finalizations the
/// harness omits: that omission is what rules out the benign reasons a correct
/// node can hold votes it cannot use, so this must not run over every audited
/// reporter. A higher finalized view exempts recovery because the batcher
/// stops processing rounds below its floor. The leader is derived from the
/// certificate-less elector of the single-epoch, four-correct-node target.
/// The single-snapshot form assumes a stable log; truncating harnesses must use
/// [`unresolved_finalize_recoveries`] and [`check_finalize_recoveries_drained`].
pub fn check_notarization_unlocks_finalize_quorum<E, S, L>(
    reporter: &RecordingReporter<E, S, L, Sha256Digest>,
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let pending = unresolved_finalize_recoveries(reporter);
    let quorum = bounds::quorum(
        u32::try_from(reporter.inner().participants.len()).expect("participant count exceeds u32"),
    ) as usize;
    assert!(
        pending.is_empty(),
        "Invariant violation: notarization plus finalize quorum without a leader proposal did not produce an exact finalization: observer {:?}, pending {pending:?}, required {quorum}",
        reporter.audit().observer().as_ref(),
    );
}

/// Second-snapshot form: judges only recoveries pending in `earlier` that are
/// still pending now. In-flight recovery needs no timers, so one quiescing
/// sleep drains it; a survivor is genuinely stuck.
pub fn check_finalize_recoveries_drained<E, S, L>(
    reporter: &RecordingReporter<E, S, L, Sha256Digest>,
    earlier: &BTreeMap<Proposal<Sha256Digest>, usize>,
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let mut pending = unresolved_finalize_recoveries(reporter);
    pending.retain(|proposal, _| earlier.contains_key(proposal));
    let quorum = bounds::quorum(
        u32::try_from(reporter.inner().participants.len()).expect("participant count exceeds u32"),
    ) as usize;
    assert!(
        pending.is_empty(),
        "Invariant violation: notarization plus finalize quorum without a leader proposal did not produce an exact finalization after quiescence: observer {:?}, pending {pending:?}, required {quorum}",
        reporter.audit().observer().as_ref(),
    );
}

/// Invariant: exact_proposal_non_equivocation
/// A correct signer cannot notarize two different full proposals in one round,
/// cannot finalize two different full proposals in one round, and cannot
/// disagree with an exact proposal carried by an attributable certificate. The
/// full identity is (round, parent, payload), so equal payloads with different
/// parents still conflict. Checks the signers whose keys are in `correct` over
/// the valid activities the `reporters` recorded.
///
/// A reporter's own exact votes are incarnation-scoped because the batcher can
/// report a constructed vote before the voter has durably synced it. Peer votes
/// are durable before broadcast and remain comparable across observer
/// generations. The summary reporter has no generation metadata and retains the
/// rare own-vote false-positive window across restarts.
///
/// Source: the Simplex paper's quorum-intersection safety proof relies on
/// correct replicas not equivocating. The instantiated protocol's proposal,
/// certification, and fault-evidence types sign the parent together with the
/// payload. RecordingReporter extends the summary model by retaining that signed
/// parent.
fn check_exact_proposals<E, S, L>(
    reporters: &[RecordingReporter<E, S, L, Sha256Digest>],
    correct: &HashSet<Vec<u8>>,
) where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let mut exact_notarizes: ExactVotes = BTreeMap::new();
    let mut exact_finalizes: ExactVotes = BTreeMap::new();
    for reporter in reporters {
        let audit = reporter.audit();
        let observer = audit.observer();
        let participants = &reporter.inner().participants;
        for recorded in &audit.events() {
            let Event::Activity {
                valid: true,
                activity,
            } = &recorded.event
            else {
                continue;
            };
            match activity {
                Activity::Notarize(vote) => {
                    let public_key = participants
                        .key(vote.signer())
                        .expect("valid vote signer must be a participant");
                    if correct.contains(public_key.as_ref()) {
                        record_exact_proposal(
                            &mut exact_notarizes,
                            recorded.generation,
                            observer,
                            vote.proposal.round,
                            public_key,
                            &vote.proposal,
                        );
                    }
                }
                Activity::Notarization(certificate) | Activity::Certification(certificate) => {
                    if let Some(signers) =
                        get_signers::<S>(&certificate.certificate, participants.len())
                    {
                        for signer in signers.iter() {
                            let public_key = participants
                                .key(signer)
                                .expect("certificate signer must be a participant");
                            if correct.contains(public_key.as_ref()) {
                                record_exact_proposal(
                                    &mut exact_notarizes,
                                    recorded.generation,
                                    observer,
                                    certificate.proposal.round,
                                    public_key,
                                    &certificate.proposal,
                                );
                            }
                        }
                    }
                }
                Activity::Finalize(vote) => {
                    let public_key = participants
                        .key(vote.signer())
                        .expect("valid vote signer must be a participant");
                    if correct.contains(public_key.as_ref()) {
                        record_exact_proposal(
                            &mut exact_finalizes,
                            recorded.generation,
                            observer,
                            vote.proposal.round,
                            public_key,
                            &vote.proposal,
                        );
                    }
                }
                Activity::Finalization(certificate) => {
                    if let Some(signers) =
                        get_signers::<S>(&certificate.certificate, participants.len())
                    {
                        for signer in signers.iter() {
                            let public_key = participants
                                .key(signer)
                                .expect("certificate signer must be a participant");
                            if correct.contains(public_key.as_ref()) {
                                record_exact_proposal(
                                    &mut exact_finalizes,
                                    recorded.generation,
                                    observer,
                                    certificate.proposal.round,
                                    public_key,
                                    &certificate.proposal,
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(((scope, round, signer), proposals)) = exact_notarizes
        .iter()
        .find(|(_, proposals)| proposals.len() > 1)
    {
        panic!(
            "Invariant violation: correct signer notarized multiple exact proposals in scope {scope:?}, round {round:?}: signer {signer:?}, proposals {proposals:?}"
        );
    }
    if let Some(((scope, round, signer), proposals)) = exact_finalizes
        .iter()
        .find(|(_, proposals)| proposals.len() > 1)
    {
        panic!(
            "Invariant violation: correct signer finalized multiple exact proposals in scope {scope:?}, round {round:?}: signer {signer:?}, proposals {proposals:?}"
        );
    }
}

fn record_exact_proposal<P: AsRef<[u8]> + PartialEq>(
    votes: &mut ExactVotes,
    observer_generation: u32,
    observer: &P,
    round: Round,
    signer: &P,
    proposal: &Proposal<Sha256Digest>,
) {
    let scope = if signer == observer {
        ExactVoteScope::Own(observer_generation)
    } else {
        ExactVoteScope::Peer
    };
    votes
        .entry((scope, round, signer.as_ref().to_vec()))
        .or_default()
        .insert(proposal.clone());
}

/// Records a per-signer payload vote for equivocation detection: every payload
/// conflicting with the signer's first-seen pivot is accumulated so the union
/// is order-independent.
fn record_payload_conflict<P: Clone + Eq + Hash + AsRef<[u8]>>(
    pivots: &mut HashMap<(u64, P), Sha256Digest>,
    conflicts: &mut BTreeMap<(u64, Vec<u8>), BTreeSet<Sha256Digest>>,
    view: u64,
    pk: &P,
    payload: Sha256Digest,
) {
    let pivot = *pivots.entry((view, pk.clone())).or_insert(payload);
    if pivot != payload {
        conflicts
            .entry((view, pk.as_ref().to_vec()))
            .or_default()
            .extend([pivot, payload]);
    }
}

/// Decodes the signer bitmap used by the currently supported attributable
/// certificate encodings; returns `None` for non-attributable schemes.
///
/// An attributable scheme's certificate must start with its [`Signers`] over
/// all `participants`, as the attributable production schemes and the
/// attributable mock base's scheme do. Panics on a certificate that does not:
/// the harness runs a scheme it does not support.
pub(crate) fn get_signers<S: scheme::Scheme<Sha256Digest>>(
    certificate: &S::Certificate,
    participants: usize,
) -> Option<Signers> {
    if !S::is_attributable() {
        return None;
    }

    let encoded = certificate.encode();
    let mut cursor = encoded;
    let signers =
        Signers::read_cfg(&mut cursor, &participants).expect("certificate signers must decode");
    assert_eq!(
        signers.len(),
        participants,
        "certificate signers must span the participant set"
    );
    Some(signers)
}

pub(crate) fn get_signature_count<S: scheme::Scheme<Sha256Digest>>(
    certificate: &S::Certificate,
    participants: usize,
) -> Option<usize> {
    get_signers::<S>(certificate, participants).map(|signers| signers.count())
}

pub fn extract<E, S, L>(
    reporters: impl AsRef<[Reporter<E, S, L, Sha256Digest>]>,
    max_participants: usize,
) -> Vec<ReplicaState>
where
    E: CryptoRng,
    S: Scheme<Sha256Digest>,
    L: Elector<S>,
{
    let reporters = reporters.as_ref();
    reporters
        .iter()
        .map(|reporter| {
            let notarizations = reporter.notarizations.lock();
            let notarization_data = notarizations
                .iter()
                .map(|(view, cert)| {
                    (
                        view.get(),
                        Notarization {
                            payload: cert.proposal.payload,
                            parent: cert.proposal.parent.get(),
                            signature_count: get_signature_count::<S>(
                                &cert.certificate,
                                max_participants,
                            ),
                        },
                    )
                })
                .collect();

            let nullifications = reporter.nullifications.lock();
            let nullification_data = nullifications
                .iter()
                .map(|(view, cert)| {
                    (
                        view.get(),
                        Nullification {
                            signature_count: get_signature_count::<S>(
                                &cert.certificate,
                                max_participants,
                            ),
                        },
                    )
                })
                .collect();

            let finalizations = reporter.finalizations.lock();
            let finalization_data = finalizations
                .iter()
                .map(|(view, (cert, _))| {
                    (
                        view.get(),
                        Finalization {
                            payload: cert.proposal.payload,
                            parent: cert.proposal.parent.get(),
                            signature_count: get_signature_count::<S>(
                                &cert.certificate,
                                max_participants,
                            ),
                        },
                    )
                })
                .collect();

            (notarization_data, nullification_data, finalization_data)
        })
        .collect()
}

/// What one vote signature signed: its kind and its proposal or round.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SignedSubject {
    Notarize(Proposal<Sha256Digest>),
    Finalize(Proposal<Sha256Digest>),
    Nullify(Round),
}

/// The one-time slots of `activity`'s signatures, with their signers and what they signed.
fn spent_slots<P: Simplex>(
    activity: &Activity<P::Scheme, Sha256Digest>,
) -> Vec<(Participant, u64, SignedSubject)> {
    let vote = |attestation: &certificate::Attestation<P::Scheme>, subject| {
        attestation
            .signature
            .get()
            .and_then(P::signature_slot)
            .map(|slot| (attestation.signer, slot, subject))
            .into_iter()
            .collect()
    };
    let certificate = |certificate, subject: SignedSubject| {
        P::certificate_slots(certificate)
            .into_iter()
            .map(|(signer, slot)| (signer, slot, subject.clone()))
            .collect()
    };
    match activity {
        Activity::Notarize(notarize) => vote(
            &notarize.attestation,
            SignedSubject::Notarize(notarize.proposal.clone()),
        ),
        Activity::Finalize(finalize) => vote(
            &finalize.attestation,
            SignedSubject::Finalize(finalize.proposal.clone()),
        ),
        Activity::Nullify(nullify) => {
            vote(&nullify.attestation, SignedSubject::Nullify(nullify.round))
        }
        Activity::Notarization(notarization) | Activity::Certification(notarization) => {
            certificate(
                &notarization.certificate,
                SignedSubject::Notarize(notarization.proposal.clone()),
            )
        }
        Activity::Finalization(finalization) => certificate(
            &finalization.certificate,
            SignedSubject::Finalize(finalization.proposal.clone()),
        ),
        Activity::Nullification(nullification) => certificate(
            &nullification.certificate,
            SignedSubject::Nullify(nullification.round),
        ),
        // A peer that records evidence does not report its votes on their own, so evidence
        // may hold the only copy of a vote.
        Activity::ConflictingNotarize(evidence) => {
            let (first, second): (Notarize<_, _>, Notarize<_, _>) = evidence_votes(evidence);
            [first, second]
                .into_iter()
                .flat_map(|notarize| spent_slots::<P>(&Activity::Notarize(notarize)))
                .collect()
        }
        Activity::ConflictingFinalize(evidence) => {
            let (first, second): (Finalize<_, _>, Finalize<_, _>) = evidence_votes(evidence);
            [first, second]
                .into_iter()
                .flat_map(|finalize| spent_slots::<P>(&Activity::Finalize(finalize)))
                .collect()
        }
        Activity::NullifyFinalize(evidence) => {
            let (nullify, finalize): (Nullify<_>, Finalize<_, _>) = evidence_votes(evidence);
            let mut slots = spent_slots::<P>(&Activity::Nullify(nullify));
            slots.extend(spent_slots::<P>(&Activity::Finalize(finalize)));
            slots
        }
    }
}

/// The two votes of conflict evidence, which encodes as the two votes back to back.
fn evidence_votes<A: Read<Cfg = ()>, B: Read<Cfg = ()>>(evidence: &impl Encode) -> (A, B) {
    let mut bytes = evidence.encode();
    let first = A::read_cfg(&mut bytes, &()).expect("evidence starts with a vote");
    let second = B::read_cfg(&mut bytes, &()).expect("evidence ends with a vote");
    (first, second)
}

/// Panics with `ONE-TIME-SLOT violated` if one signer spent one one-time slot on two
/// different subjects, from every valid vote, certificate and piece of conflict evidence in
/// `logs`. A second message under one one-time key reveals enough of it to forge a third. A
/// retry of a vote resends the same signature on the same subject, which is allowed. Returns
/// how many signatures it checked: none for a scheme without one-time slots.
pub fn check_one_time_slots<P: Simplex>(logs: &[AuditLog<P::Scheme, Sha256Digest>]) -> usize {
    let mut checked = 0;
    let mut spent: BTreeMap<(Participant, u64), SignedSubject> = BTreeMap::new();
    for log in logs {
        for recorded in log.events() {
            let Event::Activity {
                valid: true,
                activity,
            } = recorded.event
            else {
                continue;
            };
            for (signer, slot, subject) in spent_slots::<P>(&activity) {
                checked += 1;
                match spent.entry((signer, slot)) {
                    Entry::Vacant(entry) => {
                        entry.insert(subject);
                    }
                    Entry::Occupied(entry) => assert!(
                        *entry.get() == subject,
                        "ONE-TIME-SLOT violated: participant {signer} spent slot {slot} on \
                         {:?} and on {subject:?}",
                        entry.get(),
                    ),
                }
            }
        }
    }
    checked
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus_fuzz_core::{EPOCH, NAMESPACE, simplex::SimplexWotsC};
    use commonware_runtime::Supervisor as _;

    /// Only a node with two advances inside the window has a gap judged, and
    /// only such a node counts under [`PROGRESS_GAPS_JUDGED`].
    #[test]
    fn progress_gaps_up_to_the_bound_pass() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let at = |secs| since + Duration::from_secs(secs);
        let bound = Duration::from_secs(10);
        reach::reset();
        // The stretch before the first advance and advances before the window
        // are not judged.
        check_progress_gaps(
            &[(
                0,
                vec![since - Duration::from_secs(50), at(40), at(50), at(55)],
            )],
            since,
            bound,
        );
        assert_eq!(reach::count(PROGRESS_GAPS_JUDGED), 1);
        check_progress_gaps(
            &[
                (1, Vec::new()),
                (2, vec![at(3)]),
                (3, vec![since - Duration::from_secs(1), at(3)]),
            ],
            since,
            bound,
        );
        assert_eq!(reach::count(PROGRESS_GAPS_JUDGED), 1);
    }

    #[test]
    #[should_panic(expected = "PROGRESS-GAP violated: node 3 finalized no new view for 11s")]
    fn a_progress_gap_above_the_bound_panics() {
        let since = SystemTime::UNIX_EPOCH;
        let at = |secs| since + Duration::from_secs(secs);
        check_progress_gaps(
            &[(0, vec![at(1), at(2)]), (3, vec![at(1), at(5), at(16)])],
            since,
            Duration::from_secs(10),
        );
    }

    #[test]
    fn blocks_that_name_a_byzantine_participant_return() {
        let byzantine = HashSet::from([0]);
        check_no_honest_blocks(&byzantine, &HashSet::new(), &[]);
        check_no_honest_blocks(&byzantine, &HashSet::new(), &[(1, 0), (2, 0), (0, 3)]);
    }

    #[test]
    #[should_panic(expected = "HONEST-BLOCK violated: participant 2 blocked honest participant 3")]
    fn a_block_of_an_honest_participant_by_an_honest_one_panics() {
        check_no_honest_blocks(&HashSet::from([0]), &HashSet::new(), &[(1, 0), (2, 3)]);
    }

    #[test]
    fn blocks_of_a_corrupted_participant_return() {
        check_no_honest_blocks(&HashSet::new(), &HashSet::from([0]), &[(1, 0), (3, 0)]);
    }

    #[test]
    #[should_panic(expected = "HONEST-BLOCK violated: participant 0 blocked honest participant 1")]
    fn a_block_by_a_corrupted_honest_participant_panics() {
        check_no_honest_blocks(&HashSet::new(), &HashSet::from([0]), &[(1, 0), (0, 1)]);
    }

    /// Terms of two views led in turn by participants 0 (Byzantine) to 3.
    fn two_view_terms() -> (TermLength, BTreeMap<u64, usize>, HashSet<usize>) {
        let leaders = (0..8)
            .map(|term| (1 + 2 * term, (term % 4) as usize))
            .collect();
        (
            TermLength::new(commonware_utils::NZU32!(2)),
            leaders,
            HashSet::from([0]),
        )
    }

    /// A recorder of participant 0 that was handed a conflicting notarize naming
    /// `signer`, verifiable when `valid`, else signed under another namespace.
    fn accusation(
        signer: usize,
        valid: bool,
    ) -> RecordingReporter<TestRng, MockScheme, RoundRobin, Sha256Digest> {
        let (participants, schemes) = vote_fixture();
        let forged =
            cert_mock::fixture_with::<false, true, true, _>(&mut test_rng(), b"forged", N).schemes;
        let signing = if valid { &schemes } else { &forged };
        let mut recorder = vote_recorder(0, &participants, &schemes);
        let fault = ConflictingNotarize::new(
            Notarize::sign(&signing[signer], proposal(5, 4, 0xA)).unwrap(),
            Notarize::sign(&signing[signer], proposal(5, 4, 0xB)).unwrap(),
        );
        recorder.report(Activity::ConflictingNotarize(fault));
        assert_eq!(recorder.inner().faults.lock().is_empty(), !valid);
        recorder
    }

    /// A recorder that was handed an unverifiable accusation of `signer`.
    fn unverifiable_accusation(
        signer: usize,
    ) -> RecordingReporter<TestRng, MockScheme, RoundRobin, Sha256Digest> {
        accusation(signer, false)
    }

    #[test]
    fn accusations_of_byzantine_signers_return() {
        check_no_honest_accusations(
            &[unverifiable_accusation(1)],
            &HashSet::from([1]),
            &HashSet::new(),
        );
    }

    #[test]
    fn unverifiable_accusations_of_corrupted_signers_return() {
        check_no_honest_accusations(
            &[unverifiable_accusation(2)],
            &HashSet::from([1]),
            &HashSet::from([2]),
        );
    }

    #[test]
    #[should_panic(expected = "HONEST-ACCUSE violated")]
    fn a_valid_accusation_of_a_corrupted_signer_panics() {
        check_no_honest_accusations(
            &[accusation(2, true)],
            &HashSet::from([1]),
            &HashSet::from([2]),
        );
    }

    #[test]
    #[should_panic(expected = "HONEST-ACCUSE violated")]
    fn an_unverifiable_accusation_of_an_uncorrupted_signer_panics() {
        check_no_honest_accusations(
            &[unverifiable_accusation(2)],
            &HashSet::from([1]),
            &HashSet::from([3]),
        );
    }

    #[test]
    #[should_panic(expected = "HONEST-ACCUSE violated")]
    fn an_unverifiable_accusation_of_a_correct_signer_panics() {
        check_recorded_votes(&HashSet::from([1]), &[unverifiable_accusation(2)]);
    }

    #[test]
    fn honest_participants_are_heard_only_by_votes_above_the_view() {
        let (participants, schemes) = vote_fixture();
        let byzantine = HashSet::from([0]);
        let reporters: Vec<_> = (1..4)
            .map(|owner| (owner, vote_reporter(&participants, &schemes)))
            .collect();
        let signers = |indices: &[usize]| -> HashSet<_> {
            indices.iter().map(|&i| participants[i].clone()).collect()
        };
        let notarize = |owner: usize, view: u64, indices: &[usize]| {
            reporters[owner - 1].1.notarizes.lock().insert(
                View::new(view),
                HashMap::from([(digest(1), signers(indices))]),
            );
        };
        // Reporter 3 heard participant 2 only at the view itself, and a nullify
        // of participant 2 above it does not count.
        notarize(1, 6, &[2, 3]);
        notarize(2, 6, &[1, 3]);
        notarize(3, 6, &[1]);
        notarize(3, 5, &[2]);
        reporters[2]
            .1
            .nullifies
            .lock()
            .insert(View::new(6), signers(&[2]));
        assert!(!heard_after(&reporters, &byzantine, 5));
        // A finalize of participant 2 above the view; the Byzantine participant
        // is never needed.
        reporters[2]
            .1
            .finalizes
            .lock()
            .insert(View::new(7), HashMap::from([(digest(1), signers(&[2]))]));
        assert!(heard_after(&reporters, &byzantine, 5));
        // Above view 6, only participant 2 is heard, by reporter 3.
        assert!(!heard_after(&reporters, &byzantine, 6));
    }

    #[test]
    #[should_panic(
        expected = "HONEST-TERM violated: reporter 1 holds a nullification of view 4 of term 3..=4 led by honest participant 1"
    )]
    fn a_nullified_honest_term_panics() {
        let (length, leaders, byzantine) = two_view_terms();
        let nullified = [vec![], vec![1, 4]];
        check_honest_terms_finalize(
            length,
            0,
            &leaders,
            &byzantine,
            |_, _| false,
            &BTreeSet::new(),
            8,
            &nullified,
        );
    }

    #[test]
    fn unjudged_terms_return() {
        let (length, leaders, byzantine) = two_view_terms();
        // Byzantine-led term 1..=2, and terms the run did not pass that hold no
        // nullification.
        check_honest_terms_finalize(
            length,
            0,
            &leaders,
            &byzantine,
            |_, _| false,
            &BTreeSet::new(),
            0,
            &[vec![2]],
        );
        // A term at or below the sync point.
        check_honest_terms_finalize(
            length,
            3,
            &leaders,
            &byzantine,
            |_, _| false,
            &BTreeSet::new(),
            8,
            &[vec![3]],
        );
        // An exempt term start.
        check_honest_terms_finalize(
            length,
            0,
            &leaders,
            &byzantine,
            |_, _| false,
            &BTreeSet::from([3]),
            8,
            &[vec![3]],
        );
        // After a term at or below the sync point under a handoff vote.
        check_honest_terms_finalize(
            length,
            3,
            &leaders,
            &byzantine,
            |_, _| true,
            &BTreeSet::new(),
            8,
            &[vec![5]],
        );
        // After a Byzantine-led term under a handoff vote.
        check_honest_terms_finalize(
            length,
            0,
            &leaders,
            &byzantine,
            |_, _| true,
            &BTreeSet::new(),
            16,
            &[vec![3, 11]],
        );
    }

    #[test]
    #[should_panic(expected = "HONEST-TERM violated: reporter 0 holds a nullification of view 11")]
    fn a_nullification_of_a_term_the_run_did_not_pass_panics() {
        check_honest_terms_finalize(
            TermLength::ONE,
            10,
            &BTreeMap::from([(11, 1)]),
            &HashSet::new(),
            |_, _| false,
            &BTreeSet::new(),
            10,
            &[vec![11]],
        );
    }

    #[test]
    #[should_panic(expected = "HONEST-TERM violated: reporter 0 holds a nullification of view 5")]
    fn a_handoff_vote_after_an_honest_term_is_judged() {
        let (length, leaders, byzantine) = two_view_terms();
        check_honest_terms_finalize(
            length,
            0,
            &leaders,
            &byzantine,
            |_, _| true,
            &BTreeSet::new(),
            8,
            &[vec![5]],
        );
    }

    #[test]
    #[should_panic(expected = "quiet run: reporter 1 observed nullifications at views [2]")]
    fn quiet_run_nullification_panics() {
        check_no_nullification_in_quiet_run(&[vec![], vec![2]], 3);
    }

    #[test]
    #[should_panic(expected = "quiet run: reporter 0 observed nullifications at views [5]")]
    fn quiet_run_nullification_lists_judged_views_only() {
        check_no_nullification_in_quiet_run(&[vec![2, 5]], 2);
    }

    #[test]
    fn quiet_run_startup_view_nullification_returns() {
        check_no_nullification_in_quiet_run(&[vec![2], vec![2], vec![2], vec![2]], 2);
    }

    #[test]
    fn quiet_run_without_nullification_returns() {
        check_no_nullification_in_quiet_run(&[vec![], vec![], vec![], vec![]], 2);
        check_no_nullification_in_quiet_run(&[], 2);
    }

    use commonware_consensus::{
        simplex::{
            elector::{
                Dynamic, Input as ElectorInput, Random, RandomVersion, RoundRobin,
                RoundRobinElector, Terms,
            },
            mocks::reporter::Config as ReporterConfig,
            scheme::bls12381_threshold::vrf as bls12381_threshold_vrf,
            types::{
                ConflictingFinalize, ConflictingNotarize, Context,
                Finalization as SimplexFinalization, Finalize, Notarization as SimplexNotarization,
                Notarize, Nullification as SimplexNullification, Nullify, NullifyFinalize,
                Proposal,
            },
        },
        types::{Epoch, Round, View, ViewDelta},
    };
    use commonware_consensus_fuzz_core::{
        N4F1C3, N4F3C1,
        simplex::{SimplexCertificateMock, SimplexCertificateMockAttributable},
        simplex_audit::ActivityRecorder,
        simplex_certificate_mock as cert_mock,
    };
    use commonware_cryptography::{
        Sha256, bls12381::primitives::variant::MinPk, ed25519::PublicKey as Ed25519PublicKey,
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::{
        NZDuration, NZU32, TestRng, non_empty, ordered::Set, sequence::U64, test_rng,
    };
    use std::time::Duration;

    const N: u32 = 4;
    const Q: usize = 3;

    type MockScheme = cert_mock::Scheme<Ed25519PublicKey, false>;

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest([byte; 32])
    }

    fn notarization(parent: u64, payload: u8) -> Notarization {
        Notarization {
            payload: digest(payload),
            parent,
            signature_count: Some(Q),
        }
    }

    fn nullification() -> Nullification {
        Nullification {
            signature_count: Some(Q),
        }
    }

    fn finalization(parent: u64, payload: u8) -> Finalization {
        Finalization {
            payload: digest(payload),
            parent,
            signature_count: Some(Q),
        }
    }

    fn replica(
        notarizations: HashMap<u64, Notarization>,
        nullifications: HashMap<u64, Nullification>,
        finalizations: HashMap<u64, Finalization>,
    ) -> ReplicaState {
        (notarizations, nullifications, finalizations)
    }

    fn views<T>(entries: Vec<(u64, T)>) -> HashMap<u64, T> {
        entries.into_iter().collect()
    }

    /// N1(parent=0, A), F1(parent=0, A), Null2, N3(parent=1, B).
    fn chain_replica() -> ReplicaState {
        replica(
            views(vec![(1, notarization(0, 0xA)), (3, notarization(1, 0xB))]),
            views(vec![(2, nullification())]),
            views(vec![(1, finalization(0, 0xA))]),
        )
    }

    #[test]
    #[should_panic(expected = "view 1 is nullified but view 5 is finalized in the same term")]
    fn nullification_conflicts_with_term_end_finalization() {
        let r = replica(
            views(vec![
                (1, notarization(0, 0xA)),
                (2, notarization(1, 0xB)),
                (3, notarization(2, 0xC)),
                (4, notarization(3, 0xD)),
                (5, notarization(4, 0xE)),
            ]),
            views(vec![(1, nullification())]),
            views(vec![(5, finalization(4, 0xE))]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    fn next_term_finalization_does_not_conflict_with_prior_nullification() {
        let r = replica(
            views(vec![(6, notarization(0, 0xA))]),
            views(vec![(1, nullification())]),
            views(vec![(6, finalization(0, 0xA))]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    fn later_nullification_does_not_conflict_with_earlier_finalization() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA))]),
            views(vec![(3, nullification())]),
            views(vec![(1, finalization(0, 0xA))]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    fn term_tail_gap_covered_by_single_nullification_passes() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA)), (6, notarization(1, 0xB))]),
            views(vec![(2, nullification())]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "view 2 has no covering nullification")]
    fn term_tail_gap_without_nullification_is_rejected() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA)), (6, notarization(1, 0xB))]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "mid-term notarization in view 4 with parent 1")]
    fn intra_term_proposal_skip_is_rejected_despite_coverage() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA)), (4, notarization(1, 0xB))]),
            views(vec![(2, nullification()), (3, nullification())]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    fn valid_consolidated_chain_passes() {
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![chain_replica(), chain_replica()],
        );
    }

    #[test]
    fn notarization_and_nullification_same_view_is_allowed() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA))]),
            views(vec![(1, nullification())]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "conflicting quorum notarizations in view 1")]
    fn conflicting_notarizations_are_rejected() {
        let r0 = replica(
            views(vec![(1, notarization(0, 0xA))]),
            views(vec![]),
            views(vec![]),
        );
        let r1 = replica(
            views(vec![(1, notarization(0, 0xB))]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r0, r1],
        );
    }

    #[test]
    #[should_panic(expected = "finalized digest mismatch in view 1")]
    fn conflicting_finalizations_are_rejected() {
        let r0 = replica(
            views(vec![]),
            views(vec![]),
            views(vec![(1, finalization(0, 0xA))]),
        );
        let r1 = replica(
            views(vec![]),
            views(vec![]),
            views(vec![(1, finalization(0, 0xB))]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r0, r1],
        );
    }

    #[test]
    #[should_panic(expected = "view 1 is nullified but view 1 is finalized in the same term")]
    fn finalization_and_nullification_across_replicas_are_rejected() {
        let r0 = replica(
            views(vec![(1, notarization(0, 0xA))]),
            views(vec![]),
            views(vec![(1, finalization(0, 0xA))]),
        );
        let r1 = replica(
            views(vec![]),
            views(vec![(1, nullification())]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r0, r1],
        );
    }

    #[test]
    #[should_panic(expected = "finalization without notarization")]
    fn finalization_without_notarization_is_rejected() {
        let r = replica(
            views(vec![]),
            views(vec![]),
            views(vec![(1, finalization(0, 0xA))]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "notarized view 1 with")]
    fn finalization_with_different_notarized_payload_is_rejected() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA))]),
            views(vec![]),
            views(vec![(1, finalization(0, 0xB))]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "notarized view 2 with")]
    fn finalization_with_different_notarized_parent_is_rejected() {
        // The finalized parent (1) satisfies the ancestry rules; only the
        // notarization/finalization mismatch (notarized parent 0) can fire.
        let r = replica(
            views(vec![(2, notarization(0, 0xA))]),
            views(vec![]),
            views(vec![(2, finalization(1, 0xA))]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "in view 2 with parent 2")]
    fn parent_must_precede_child() {
        let r = replica(
            views(vec![(2, notarization(2, 0xA))]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "uncertified parent 1")]
    fn parent_must_be_certified() {
        let r = replica(
            views(vec![(2, notarization(1, 0xA))]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    fn uncertified_parent_passes_under_optimistic_lookahead() {
        let r = replica(
            views(vec![(2, notarization(1, 0xA))]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::new(1),
            vec![r],
        );
    }

    /// N1, N2 and N5 on parent 4 under five-view terms: N2 is N5's nearest
    /// anchor, three views below it.
    fn far_anchor_replica() -> ReplicaState {
        replica(
            views(vec![
                (1, notarization(0, 0xA)),
                (2, notarization(1, 0xB)),
                (5, notarization(4, 0xC)),
            ]),
            views(vec![]),
            views(vec![]),
        )
    }

    #[test]
    fn optimistic_notarization_within_issuance_window_passes() {
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::new(2),
            vec![far_anchor_replica()],
        );
    }

    #[test]
    #[should_panic(
        expected = "optimistic notarization in view 5 (parent 4) without a direct certificate anchor in 3..5"
    )]
    fn optimistic_notarization_beyond_issuance_window_is_rejected() {
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::new(1),
            vec![far_anchor_replica()],
        );
    }

    /// `far_anchor_replica` under lookahead 2, whose window admits N5, with
    /// view 5 also finalized or, when `finalized` is false, nullified.
    fn check_far_anchor_with_entry_certificate(finalized: bool) {
        let (notarizations, mut nullifications, mut finalizations) = far_anchor_replica();
        if finalized {
            finalizations.insert(5, finalization(4, 0xC));
        } else {
            nullifications.insert(5, nullification());
        }
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::new(2),
            vec![replica(notarizations, nullifications, finalizations)],
        );
    }

    #[test]
    #[should_panic(expected = "has notarization in view 5 with uncertified parent 4")]
    fn finalized_mid_term_view_keeps_certified_parent_rule() {
        check_far_anchor_with_entry_certificate(true);
    }

    #[test]
    #[should_panic(expected = "has notarization in view 5 with uncertified parent 4")]
    fn nullified_mid_term_view_keeps_certified_parent_rule() {
        check_far_anchor_with_entry_certificate(false);
    }

    #[test]
    fn optimistic_notarization_with_cross_term_anchor_passes() {
        // Three-view terms and lookahead 2: view 5's floor is view 2, below
        // its term start 4, so its only anchor is N3 of the prior term.
        let r = replica(
            views(vec![
                (1, notarization(0, 0xA)),
                (3, notarization(2, 0xB)),
                (5, notarization(4, 0xC)),
            ]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(3)),
            ViewDelta::new(2),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "uncertified parent 5")]
    fn uncertified_term_start_parent_is_rejected_under_optimistic_lookahead() {
        let r = replica(
            views(vec![(6, notarization(5, 0xA))]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::new(1),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "view 2 has no covering nullification")]
    fn optimistic_lookahead_keeps_skipped_view_check() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA)), (6, notarization(1, 0xB))]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::new(1),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "view 2 has no covering nullification")]
    fn every_skipped_view_must_be_nullified() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA)), (3, notarization(1, 0xB))]),
            views(vec![]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    fn complete_skipped_nullification_range_passes() {
        let r = replica(
            views(vec![(1, notarization(0, 0xA)), (4, notarization(1, 0xB))]),
            views(vec![(2, nullification()), (3, nullification())]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "notarization in view 2 with uncertified parent 1")]
    fn matching_finalization_does_not_change_ancestry_result() {
        let r = replica(
            views(vec![(2, notarization(1, 0xA))]),
            views(vec![]),
            views(vec![(2, finalization(1, 0xA))]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    // Certificate-mock schemes share one signing record, so any scheme instance
    // verifies any participant's votes. The production fuzz mock is
    // non-attributable, so the certificate signer checks run on
    // `attributable_vote_fixture` below.
    fn vote_fixture() -> (Vec<Ed25519PublicKey>, Vec<MockScheme>) {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(
            &mut test_rng(),
            b"invariants-tests",
            N,
        );
        (fixture.participants, fixture.schemes)
    }

    /// A reporter holding own votes of `participants[0]`: notarize and finalize of
    /// payload 1 at views 5 and 7, nullify at view 6.
    fn durable_fixture() -> (
        Ed25519PublicKey,
        Reporter<TestRng, MockScheme, RoundRobin, Sha256Digest>,
        JournaledVotes,
    ) {
        let (participants, schemes) = vote_fixture();
        let me = participants[0].clone();
        let reporter = vote_reporter(&participants, &schemes);
        let mut journaled = JournaledVotes {
            floor: Some(View::new(5)),
            ..Default::default()
        };
        for view in [5, 7] {
            let view = View::new(view);
            for map in [&reporter.notarizes, &reporter.finalizes] {
                map.lock()
                    .entry(view)
                    .or_default()
                    .entry(digest(1))
                    .or_default()
                    .insert(me.clone());
            }
            journaled.notarizes.insert((view, digest(1)));
            journaled.finalizes.insert((view, digest(1)));
        }
        reporter
            .nullifies
            .lock()
            .entry(View::new(6))
            .or_default()
            .insert(me.clone());
        journaled.nullifies.insert(View::new(6));
        (me, reporter, journaled)
    }

    #[test]
    fn reported_votes_durable_when_every_vote_is_journaled() {
        let (me, reporter, journaled) = durable_fixture();
        check_reported_votes_durable(&me, &reporter, &journaled);
    }

    #[test]
    fn reported_votes_durable_ignores_votes_below_the_floor() {
        let (me, reporter, mut journaled) = durable_fixture();
        journaled.floor = Some(View::new(6));
        journaled.notarizes.remove(&(View::new(5), digest(1)));
        journaled.finalizes.remove(&(View::new(5), digest(1)));
        check_reported_votes_durable(&me, &reporter, &journaled);
    }

    #[test]
    fn reported_votes_durable_passes_an_empty_reporter() {
        let (participants, schemes) = vote_fixture();
        let reporter = vote_reporter(&participants, &schemes);
        check_reported_votes_durable(&participants[0], &reporter, &JournaledVotes::default());
    }

    #[test]
    #[should_panic(
        expected = "reported 5 own votes or certificates but its voter journal is empty"
    )]
    fn reported_votes_durable_panics_on_own_votes_and_an_empty_journal() {
        let (me, reporter, _) = durable_fixture();
        check_reported_votes_durable(&me, &reporter, &JournaledVotes::default());
    }

    #[test]
    #[should_panic(
        expected = "reported 1 own votes or certificates but its voter journal is empty"
    )]
    fn reported_votes_durable_panics_on_a_certificate_and_an_empty_journal() {
        let (participants, schemes) = vote_fixture();
        let reporter = vote_reporter(&participants, &schemes);
        reporter
            .notarizations
            .lock()
            .insert(View::new(5), notarization_activity(&schemes, 5, 4, 1));
        check_reported_votes_durable(&participants[0], &reporter, &JournaledVotes::default());
    }

    #[test]
    #[should_panic(
        expected = "reported a notarization certificate in view 7 before it was durable (journal floor 5)"
    )]
    fn reported_votes_durable_panics_on_a_missing_certificate() {
        let (me, reporter, journaled) = durable_fixture();
        let (_, schemes) = vote_fixture();
        reporter
            .notarizations
            .lock()
            .insert(View::new(7), notarization_activity(&schemes, 7, 6, 1));
        check_reported_votes_durable(&me, &reporter, &journaled);
    }

    #[test]
    fn reported_votes_durable_accepts_a_journaled_certificate() {
        let (me, reporter, mut journaled) = durable_fixture();
        let (_, schemes) = vote_fixture();
        reporter
            .notarizations
            .lock()
            .insert(View::new(7), notarization_activity(&schemes, 7, 6, 1));
        journaled.notarizations.insert((View::new(7), digest(1)));
        check_reported_votes_durable(&me, &reporter, &journaled);
    }

    #[test]
    fn reported_votes_durable_ignores_other_signers() {
        let (participants, _) = vote_fixture();
        let (_, reporter, journaled) = durable_fixture();
        let empty = JournaledVotes {
            floor: journaled.floor,
            ..Default::default()
        };
        check_reported_votes_durable(&participants[1], &reporter, &empty);
    }

    #[test]
    #[should_panic(
        expected = "reported its own notarize vote in view 7 before it was durable (journal floor 5)"
    )]
    fn reported_votes_durable_panics_on_a_missing_notarize() {
        let (me, reporter, mut journaled) = durable_fixture();
        journaled.notarizes.remove(&(View::new(7), digest(1)));
        check_reported_votes_durable(&me, &reporter, &journaled);
    }

    #[test]
    #[should_panic(
        expected = "reported its own nullify vote in view 6 before it was durable (journal floor 5)"
    )]
    fn reported_votes_durable_panics_on_a_missing_nullify() {
        let (me, reporter, mut journaled) = durable_fixture();
        journaled.nullifies.clear();
        check_reported_votes_durable(&me, &reporter, &journaled);
    }

    #[test]
    #[should_panic(
        expected = "reported its own finalize vote in view 5 before it was durable (journal floor 5)"
    )]
    fn reported_votes_durable_panics_on_a_missing_finalize() {
        let (me, reporter, mut journaled) = durable_fixture();
        journaled.finalizes.remove(&(View::new(5), digest(1)));
        check_reported_votes_durable(&me, &reporter, &journaled);
    }

    fn vote_reporter(
        participants: &[Ed25519PublicKey],
        schemes: &[MockScheme],
    ) -> Reporter<TestRng, MockScheme, RoundRobin, Sha256Digest> {
        let reporter = Reporter::new(
            test_rng(),
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: RoundRobin::default(),
            },
        );
        // Most vote fixtures exercise isolated view-5 behavior. Model the
        // genesis-started harness history that enabled entry into that view.
        reporter.certified.lock().extend((1..=4).map(View::new));
        reporter
    }

    /// A summary reporter configured like the stable-term harnesses: the
    /// elector carries the checked term length, so recorded leader targets
    /// match the term-aware invariants. No prior history is seeded.
    fn term_vote_reporter(
        participants: &[Ed25519PublicKey],
        schemes: &[MockScheme],
        term_length: TermLength,
    ) -> Reporter<TestRng, MockScheme, RoundRobin, Sha256Digest> {
        optimistic_vote_reporter(participants, schemes, term_length, ViewDelta::zero())
    }

    /// Stable-term elector configured like an engine started with
    /// `optimistic_views`; reporters and the reference elector share it.
    fn term_elector(term_length: TermLength, optimistic_views: ViewDelta) -> RoundRobin {
        RoundRobin::default().with_term(
            term_length,
            NZDuration!(Duration::from_secs(10)),
            optimistic_views,
        )
    }

    /// Summary reporter whose elector carries the checked term length and the
    /// optimistic lookahead its engine was started with.
    fn optimistic_vote_reporter(
        participants: &[Ed25519PublicKey],
        schemes: &[MockScheme],
        term_length: TermLength,
        optimistic_views: ViewDelta,
    ) -> Reporter<TestRng, MockScheme, RoundRobin, Sha256Digest> {
        Reporter::new(
            test_rng(),
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: term_elector(term_length, optimistic_views),
            },
        )
    }

    fn proposal(view: u64, parent: u64, payload: u8) -> Proposal<Sha256Digest> {
        Proposal::new(
            Round::new(Epoch::new(0), View::new(view)),
            View::new(parent),
            digest(payload),
        )
    }

    fn round(view: u64) -> Round {
        Round::new(Epoch::new(0), View::new(view))
    }

    #[test]
    fn matching_and_missing_leader_observations_pass() {
        let (participants, schemes) = vote_fixture();
        let rep_a = vote_reporter(&participants, &schemes);
        let rep_b = vote_reporter(&participants, &schemes);
        rep_a
            .leaders
            .lock()
            .insert(View::new(5), participants[0].clone());
        // rep_b intentionally lacks view 5: incomplete observation must not
        // create a false positive.
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep_a, rep_b],
        );
    }

    #[test]
    #[should_panic(expected = "reporters derived conflicting leaders in view 5")]
    fn conflicting_certificate_derived_leaders_are_rejected() {
        let (participants, schemes) = vote_fixture();
        let rep_a = vote_reporter(&participants, &schemes);
        let rep_b = vote_reporter(&participants, &schemes);
        rep_a
            .leaders
            .lock()
            .insert(View::new(5), participants[0].clone());
        rep_b
            .leaders
            .lock()
            .insert(View::new(5), participants[1].clone());
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep_a, rep_b],
        );
    }

    #[test]
    fn certificate_progression_accepts_aggregate_predecessor_history() {
        let (participants, schemes) = vote_fixture();
        let rep_a = vote_reporter(&participants, &schemes);
        let rep_b = vote_reporter(&participants, &schemes);
        rep_a.certified.lock().clear();
        rep_b.certified.lock().clear();
        rep_a.certified.lock().insert(View::new(1));
        rep_b.certified.lock().insert(View::new(2));
        // Neither reporter has complete history, but the applicable aggregate
        // does. View 1 is the valid genesis boundary.
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep_a, rep_b],
        );
    }

    #[test]
    #[should_panic(expected = "certificate progression reaches view 3 without")]
    fn certificate_progression_gap_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let rep = vote_reporter(&participants, &schemes);
        rep.certified.lock().clear();
        rep.certified.lock().extend([View::new(1), View::new(3)]);
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "view 1 is nullified but view 3 is finalized in the same term")]
    fn adversarially_observed_same_term_certificates_conflict() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let rep = term_vote_reporter(&participants, &schemes, term_length);
        // Insert the certificates directly: this models a pair observed only
        // by adversarial-mode observers, outside any honest extracted state.
        rep.nullifications
            .lock()
            .insert(View::new(1), nullification_activity(&schemes, 1));
        rep.finalizations.lock().insert(
            View::new(3),
            (finalization_activity(&schemes, 3, 2, 0xA), 1),
        );
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn next_term_finalization_certificate_does_not_conflict() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.report(Activity::Nullification(nullification_activity(&schemes, 1)));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 6, 0, 0xA,
        )));
        rep.report(Activity::Finalization(finalization_activity(
            &schemes, 6, 0, 0xA,
        )));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn later_nullification_certificate_preserves_directionality() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 1, 0, 0xA,
        )));
        rep.report(Activity::Finalization(finalization_activity(
            &schemes, 1, 0, 0xA,
        )));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 2, 1, 0xB,
        )));
        rep.report(Activity::Nullification(nullification_activity(&schemes, 3)));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(
        expected = "correct signer finalized view 2 after nullifying view 1 in the same term without healing finalization"
    )]
    fn summary_same_term_finalize_after_nullify_without_healing_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.certified.lock().insert(View::new(1));
        rep.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 2, 1, 0xA,
        )));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal(2, 1, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn summary_same_term_finalize_after_nullify_with_healing_passes() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 1, 0, 0xB,
        )));
        // The healing signers exclude the nullifier: same-view nullify plus
        // finalize by one signer is unconditional equivocation, not healing.
        rep.report(Activity::Finalization(finalization_activity_from(
            &schemes,
            &[1, 2, 3],
            1,
            0,
            0xB,
        )));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 2, 1, 0xA,
        )));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal(2, 1, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn summary_cross_term_finalize_after_nullify_needs_no_healing() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.report(Activity::Nullification(nullification_activity(&schemes, 1)));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 6, 0, 0xA,
        )));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal(6, 0, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "correct leader has conflicting proposal payloads in view 1")]
    fn initial_view_payload_conflict_under_correct_leader_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep_a = term_vote_reporter(&participants, &schemes, term_length);
        let mut rep_b = term_vote_reporter(&participants, &schemes, term_length);
        // Raw votes only, deliberately no certificate: nothing records a
        // view-1 leader (or supplies an epoch), so only the explicit-epoch
        // elector derivation can bring view 1 into the coherence check.
        rep_a.report(Activity::Notarize(
            Notarize::sign(&schemes[2], proposal(1, 0, 0xA)).unwrap(),
        ));
        rep_b.report(Activity::Notarize(
            Notarize::sign(&schemes[3], proposal(1, 0, 0xB)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep_a, rep_b],
        );
    }

    #[test]
    fn nullification_authorizes_entry_at_next_term_start() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.certified.lock().insert(View::new(1));
        rep.report(Activity::Nullification(nullification_activity(&schemes, 2)));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 6, 1, 0xA,
        )));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "certificate progression reaches view 3 without")]
    fn nullification_does_not_authorize_entry_mid_term() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.certified.lock().insert(View::new(1));
        rep.report(Activity::Nullification(nullification_activity(&schemes, 2)));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 3, 2, 0xA,
        )));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "certificate progression reaches view 4 without")]
    fn nullification_does_not_authorize_entry_past_term_start() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.certified.lock().insert(View::new(1));
        rep.report(Activity::Nullification(nullification_activity(&schemes, 2)));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 4, 3, 0xA,
        )));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn stable_term_keeps_one_leader_until_the_boundary() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        for view in 1..=5u64 {
            rep.report(Activity::Notarization(notarization_activity(
                &schemes,
                view,
                view - 1,
                view as u8,
            )));
        }
        // Recorded targets span views 2-6: one leader for the rest of term
        // [1, 5], and a rotation is permitted only at the boundary view 6.
        check_vote_invariants(
            0,
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "leader changes inside a stable term")]
    fn leader_change_inside_stable_term_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        for view in 1..=5u64 {
            rep.report(Activity::Notarization(notarization_activity(
                &schemes,
                view,
                view - 1,
                view as u8,
            )));
        }
        let recorded = rep
            .leaders
            .lock()
            .get(&View::new(2))
            .cloned()
            .expect("recorded leader");
        let conflicting = participants
            .iter()
            .find(|participant| **participant != recorded)
            .expect("alternative participant")
            .clone();
        rep.leaders.lock().insert(View::new(3), conflicting);
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            Epoch::new(0),
            term_length,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn correct_view_entry_accepts_predecessor_from_another_reporter() {
        let (participants, schemes) = vote_fixture();
        let mut rep_a = vote_reporter(&participants, &schemes);
        let rep_b = vote_reporter(&participants, &schemes);
        rep_a.certified.lock().clear();
        rep_b.certified.lock().clear();
        rep_b.certified.lock().insert(View::new(1));
        rep_a.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(2, 1, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep_a, rep_b],
        );
    }

    #[test]
    #[should_panic(expected = "voted in view 2 without entry evidence at predecessor view 1")]
    fn correct_vote_without_predecessor_certificate_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.certified.lock().clear();
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(2, 1, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    /// Builds an activity with the fixture's own schemes: the mock scheme
    /// verifies signatures against its fixture's ledger, so an activity
    /// signed under a second fixture is dropped as invalid.
    type ExtraActivity = fn(&[MockScheme]) -> Activity<MockScheme, Sha256Digest>;

    /// Runs the summary vote checks over `reporters` with a stable-term
    /// elector of `term_length` and `lookahead`, after confirming that every
    /// reported activity verified.
    fn check_stable_term_votes(
        term_length: TermLength,
        lookahead: ViewDelta,
        handoff: Handoff<()>,
        reporters: &[Reporter<TestRng, MockScheme, RoundRobin, Sha256Digest>],
    ) {
        for reporter in reporters {
            reporter.assert_no_invalid();
        }
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            term_elector(term_length, lookahead),
            Epoch::new(0),
            term_length,
            lookahead,
            handoff,
            reporters,
        );
    }

    #[test]
    fn correct_vote_without_predecessor_certificate_passes_under_optimistic_lookahead() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let lookahead = ViewDelta::new(1);
        let mut rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(2, 1, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            term_elector(term_length, lookahead),
            Epoch::new(0),
            term_length,
            lookahead,
            Handoff::Wait,
            &[rep],
        );
    }

    /// Five-view terms with value history through view 2: signer 1 notarizes
    /// views 3 to `last` in a chain and then reports `extra`.
    fn check_optimistic_chain(lookahead: ViewDelta, last: u64, extra: Option<ExtraActivity>) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        rep.certified.lock().extend([View::new(1), View::new(2)]);
        for view in 3..=last {
            rep.report(Activity::Notarize(
                Notarize::sign(&schemes[1], proposal(view, view - 1, view as u8)).unwrap(),
            ));
        }
        if let Some(extra) = extra {
            rep.report(extra(&schemes));
        }
        check_stable_term_votes(term_length, lookahead, Handoff::Wait, &[rep]);
    }

    #[test]
    fn optimistic_chain_within_issuance_window_passes() {
        check_optimistic_chain(ViewDelta::new(2), 5, None);
        check_optimistic_chain(ViewDelta::new(1), 4, None);
    }

    #[test]
    #[should_panic(expected = "voted in view 5 without entry evidence at predecessor view 4")]
    fn optimistic_vote_beyond_issuance_window_is_rejected() {
        // View 5's floor under lookahead 1 is view 3, above the last anchor.
        check_optimistic_chain(ViewDelta::new(1), 5, None);
    }

    /// Scripted crash window under five-view terms and lookahead 1: observer
    /// 0 and peer 1 both observe the notarization of view 2. Observer 0
    /// publishes notarize votes at views 3 to `view` and is stopped before
    /// its batcher reports any of them; peer 1 receives only the vote at
    /// `view`. The summary vote checks and the audit checks run over both.
    fn check_stopped_signer_vote(view: u64) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let lookahead = ViewDelta::new(1);
        let mut stopped =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, lookahead);
        let mut peer =
            optimistic_audit_reporter(1, &participants, &schemes, term_length, lookahead);
        let anchor = proposal(2, 1, 2);
        record_verify_result(&stopped, participants[1].clone(), &anchor, true);
        for reporter in [&mut stopped, &mut peer] {
            record_peer_notarization(reporter, &schemes, 2, 2);
        }
        peer.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(view, view - 1, view as u8)).unwrap(),
        ));
        let reporters = [stopped, peer];
        let summaries: Vec<_> = reporters
            .iter()
            .map(|reporter| reporter.inner().clone())
            .collect();
        check_stable_term_votes(term_length, lookahead, Handoff::Wait, &summaries);
        check_audited(term_length, &reporters);
    }

    #[test]
    fn optimistic_vote_from_stopped_signer_without_reported_parent_passes() {
        // View 4's floor is view 2, the anchor.
        check_stopped_signer_vote(4);
    }

    #[test]
    #[should_panic(expected = "voted in view 5 without entry evidence at predecessor view 4")]
    fn optimistic_vote_from_stopped_signer_beyond_issuance_window_is_rejected() {
        // View 5's floor is view 3, above the anchor.
        check_stopped_signer_vote(5);
    }

    #[test]
    #[should_panic(expected = "voted in view 4 without entry evidence at predecessor view 3")]
    fn mid_term_nullify_is_never_optimistic() {
        check_optimistic_chain(
            ViewDelta::new(2),
            4,
            Some(|schemes| {
                Activity::Nullify(Nullify::sign::<Sha256Digest>(&schemes[1], round(4)).unwrap())
            }),
        );
    }

    #[test]
    #[should_panic(expected = "voted in view 4 without entry evidence at predecessor view 3")]
    fn mid_term_finalize_is_never_optimistic() {
        check_optimistic_chain(
            ViewDelta::new(2),
            4,
            Some(|schemes| {
                Activity::Finalize(Finalize::sign(&schemes[1], proposal(4, 3, 4)).unwrap())
            }),
        );
    }

    #[test]
    fn optimistic_vote_with_cross_term_anchor_passes() {
        // Three-view terms and lookahead 2: view 5's floor is view 2, below
        // its term start 4, so the only anchor is view 3 of the prior term.
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(3));
        let lookahead = ViewDelta::new(2);
        let mut rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        rep.certified.lock().insert(View::new(3));
        for view in [4, 5] {
            rep.report(Activity::Notarize(
                Notarize::sign(&schemes[1], proposal(view, view - 1, view as u8)).unwrap(),
            ));
        }
        check_stable_term_votes(term_length, lookahead, Handoff::Wait, &[rep]);
    }

    #[test]
    fn mid_term_vote_on_observed_parent_notarization_passes() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let lookahead = ViewDelta::new(1);
        let mut rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        rep.certified.lock().extend((1..=3).map(View::new));
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 4, 3, 0xA,
        )));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[3], proposal(5, 4, 0xB)).unwrap(),
        ));
        check_stable_term_votes(term_length, lookahead, Handoff::Wait, &[rep]);
    }

    #[test]
    fn pipelined_handoff_vote_then_optimistic_vote_passes() {
        // Three-view terms and lookahead 2: the incoming leader of term start
        // 4 notarizes view 3 on view 2, its handoff vote at 4 on its own vote
        // at 3, then view 5 anchored at view 2 of the prior term.
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(3));
        let lookahead = ViewDelta::new(2);
        let leader = term_start_leader(term_length, lookahead, 4);
        let mut rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        rep.certified.lock().extend([View::new(1), View::new(2)]);
        for view in 3..=5 {
            rep.report(Activity::Notarize(
                Notarize::sign(&schemes[leader], proposal(view, view - 1, view as u8)).unwrap(),
            ));
        }
        check_stable_term_votes(term_length, lookahead, Handoff::Vote(()), &[rep]);
    }

    #[test]
    #[should_panic(expected = "voted in view 6 without entry evidence at predecessor view 5")]
    fn term_start_vote_without_predecessor_certificate_is_rejected_under_optimistic_lookahead() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let lookahead = ViewDelta::new(1);
        let mut rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(6, 5, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            term_elector(term_length, lookahead),
            Epoch::new(0),
            term_length,
            lookahead,
            Handoff::Wait,
            &[rep],
        );
    }

    /// The elector of an engine running `term_length` terms with `lookahead`:
    /// single-view terms rotate without a term configuration.
    fn handoff_elector(term_length: TermLength, lookahead: ViewDelta) -> RoundRobin {
        if term_length.get() == 1 {
            RoundRobin::default()
        } else {
            term_elector(term_length, lookahead)
        }
    }

    /// Index of `elector`'s leader for `view` at epoch 0.
    fn leader_index(participants: &[Ed25519PublicKey], elector: RoundRobin, view: u64) -> usize {
        let set = Set::try_from(participants.to_vec()).expect("unique keys");
        let elector = <RoundRobin as Elector<MockScheme>>::build(elector, &set);
        usize::from(elector.elect(round(view), ()))
    }

    /// Index of the incoming leader at the term start `view`.
    fn term_start_leader(term_length: TermLength, lookahead: ViewDelta, view: u64) -> usize {
        let (participants, _) = vote_fixture();
        leader_index(&participants, handoff_elector(term_length, lookahead), view)
    }

    /// Reports `voter`'s notarize at `view - 1` (when `parent_vote`) and for
    /// a candidate at `view`, plus its nullify at `view` (when `nullify`),
    /// with history certified only through `view - 2`, then runs the summary
    /// checks under `handoff`.
    fn check_early_vote(
        term_length: TermLength,
        lookahead: ViewDelta,
        view: u64,
        voter: usize,
        parent_vote: bool,
        nullify: bool,
        handoff: Handoff<()>,
    ) {
        let (participants, schemes) = vote_fixture();
        let mut rep = Reporter::new(
            test_rng(),
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: handoff_elector(term_length, lookahead),
            },
        );
        rep.certified.lock().extend((1..=view - 2).map(View::new));
        if parent_vote {
            rep.report(Activity::Notarize(
                Notarize::sign(&schemes[voter], proposal(view - 1, view - 2, 0xA)).unwrap(),
            ));
        }
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[voter], proposal(view, view - 1, 0xB)).unwrap(),
        ));
        if nullify {
            rep.report(Activity::Nullify(
                Nullify::sign::<Sha256Digest>(&schemes[voter], round(view)).unwrap(),
            ));
        }
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            handoff_elector(term_length, lookahead),
            Epoch::new(0),
            term_length,
            lookahead,
            handoff,
            &[rep],
        );
    }

    #[test]
    fn pipelined_handoff_vote_at_term_start_passes() {
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            leader,
            true,
            false,
            Handoff::Vote(()),
        );
    }

    #[test]
    fn pipelined_handoff_vote_at_stable_term_start_passes() {
        let term_length = TermLength::new(NZU32!(5));
        for lookahead in [ViewDelta::zero(), ViewDelta::new(1)] {
            let leader = term_start_leader(term_length, lookahead, 6);
            check_early_vote(
                term_length,
                lookahead,
                6,
                leader,
                true,
                false,
                Handoff::Vote(()),
            );
        }
    }

    #[test]
    #[should_panic(expected = "voted in view 3 without entry evidence at predecessor view 2")]
    fn staged_handoff_keeps_term_start_vote_checked() {
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            leader,
            true,
            false,
            Handoff::Stage(()),
        );
    }

    #[test]
    #[should_panic(expected = "voted in view 3 without entry evidence at predecessor view 2")]
    fn early_term_start_vote_by_non_leader_is_rejected() {
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            (leader + 1) % N as usize,
            true,
            false,
            Handoff::Vote(()),
        );
    }

    #[test]
    #[should_panic(expected = "voted in view 3 without entry evidence at predecessor view 2")]
    fn handoff_vote_without_own_parent_vote_is_rejected() {
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            leader,
            false,
            false,
            Handoff::Vote(()),
        );
    }

    /// Arms per-request answers whose record holds one `Vote` answer of the
    /// leader of term start 3: for the candidate `payload`.
    fn leader_voted_for(payload: u8) -> block_relay::PerRequestGuard {
        let (participants, _) = vote_fixture();
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        block_relay::force_per_request([(
            participants[leader].as_ref().to_vec(),
            3,
            digest(payload),
        )])
    }

    #[test]
    fn per_request_handoff_vote_for_its_candidate_passes() {
        let _record = leader_voted_for(0xB);
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            leader,
            true,
            false,
            Handoff::Wait,
        );
    }

    /// A planted control: the leader's first request at view 3 was answered
    /// with `Vote` for a candidate it never voted for, its replacement was not,
    /// and it voted early for the replacement alone.
    #[test]
    #[should_panic(expected = "voted in view 3 without entry evidence at predecessor view 2")]
    fn per_request_handoff_vote_for_a_replaced_candidate_is_rejected() {
        let _record = leader_voted_for(0xC);
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            leader,
            true,
            false,
            Handoff::Vote(()),
        );
    }

    /// Arms per-node handoff decisions under the run-wide `run_wide`: the
    /// leader of term start 3 holds `leader_decision`, every other participant
    /// `run_wide`.
    fn leader_decides(
        leader_decision: Handoff<()>,
        run_wide: Handoff<()>,
    ) -> block_relay::PerNodeHandoffGuard {
        let (participants, _) = vote_fixture();
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        block_relay::arm_per_node_handoff(
            run_wide,
            participants.iter().enumerate().map(|(index, participant)| {
                let decision = if index == leader {
                    leader_decision
                } else {
                    run_wide
                };
                (participant.as_ref().to_vec(), decision)
            }),
        )
        .expect("the leader decides differently")
    }

    #[test]
    fn per_node_handoff_vote_of_a_voting_leader_passes() {
        let _decisions = leader_decides(Handoff::Vote(()), Handoff::Wait);
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            leader,
            true,
            false,
            Handoff::Wait,
        );
    }

    /// A planted control: the run-wide decision is `Vote`, the leader of term
    /// start 3 holds `Wait` on its own, and it voted early.
    #[test]
    #[should_panic(expected = "voted in view 3 without entry evidence at predecessor view 2")]
    fn per_node_early_vote_of_a_waiting_leader_is_rejected() {
        let _decisions = leader_decides(Handoff::Wait, Handoff::Vote(()));
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            leader,
            true,
            false,
            Handoff::Vote(()),
        );
    }

    #[test]
    #[should_panic(expected = "voted in view 3 without entry evidence at predecessor view 2")]
    fn handoff_leader_nullify_at_term_start_is_rejected() {
        let leader = term_start_leader(TermLength::ONE, ViewDelta::zero(), 3);
        check_early_vote(
            TermLength::ONE,
            ViewDelta::zero(),
            3,
            leader,
            true,
            true,
            Handoff::Vote(()),
        );
    }

    #[test]
    #[should_panic(expected = "voted in view 7 without entry evidence at predecessor view 6")]
    fn handoff_vote_inside_a_term_is_rejected() {
        // View 7 is the second view of a five-view term.
        let term_length = TermLength::new(NZU32!(5));
        let leader = term_start_leader(term_length, ViewDelta::zero(), 7);
        check_early_vote(
            term_length,
            ViewDelta::zero(),
            7,
            leader,
            true,
            false,
            Handoff::Vote(()),
        );
    }

    #[test]
    #[should_panic(
        expected = "certificate progression reaches view 6 without a value certificate at view 5"
    )]
    fn term_start_certificate_progression_is_checked_under_optimistic_lookahead() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let lookahead = ViewDelta::new(1);
        let rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        rep.certified.lock().insert(View::new(6));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            term_elector(term_length, lookahead),
            Epoch::new(0),
            term_length,
            lookahead,
            Handoff::Wait,
            &[rep],
        );
    }

    /// Summary reporter with certificates at `certified` (value certificates,
    /// as recorded history) plus `extra`, checked under `term_length` and
    /// `lookahead`.
    fn check_optimistic_progression(
        term_length: TermLength,
        lookahead: ViewDelta,
        certified: &[u64],
        extra: Option<ExtraActivity>,
    ) {
        let (participants, schemes) = vote_fixture();
        let mut rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        rep.certified
            .lock()
            .extend(certified.iter().copied().map(View::new));
        if let Some(extra) = extra {
            rep.report(extra(&schemes));
        }
        check_stable_term_votes(term_length, lookahead, Handoff::Wait, &[rep]);
    }

    #[test]
    fn optimistic_progression_within_issuance_window_passes() {
        let five = TermLength::new(NZU32!(5));
        check_optimistic_progression(five, ViewDelta::new(2), &[1, 2, 5], None);
        // View 2's issuance floor under lookahead 1 is genesis.
        check_optimistic_progression(five, ViewDelta::new(1), &[2], None);
        // View 5's only anchor, view 3, sits in the prior three-view term.
        check_optimistic_progression(
            TermLength::new(NZU32!(3)),
            ViewDelta::new(2),
            &[1, 3, 5],
            None,
        );
    }

    #[test]
    #[should_panic(
        expected = "certificate progression reaches optimistic view 5 without a value certificate anchor in 3..5"
    )]
    fn optimistic_progression_beyond_issuance_window_is_rejected() {
        check_optimistic_progression(
            TermLength::new(NZU32!(5)),
            ViewDelta::new(1),
            &[1, 2, 5],
            None,
        );
    }

    #[test]
    fn mid_term_notarization_after_anchor_passes() {
        check_optimistic_progression(
            TermLength::new(NZU32!(5)),
            ViewDelta::new(2),
            &[1, 2],
            Some(|schemes| Activity::Notarization(notarization_activity(schemes, 4, 3, 0xA))),
        );
    }

    #[test]
    #[should_panic(
        expected = "certificate progression reaches view 4 without a value certificate at view 3"
    )]
    fn mid_term_nullification_is_never_optimistic() {
        check_optimistic_progression(
            TermLength::new(NZU32!(5)),
            ViewDelta::new(2),
            &[1, 2],
            Some(|schemes| Activity::Nullification(nullification_activity(schemes, 4))),
        );
    }

    #[test]
    #[should_panic(
        expected = "certificate progression reaches view 4 without a value certificate at view 3"
    )]
    fn mid_term_finalization_is_never_optimistic() {
        check_optimistic_progression(
            TermLength::new(NZU32!(5)),
            ViewDelta::new(2),
            &[1, 2],
            Some(|schemes| Activity::Finalization(finalization_activity(schemes, 4, 3, 0xA))),
        );
    }

    #[test]
    #[should_panic(expected = "voted in view 2 without entry evidence at predecessor view 1")]
    fn single_view_terms_have_no_optimistic_lookahead() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.certified.lock().clear();
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(2, 1, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::new(1),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "correct signer notarized multiple payloads in view 5")]
    fn optimistic_lookahead_keeps_vote_equivocation_check() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let lookahead = ViewDelta::new(1);
        let mut rep = optimistic_vote_reporter(&participants, &schemes, term_length, lookahead);
        for payload in [0xA, 0xB] {
            rep.report(Activity::Notarize(
                Notarize::sign(&schemes[1], proposal(5, 4, payload)).unwrap(),
            ));
        }
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            term_elector(term_length, lookahead),
            Epoch::new(0),
            term_length,
            lookahead,
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "correct signer notarized multiple payloads in view 5")]
    fn correct_signer_notarizing_two_payloads_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(5, 4, 0xB)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "correct signer finalized multiple payloads in view 5")]
    fn correct_signer_finalizing_two_payloads_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[1], proposal(5, 4, 0xB)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    /// A recording reporter observing as participant `observer`, with the
    /// genesis-started history [`vote_reporter`] models.
    fn vote_recorder<S: Scheme<Sha256Digest>>(
        observer: usize,
        participants: &[S::Name],
        schemes: &[S],
    ) -> RecordingReporter<TestRng, S, RoundRobin, Sha256Digest> {
        let recorder = RecordingReporter::new(
            test_rng(),
            participants[observer].clone(),
            0,
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[observer].clone(),
                elector: RoundRobin::default(),
            },
        );
        recorder
            .inner()
            .certified
            .lock()
            .extend((1..=4).map(View::new));
        recorder
    }

    /// The vote checks a driver runs over `recorders`, with `byzantine` excluded.
    fn check_recorded_votes<S: Scheme<Sha256Digest>>(
        byzantine: &HashSet<usize>,
        recorders: &[RecordingReporter<TestRng, S, RoundRobin, Sha256Digest>],
    ) {
        check_recorded_vote_invariants_with_byzantine(
            byzantine,
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            recorders,
        );
    }

    /// `signer`'s notarize, or finalize, vote for payload 0xA at view 5 with `parent`.
    fn vote_for_parent(
        schemes: &[MockScheme],
        signer: usize,
        finalize: bool,
        parent: u64,
    ) -> Activity<MockScheme, Sha256Digest> {
        let proposal = proposal(5, parent, 0xA);
        if finalize {
            Activity::Finalize(Finalize::sign(&schemes[signer], proposal).unwrap())
        } else {
            Activity::Notarize(Notarize::sign(&schemes[signer], proposal).unwrap())
        }
    }

    /// Recorders observing as participants 2 and 3, the first holding a
    /// notarization of 0xA at view 5 that backs finalize votes for it.
    fn parent_recorders() -> ([AuditReporter; 2], Vec<MockScheme>) {
        let (participants, schemes) = vote_fixture();
        let mut recorders = [2, 3].map(|observer| vote_recorder(observer, &participants, &schemes));
        recorders[0].report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        (recorders, schemes)
    }

    /// Reports signer 1's votes for 0xA at view 5 with parents 3 and 4, both to
    /// participant 2's recorder or, when `split`, one to each of participants 2
    /// and 3, then runs the driver vote checks with `byzantine` excluded.
    fn check_parent_equivocation(finalize: bool, split: bool, byzantine: &HashSet<usize>) {
        let (mut recorders, schemes) = parent_recorders();
        for (index, parent) in [3, 4].into_iter().enumerate() {
            let recorder = &mut recorders[if split { index } else { 0 }];
            recorder.report(vote_for_parent(&schemes, 1, finalize, parent));
        }
        check_recorded_votes(byzantine, &recorders);
    }

    #[test]
    #[should_panic(expected = "correct signer notarized multiple exact proposals")]
    fn notarizes_of_one_payload_with_two_parents_across_reporters_are_rejected() {
        check_parent_equivocation(false, true, &HashSet::new());
    }

    #[test]
    #[should_panic(expected = "correct signer notarized multiple exact proposals")]
    fn notarizes_of_one_payload_with_two_parents_at_one_reporter_are_rejected() {
        check_parent_equivocation(false, false, &HashSet::new());
    }

    #[test]
    #[should_panic(expected = "correct signer finalized multiple exact proposals")]
    fn finalizes_of_one_payload_with_two_parents_across_reporters_are_rejected() {
        check_parent_equivocation(true, true, &HashSet::new());
    }

    #[test]
    #[should_panic(expected = "correct signer finalized multiple exact proposals")]
    fn finalizes_of_one_payload_with_two_parents_at_one_reporter_are_rejected() {
        check_parent_equivocation(true, false, &HashSet::new());
    }

    #[test]
    fn a_byzantine_signer_voting_one_payload_with_two_parents_passes() {
        for finalize in [false, true] {
            for split in [false, true] {
                check_parent_equivocation(finalize, split, &HashSet::from([1]));
            }
        }
    }

    #[test]
    fn one_proposal_seen_by_two_reporters_passes() {
        for finalize in [false, true] {
            let (mut recorders, schemes) = parent_recorders();
            for recorder in &mut recorders {
                recorder.report(vote_for_parent(&schemes, 1, finalize, 4));
            }
            check_recorded_votes(&HashSet::new(), &recorders);
        }
    }

    #[test]
    fn own_votes_with_two_parents_in_two_incarnations_pass() {
        for finalize in [false, true] {
            let ([mut recorder, _], schemes) = parent_recorders();
            recorder.report(vote_for_parent(&schemes, 2, finalize, 3));
            recorder.set_generation(1);
            recorder.report(vote_for_parent(&schemes, 2, finalize, 4));
            check_recorded_votes(&HashSet::new(), std::slice::from_ref(&recorder));
        }
    }

    #[test]
    #[should_panic(expected = "correct signer notarized multiple exact proposals")]
    fn a_certificate_signer_voting_another_parent_is_rejected() {
        // Signer 2's vote for parent 4 exists only inside the certificate.
        let (participants, schemes) = attributable_vote_fixture();
        let mut recorders = [0, 3].map(|observer| vote_recorder(observer, &participants, &schemes));
        recorders[0].report(Activity::Notarization(attributable_notarization(
            &schemes,
            &[0, 1, 2],
            0xA,
        )));
        recorders[1].report(Activity::Notarize(
            Notarize::sign(&schemes[2], proposal(5, 3, 0xA)).unwrap(),
        ));
        check_recorded_votes(&HashSet::new(), &recorders);
    }

    #[test]
    #[should_panic(expected = "vote equivocation in view 5")]
    fn correct_signer_nullifying_and_finalizing_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[1], round(5)).unwrap(),
        ));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn byzantine_signer_equivocation_is_allowed() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(5, 4, 0xA)).unwrap(),
        ));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(5, 4, 0xB)).unwrap(),
        ));
        rep.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(5)).unwrap(),
        ));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal(5, 4, 0xA)).unwrap(),
        ));
        let byzantine: HashSet<usize> = [0].into_iter().collect();
        check_vote_invariants_with_byzantine(
            &byzantine,
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "correct signer notarized multiple payloads in view 5")]
    fn conflicting_votes_across_reporters_are_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep_a = vote_reporter(&participants, &schemes);
        let mut rep_b = vote_reporter(&participants, &schemes);
        rep_a.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        rep_b.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(5, 4, 0xB)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep_a, rep_b],
        );
    }

    #[test]
    #[should_panic(expected = "fault evidence against correct signers")]
    fn fault_evidence_against_correct_signer_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        let evidence = ConflictingNotarize::new(
            Notarize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
            Notarize::sign(&schemes[1], proposal(5, 4, 0xB)).unwrap(),
        );
        rep.report(Activity::ConflictingNotarize(evidence));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn fault_evidence_against_byzantine_signer_is_allowed() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        let evidence = ConflictingNotarize::new(
            Notarize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
            Notarize::sign(&schemes[1], proposal(5, 4, 0xB)).unwrap(),
        );
        rep.report(Activity::ConflictingNotarize(evidence));
        let byzantine: HashSet<usize> = [1].into_iter().collect();
        check_vote_invariants_with_byzantine(
            &byzantine,
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    /// Assembles a quorum-backed notarization certificate over `proposal(view, parent, payload)`.
    fn notarization_activity(
        schemes: &[MockScheme],
        view: u64,
        parent: u64,
        payload: u8,
    ) -> SimplexNotarization<MockScheme, Sha256Digest> {
        notarization_activity_from(schemes, &[0, 1, 2], view, parent, payload)
    }

    fn notarization_activity_from(
        schemes: &[MockScheme],
        signers: &[usize],
        view: u64,
        parent: u64,
        payload: u8,
    ) -> SimplexNotarization<MockScheme, Sha256Digest> {
        assert_eq!(signers.len(), Q);
        let votes: Vec<_> = signers
            .iter()
            .map(|&signer| {
                Notarize::sign(&schemes[signer], proposal(view, parent, payload)).unwrap()
            })
            .collect();
        SimplexNotarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    fn finalization_activity_from(
        schemes: &[MockScheme],
        signers: &[usize],
        view: u64,
        parent: u64,
        payload: u8,
    ) -> SimplexFinalization<MockScheme, Sha256Digest> {
        assert_eq!(signers.len(), Q);
        let votes: Vec<_> = signers
            .iter()
            .map(|&signer| {
                Finalize::sign(&schemes[signer], proposal(view, parent, payload)).unwrap()
            })
            .collect();
        SimplexFinalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    /// Assembles a quorum-backed nullification certificate for `view`.
    fn nullification_activity(
        schemes: &[MockScheme],
        view: u64,
    ) -> SimplexNullification<MockScheme> {
        let votes: Vec<_> = schemes[..Q]
            .iter()
            .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round(view)).unwrap())
            .collect();
        SimplexNullification::from_nullifies(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    /// Assembles a quorum-backed finalization certificate over `proposal(view, parent, payload)`.
    fn finalization_activity(
        schemes: &[MockScheme],
        view: u64,
        parent: u64,
        payload: u8,
    ) -> SimplexFinalization<MockScheme, Sha256Digest> {
        let votes: Vec<_> = schemes[..Q]
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal(view, parent, payload)).unwrap())
            .collect();
        SimplexFinalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    type AuditReporter = RecordingReporter<TestRng, MockScheme, RoundRobin, Sha256Digest>;

    fn audit_reporter(
        observer: usize,
        participants: &[Ed25519PublicKey],
        schemes: &[MockScheme],
    ) -> AuditReporter {
        RecordingReporter::new(
            test_rng(),
            participants[observer].clone(),
            0,
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[observer].clone(),
                elector: RoundRobin::default(),
            },
        )
    }

    /// Audit reporter whose elector carries the checked term length, matching
    /// how the stable-term harnesses configure recording reporters.
    fn term_audit_reporter(
        observer: usize,
        participants: &[Ed25519PublicKey],
        schemes: &[MockScheme],
        term_length: TermLength,
    ) -> AuditReporter {
        optimistic_audit_reporter(
            observer,
            participants,
            schemes,
            term_length,
            ViewDelta::zero(),
        )
    }

    /// Audit reporter whose elector carries the checked term length and the
    /// optimistic lookahead its engine was started with.
    fn optimistic_audit_reporter(
        observer: usize,
        participants: &[Ed25519PublicKey],
        schemes: &[MockScheme],
        term_length: TermLength,
        optimistic_views: ViewDelta,
    ) -> AuditReporter {
        RecordingReporter::new(
            test_rng(),
            participants[observer].clone(),
            0,
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[observer].clone(),
                elector: term_elector(term_length, optimistic_views),
            },
        )
    }

    fn automaton_context(
        leader: Ed25519PublicKey,
        proposal: &Proposal<Sha256Digest>,
    ) -> Context<Sha256Digest, Ed25519PublicKey> {
        automaton_context_with_parent_digest(leader, proposal, digest(0xF))
    }

    fn automaton_context_with_parent_digest(
        leader: Ed25519PublicKey,
        proposal: &Proposal<Sha256Digest>,
        parent_digest: Sha256Digest,
    ) -> Context<Sha256Digest, Ed25519PublicKey> {
        Context {
            round: proposal.round,
            leader,
            parent: (proposal.parent, parent_digest),
        }
    }

    fn record_automaton(
        reporter: &AuditReporter,
        event: AutomatonEvent<Sha256Digest, Ed25519PublicKey>,
    ) {
        reporter.audit().record(Event::Automaton(event));
    }

    fn record_propose_success(reporter: &AuditReporter, proposal: &Proposal<Sha256Digest>) {
        let context = automaton_context(reporter.audit().observer().clone(), proposal);
        record_automaton(
            reporter,
            AutomatonEvent::ProposeCompleted {
                context,
                outcome: Completion::Returned(proposal.payload),
            },
        );
    }

    fn record_verify_result(
        reporter: &AuditReporter,
        leader: Ed25519PublicKey,
        proposal: &Proposal<Sha256Digest>,
        result: bool,
    ) {
        record_verify_result_with_parent_digest(reporter, leader, proposal, digest(0xF), result);
    }

    fn record_verify_result_with_parent_digest(
        reporter: &AuditReporter,
        leader: Ed25519PublicKey,
        proposal: &Proposal<Sha256Digest>,
        parent_digest: Sha256Digest,
        result: bool,
    ) {
        record_automaton(
            reporter,
            AutomatonEvent::VerifyCompleted {
                context: automaton_context_with_parent_digest(leader, proposal, parent_digest),
                payload: proposal.payload,
                outcome: Completion::Returned(result),
            },
        );
    }

    fn record_certify_result(
        reporter: &AuditReporter,
        proposal: &Proposal<Sha256Digest>,
        result: bool,
    ) {
        record_automaton(
            reporter,
            AutomatonEvent::CertifyCompleted {
                round: proposal.round,
                payload: proposal.payload,
                outcome: Completion::Returned(result),
            },
        );
    }

    fn record_certify_request(reporter: &AuditReporter, proposal: &Proposal<Sha256Digest>) {
        record_automaton(
            reporter,
            AutomatonEvent::CertifyRequested {
                round: proposal.round,
                payload: proposal.payload,
            },
        );
    }

    fn record_later_own_vote(reporter: &mut AuditReporter, schemes: &[MockScheme]) {
        // Advance without adding any certificate exit that would exempt the trigger.
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], Round::new(Epoch::new(1), View::new(1)))
                .unwrap(),
        ));
    }

    // A later own notarize vote with its acceptance evidence, at a view with no
    // entry requirement and no certificate exit that would exempt a trigger.
    fn record_later_own_notarize(reporter: &mut AuditReporter, schemes: &[MockScheme]) {
        let proposal = Proposal::new(
            Round::new(Epoch::new(1), View::new(1)),
            View::new(0),
            digest(0xB),
        );
        record_propose_success(reporter, &proposal);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal).unwrap(),
        ));
    }

    #[test]
    #[should_panic(expected = "advanced past timeout trigger without nullify")]
    fn dropped_proposal_must_make_progress() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(1, 0, 0xA);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeCompleted {
                context: automaton_context(participants[0].clone(), &proposal),
                outcome: Completion::Closed,
            },
        );
        record_later_own_vote(&mut reporter, &schemes);

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "advanced past timeout trigger without nullify")]
    fn rejected_verification_must_make_progress() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(1, 0, 0xA);
        record_verify_result(&reporter, participants[1].clone(), &proposal, false);
        record_later_own_vote(&mut reporter, &schemes);

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "advanced past timeout trigger without nullify")]
    fn later_own_notarize_is_timeout_progress_without_optimistic_lookahead() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        record_verify_result(
            &reporter,
            participants[1].clone(),
            &proposal(1, 0, 0xA),
            false,
        );
        record_later_own_notarize(&mut reporter, &schemes);

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    // Own notarize at `view` after a rejected verification at view 1, under a
    // five-view term with lookahead 1, on observed notarizations of views 1
    // to `view - 1`: the vote may be optimistic, so it only witnesses reaching
    // `view - 1`.
    fn own_notarize_after_rejected_verification(view: u64) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(1));
        record_verify_result(
            &reporter,
            participants[1].clone(),
            &proposal(1, 0, 0xA),
            false,
        );
        for parent in 1..view {
            record_peer_notarization(&mut reporter, &schemes, parent, 0xA);
        }
        let proposal = proposal(view, view - 1, 0xB);
        record_propose_success(&reporter, &proposal);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal).unwrap(),
        ));

        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    fn own_notarize_within_optimistic_lookahead_is_not_timeout_progress() {
        own_notarize_after_rejected_verification(2);
    }

    #[test]
    #[should_panic(expected = "advanced past timeout trigger without nullify")]
    fn own_notarize_beyond_optimistic_lookahead_is_timeout_progress() {
        own_notarize_after_rejected_verification(3);
    }

    #[test]
    #[should_panic(expected = "advanced past timeout trigger without nullify")]
    fn rejected_certification_must_make_progress() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        record_certify_result(&reporter, &proposal(1, 0, 0xA), false);
        record_later_own_vote(&mut reporter, &schemes);

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    // A dropped proposal, then a later own vote and no nullify, then a
    // successful certification of the dropped round, which exempts the trigger
    // in the whole log. With `at_stop`, a stop point falls before the
    // certification.
    fn timeout_exit_after_stop(at_stop: bool) {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(1, 0, 0xA);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeCompleted {
                context: automaton_context(participants[0].clone(), &proposal),
                outcome: Completion::Closed,
            },
        );
        record_later_own_vote(&mut reporter, &schemes);
        let stops = vec![vec![reporter.audit().len()]];
        record_certify_result(&reporter, &proposal, true);

        let stops = if at_stop { stops } else { Vec::new() };
        check_fuzz_invariants_at(TermLength::ONE, std::slice::from_ref(&reporter), &stops);
    }

    #[test]
    fn a_later_timeout_exit_passes_the_whole_log() {
        timeout_exit_after_stop(false);
    }

    #[test]
    #[should_panic(expected = "advanced past timeout trigger without nullify")]
    fn a_later_timeout_exit_fails_an_earlier_stop_point() {
        timeout_exit_after_stop(true);
    }

    #[test]
    fn timeout_trigger_exemptions_are_exact() {
        let round = proposal(7, 6, 0xA).round;
        let higher = proposal(8, 7, 0xB).round;
        let lower = proposal(6, 5, 0xC).round;
        let stale = proposal(5, 4, 0xD).round;
        let term_length = TermLength::new(NZU32!(5));
        let empty = BTreeSet::new();
        let exempted = |nullifications: &BTreeSet<Round>,
                        finalizations: &BTreeSet<Round>,
                        certifications: &BTreeSet<Round>| {
            timeout_trigger_exempted(
                round,
                term_length,
                nullifications,
                finalizations,
                certifications,
            )
        };

        assert!(exempted(&BTreeSet::from([lower]), &empty, &empty));
        assert!(exempted(&BTreeSet::from([higher]), &empty, &empty));
        assert!(exempted(&empty, &BTreeSet::from([higher]), &empty));
        assert!(exempted(&empty, &empty, &BTreeSet::from([round])));
        assert!(exempted(&empty, &empty, &BTreeSet::from([higher])));
        assert!(!exempted(
            &BTreeSet::from([stale]),
            &BTreeSet::from([lower]),
            &BTreeSet::from([lower])
        ));
    }

    #[test]
    fn higher_nullification_advancing_past_trigger_is_exempt() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let trigger = proposal(4, 3, 0xA);
        record_certify_result(&reporter, &trigger, false);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 5)));
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(6)).unwrap(),
        ));

        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    fn higher_successful_certification_exempts_timeout_trigger() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        record_certify_result(&reporter, &proposal(1, 0, 0xA), false);
        record_certify_result(&reporter, &proposal(2, 1, 0xB), true);
        record_later_own_vote(&mut reporter, &schemes);

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn timeout_trigger_is_satisfied_by_own_nullify() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(1, 0, 0xA);
        record_verify_result(&reporter, participants[1].clone(), &proposal, false);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], proposal.round).unwrap(),
        ));

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn timeout_trigger_from_prior_generation_is_exempt() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(1, 0, 0xA);
        record_verify_result(&reporter, participants[1].clone(), &proposal, false);
        reporter.set_generation(1);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeCompleted {
                context: automaton_context(participants[0].clone(), &proposal),
                outcome: Completion::Canceled,
            },
        );

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "advanced past timeout trigger without nullify")]
    fn prior_generation_nullify_does_not_exempt_live_trigger() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(1, 0, 0xA);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], proposal.round).unwrap(),
        ));
        reporter.set_generation(1);
        record_verify_result(&reporter, participants[1].clone(), &proposal, false);
        record_later_own_vote(&mut reporter, &schemes);

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    fn record_finalize_votes(
        reporter: &mut AuditReporter,
        schemes: &[MockScheme],
        proposal: &Proposal<Sha256Digest>,
        signers: impl IntoIterator<Item = usize>,
    ) {
        for signer in signers {
            reporter.report(Activity::Finalize(
                Finalize::sign(&schemes[signer], proposal.clone()).unwrap(),
            ));
        }
    }

    fn record_pending_finalize_recovery(
        reporter: &mut AuditReporter,
        schemes: &[MockScheme],
        proposal: &Proposal<Sha256Digest>,
    ) {
        record_finalize_votes(reporter, schemes, proposal, 0..Q);
        reporter.report(Activity::Notarization(notarization_activity(
            schemes,
            proposal.round.view().get(),
            proposal.parent.get(),
            proposal.payload.as_ref()[0],
        )));
    }

    #[test]
    fn finalize_recovery_drained_by_exact_finalization_passes() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);

        record_pending_finalize_recovery(&mut reporter, &schemes, &proposal);
        let earlier = unresolved_finalize_recoveries(&reporter);
        assert_eq!(earlier.get(&proposal), Some(&Q));
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 5, 4, 0xA,
        )));

        check_finalize_recoveries_drained(&reporter, &earlier);
    }

    #[test]
    #[should_panic(
        expected = "notarization plus finalize quorum without a leader proposal did not produce an exact finalization after quiescence"
    )]
    fn finalize_recovery_pending_across_quiescence_panics() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);

        record_pending_finalize_recovery(&mut reporter, &schemes, &proposal);
        let earlier = unresolved_finalize_recoveries(&reporter);

        check_finalize_recoveries_drained(&reporter, &earlier);
    }

    #[test]
    fn finalize_recovery_appearing_only_at_second_snapshot_is_pending() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);
        let earlier = BTreeMap::new();

        record_pending_finalize_recovery(&mut reporter, &schemes, &proposal);

        check_finalize_recoveries_drained(&reporter, &earlier);
    }

    #[test]
    fn finalize_recovery_drained_by_higher_floor_passes() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);

        record_pending_finalize_recovery(&mut reporter, &schemes, &proposal);
        let earlier = unresolved_finalize_recoveries(&reporter);
        assert_eq!(earlier.get(&proposal), Some(&Q));
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 6, 5, 0xB,
        )));

        check_finalize_recoveries_drained(&reporter, &earlier);
    }

    #[test]
    #[should_panic(
        expected = "notarization plus finalize quorum without a leader proposal did not produce an exact finalization"
    )]
    fn notarization_without_leader_proposal_must_unlock_finalize_quorum() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);

        // Match the batcher regression: the complete finalize quorum is
        // buffered before the notarization arrives.
        record_finalize_votes(&mut reporter, &schemes, &proposal, 0..Q);
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));

        check_notarization_unlocks_finalize_quorum(&reporter);
    }

    #[test]
    fn recovered_finalization_satisfies_unlocked_finalize_quorum() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);

        record_finalize_votes(&mut reporter, &schemes, &proposal, 0..Q);
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 5, 4, 0xA,
        )));

        check_notarization_unlocks_finalize_quorum(&reporter);
    }

    #[test]
    fn preexisting_finalized_floor_exempts_finalize_recovery() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);

        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 6, 5, 0xB,
        )));
        record_finalize_votes(&mut reporter, &schemes, &proposal, 0..Q);
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));

        check_notarization_unlocks_finalize_quorum(&reporter);
    }

    #[test]
    fn known_leader_proposal_does_not_arm_future_proposal_recovery() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);
        let leader = reporter.elector().elect(proposal.round, ());

        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[usize::from(leader)], proposal.clone()).unwrap(),
        ));
        record_finalize_votes(&mut reporter, &schemes, &proposal, 0..Q);
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));

        check_notarization_unlocks_finalize_quorum(&reporter);
    }

    #[test]
    #[should_panic(expected = "notarized multiple exact proposals")]
    fn exact_proposal_non_equivocation_rejects_same_payload_with_different_parents() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        for parent in [3, 4] {
            let proposal = proposal(5, parent, 0xA);
            record_propose_success(&reporter, &proposal);
            reporter.report(Activity::Notarize(
                Notarize::sign(&schemes[0], proposal).unwrap(),
            ));
        }
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "notarized multiple exact proposals")]
    fn peer_exact_proposal_non_equivocation_spans_observer_generations() {
        let (participants, schemes) = vote_fixture();
        let reporter_a = audit_reporter(0, &participants, &schemes);
        let mut reporter_b = audit_reporter(1, &participants, &schemes);
        reporter_b.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(5, 3, 0xA)).unwrap(),
        ));
        reporter_b.set_generation(1);
        reporter_b.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(5, 4, 0xA)).unwrap(),
        ));

        check_fuzz_invariants(TermLength::ONE, &[reporter_a, reporter_b]);
    }

    #[test]
    fn own_exact_proposal_non_equivocation_is_scoped_to_signer_generation() {
        let (participants, _) = vote_fixture();
        let observer = &participants[0];
        let mut votes = ExactVotes::new();
        for (generation, parent) in [(0, 3), (1, 4)] {
            let proposal = proposal(5, parent, 0xA);
            record_exact_proposal(
                &mut votes,
                generation,
                observer,
                proposal.round,
                observer,
                &proposal,
            );
        }

        assert_eq!(votes.len(), 2);
        assert!(votes.values().all(|proposals| proposals.len() == 1));
    }

    #[test]
    #[should_panic(expected = "conflicting notarization history")]
    fn complete_history_rejects_overwritten_conflicting_notarizations() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 3, 0xA,
        )));
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "conflicting finalization history")]
    fn complete_history_rejects_overwritten_conflicting_finalizations() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 5, 3, 0xA,
        )));
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 5, 4, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local notarize without successful propose/verify")]
    fn local_notarize_without_application_acceptance_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn canceled_application_request_without_a_vote_is_an_allowed_prefix() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeCompleted {
                context: automaton_context(participants[0].clone(), &proposal),
                outcome: Completion::Canceled,
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn rejection_under_another_parent_digest_does_not_override_acceptance() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(1, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        record_verify_result_with_parent_digest(
            &reporter,
            participants[0].clone(),
            &proposal,
            digest(0xE),
            false,
        );
        record_verify_result_with_parent_digest(
            &reporter,
            participants[0].clone(),
            &proposal,
            digest(0xF),
            true,
        );
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal).unwrap(),
        ));
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[1], round(5)).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local finalize without successful certification")]
    fn local_finalize_without_successful_certification_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "certification activity without a true automaton result")]
    fn certification_activity_without_successful_result_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Certification(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn timeout_trigger_without_advancement_is_allowed() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        record_certify_result(&reporter, &proposal(5, 4, 0xA), false);
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    fn record_voter_trace(
        reporter: &AuditReporter,
        kind: VoterTraceKind,
        view: u64,
        parent: Option<u64>,
    ) {
        reporter.audit().record(Event::VoterTrace {
            kind,
            round: round(view),
            parent: parent.map(View::new),
        });
    }

    #[test]
    fn answer_before_consumption_is_pending_even_after_nullify_report() {
        rejected_view_request(2, false, false, false);
    }

    #[test]
    fn request_in_next_term_after_rejection_is_allowed() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let leader = leader_index(
            &participants,
            term_elector(term_length, ViewDelta::zero()),
            6,
        );
        let mut reporter = term_audit_reporter(leader, &participants, &schemes, term_length);
        let failed = proposal(1, 0, 0xA);
        record_certify_result(&reporter, &failed, false);
        record_voter_trace(&reporter, VoterTraceKind::CertifyFailed, 1, None);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[leader], failed.round).unwrap(),
        ));
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: Context {
                    round: round(6),
                    leader: participants[leader].clone(),
                    parent: (View::new(0), digest(0xF)),
                },
            },
        );
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used as parent")]
    fn request_on_rejected_direct_child_is_rejected() {
        rejected_view_request(2, true, false, false);
    }

    #[test]
    #[should_panic(expected = "failed certification used as parent")]
    fn request_on_rejected_same_term_descendant_is_rejected() {
        rejected_view_request(3, true, false, false);
    }

    #[test]
    fn request_on_same_term_descendant_before_consumption_is_allowed() {
        rejected_view_request(3, false, false, false);
    }

    #[test]
    #[should_panic(expected = "failed certification used as parent")]
    fn request_on_other_payload_in_rejected_view_is_rejected() {
        rejected_view_request(2, true, false, true);
    }

    #[test]
    fn request_on_other_payload_before_consumption_is_allowed() {
        rejected_view_request(2, false, false, true);
    }

    #[test]
    fn observed_finalization_heals_rejected_descendant_request() {
        rejected_view_request(3, true, true, false);
    }

    #[test]
    #[should_panic(expected = "failed certification used as parent")]
    fn next_term_request_on_rejected_term_descendant_is_rejected() {
        next_term_parent_request(5);
    }

    #[test]
    fn next_term_request_on_safe_parent_is_allowed() {
        next_term_parent_request(0);
    }

    fn next_term_parent_request(parent: u64) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let leader = leader_index(
            &participants,
            term_elector(term_length, ViewDelta::zero()),
            6,
        );
        let observer = (leader + 1) % participants.len();
        let reporter = term_audit_reporter(observer, &participants, &schemes, term_length);
        record_certify_result(&reporter, &proposal(1, 0, 0xA), false);
        record_voter_trace(&reporter, VoterTraceKind::CertifyFailed, 1, None);
        let child = proposal(6, parent, 0xB);
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context_with_parent_digest(
                    participants[leader].clone(),
                    &child,
                    digest(0xC),
                ),
                payload: child.payload,
            },
        );
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used in certify request")]
    fn certification_of_rejected_same_term_descendant_is_rejected() {
        certify_after_rejection(3);
    }

    #[test]
    fn certification_in_next_term_after_rejection_is_allowed() {
        certify_after_rejection(6);
    }

    fn certify_after_rejection(view: u64) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let reporter = term_audit_reporter(0, &participants, &schemes, term_length);
        record_certify_result(&reporter, &proposal(1, 0, 0xA), false);
        record_certify_request(&reporter, &proposal(view, view - 1, 0xB));
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used in vote")]
    fn finalize_of_rejected_proposal_is_rejected_without_trace() {
        finalize_after_rejection(1);
    }

    #[test]
    fn finalize_in_next_term_after_rejection_is_allowed() {
        finalize_after_rejection(6);
    }

    fn finalize_after_rejection(view: u64) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter = term_audit_reporter(0, &participants, &schemes, term_length);
        let failed = proposal(1, 0, 0xA);
        record_certify_result(&reporter, &failed, false);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], failed.round).unwrap(),
        ));
        let safe = proposal(6, 5, 0xC);
        record_certify_result(&reporter, &safe, true);
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 6, 5, 0xC,
        )));
        let voted = match view {
            1 => failed,
            3 => proposal(3, 2, 0xB),
            6 => safe,
            _ => unreachable!(),
        };
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], voted).unwrap(),
        ));
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    fn rejected_view_request(view: u64, consumed: bool, finalized: bool, other_payload: bool) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let leader = leader_index(
            &participants,
            term_elector(term_length, ViewDelta::zero()),
            view,
        );
        let mut reporter = term_audit_reporter(leader, &participants, &schemes, term_length);
        let failed = proposal(1, 0, 0xA);
        record_certify_result(&reporter, &failed, false);
        if consumed {
            record_voter_trace(&reporter, VoterTraceKind::CertifyFailed, 1, None);
        }
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[leader], failed.round).unwrap(),
        ));
        if finalized {
            let signers: Vec<_> = (0..participants.len())
                .filter(|&signer| signer != leader)
                .collect();
            reporter.report(Activity::Finalization(finalization_activity_from(
                &schemes, &signers, 1, 0, 0xA,
            )));
        }
        let child = proposal(view, view - 1, 0xB);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: Context {
                    round: child.round,
                    leader: participants[leader].clone(),
                    parent: (
                        child.parent,
                        if other_payload {
                            digest(0xF)
                        } else if view == 2 {
                            failed.payload
                        } else {
                            digest(0xC)
                        },
                    ),
                },
            },
        );
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used in vote")]
    fn vote_on_rejected_same_term_descendant_is_rejected() {
        notarize_after_rejection(2, true);
    }

    #[test]
    fn vote_before_rejection_consumption_is_allowed() {
        notarize_after_rejection(2, false);
    }

    #[test]
    fn notarize_of_rejected_view_after_rejection_is_allowed() {
        notarize_after_rejection(1, true);
    }

    fn notarize_after_rejection(view: u64, consumed: bool) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let leader = leader_index(
            &participants,
            term_elector(term_length, ViewDelta::zero()),
            2,
        );
        let observer = (leader + 1) % participants.len();
        let mut reporter = optimistic_audit_reporter(
            observer,
            &participants,
            &schemes,
            term_length,
            ViewDelta::new(1),
        );
        let failed = proposal(1, 0, 0xA);
        let child = proposal(2, 1, 0xB);
        record_peer_notarization(&mut reporter, &schemes, 1, 0xA);
        record_verify_result_with_parent_digest(
            &reporter,
            participants[leader].clone(),
            &child,
            failed.payload,
            true,
        );
        record_certify_result(&reporter, &failed, false);
        if consumed {
            record_voter_trace(&reporter, VoterTraceKind::CertifyFailed, 1, None);
        }
        record_verify_result_with_parent_digest(
            &reporter,
            participants[leader].clone(),
            &failed,
            digest(0xF),
            true,
        );
        record_voter_trace(&reporter, VoterTraceKind::Notarize, view, Some(view - 1));
        reporter.report(Activity::Notarize(
            Notarize::sign(
                &schemes[observer],
                if view == 1 { failed.clone() } else { child },
            )
            .unwrap(),
        ));
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[observer], failed.round).unwrap(),
        ));
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used in vote")]
    fn next_term_notarize_on_rejected_parent_is_rejected() {
        next_term_notarize_on_rejected_parent(true);
    }

    #[test]
    fn next_term_notarize_before_consumption_is_allowed() {
        next_term_notarize_on_rejected_parent(false);
    }

    fn next_term_notarize_on_rejected_parent(consumed: bool) {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        record_certify_result(&reporter, &proposal(1, 0, 0xA), false);
        if consumed {
            record_voter_trace(&reporter, VoterTraceKind::CertifyFailed, 1, None);
        }
        record_voter_trace(&reporter, VoterTraceKind::Notarize, 2, Some(1));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used in vote")]
    fn finalize_trace_after_rejected_answer_is_rejected() {
        finalize_trace_around_answer(true);
    }

    #[test]
    fn finalize_trace_before_rejected_answer_is_allowed() {
        finalize_trace_around_answer(false);
    }

    fn finalize_trace_around_answer(answer_first: bool) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let reporter = term_audit_reporter(0, &participants, &schemes, term_length);
        let failed = proposal(1, 0, 0xA);
        if answer_first {
            record_certify_result(&reporter, &failed, false);
        }
        record_voter_trace(&reporter, VoterTraceKind::Finalize, 2, None);
        if !answer_first {
            record_certify_result(&reporter, &failed, false);
        }
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "voter rejection trace without a false certification result")]
    fn rejection_trace_without_false_answer_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        record_voter_trace(&reporter, VoterTraceKind::CertifyFailed, 1, None);
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn batcher_lag_after_rejection_does_not_reorder_own_votes() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let leader = leader_index(
            &participants,
            term_elector(term_length, ViewDelta::zero()),
            2,
        );
        let observer = (leader + 1) % participants.len();
        let mut reporter = optimistic_audit_reporter(
            observer,
            &participants,
            &schemes,
            term_length,
            ViewDelta::new(1),
        );
        let failed = proposal(1, 0, 0xA);
        let child = proposal(2, 1, 0xB);
        record_peer_notarization(&mut reporter, &schemes, 1, 0xA);
        record_verify_result_with_parent_digest(
            &reporter,
            participants[leader].clone(),
            &child,
            failed.payload,
            true,
        );
        record_voter_trace(&reporter, VoterTraceKind::Notarize, 2, Some(1));
        record_certify_result(&reporter, &failed, false);
        record_voter_trace(&reporter, VoterTraceKind::CertifyFailed, 1, None);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[observer], failed.round).unwrap(),
        ));
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[observer], child).unwrap(),
        ));
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used in vote")]
    fn finalize_on_rejected_same_term_descendant_is_rejected() {
        finalize_after_rejection(3);
    }

    /// Generation 0 of an observer whose application rejected certification of
    /// the returned proposal, then restarts it, so callers record generation 1.
    fn rejected_before_restart(
        participants: &[Ed25519PublicKey],
        schemes: &[MockScheme],
    ) -> (AuditReporter, Proposal<Sha256Digest>) {
        let reporter = audit_reporter(0, participants, schemes);
        let failed = proposal(1, 0, 0xA);
        record_certify_request(&reporter, &failed);
        record_certify_result(&reporter, &failed, false);
        reporter.set_generation(1);
        (reporter, failed)
    }

    /// A verify request for a child of `parent` in view 2, which epoch-0 round
    /// robin assigns to participant 2.
    fn verify_child_of(
        reporter: &AuditReporter,
        participants: &[Ed25519PublicKey],
        parent: &Proposal<Sha256Digest>,
    ) {
        let child = proposal(2, 1, 0xB);
        record_automaton(
            reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context_with_parent_digest(
                    participants[2].clone(),
                    &child,
                    parent.payload,
                ),
                payload: child.payload,
            },
        );
    }

    #[test]
    fn rejection_lost_to_restart_leaves_the_parent_pending() {
        let (participants, schemes) = vote_fixture();
        let (reporter, failed) = rejected_before_restart(&participants, &schemes);
        // Replay requests certification again, so the rejection never reached
        // the journal and the proposal is pending while the request is open.
        record_certify_request(&reporter, &failed);
        verify_child_of(&reporter, &participants, &failed);
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn parent_used_before_its_repeated_request_is_pending() {
        let (participants, schemes) = vote_fixture();
        let (reporter, failed) = rejected_before_restart(&participants, &schemes);
        // The restarted leader of view 4 prepares on the tail before replay
        // requests its certification again.
        let child = proposal(4, 1, 0xB);
        record_automaton(
            &reporter,
            AutomatonEvent::PrepareRequested {
                context: automaton_context_with_parent_digest(
                    participants[0].clone(),
                    &child,
                    failed.payload,
                ),
            },
        );
        record_certify_request(&reporter, &failed);
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used as parent")]
    fn recorded_rejection_cannot_be_used_after_restart() {
        let (participants, schemes) = vote_fixture();
        let (reporter, failed) = rejected_before_restart(&participants, &schemes);
        // No repeated request: replay restored the recorded rejection.
        verify_child_of(&reporter, &participants, &failed);
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "failed certification used as parent")]
    fn repeated_rejection_cannot_be_used() {
        let (participants, schemes) = vote_fixture();
        let (mut reporter, failed) = rejected_before_restart(&participants, &schemes);
        record_certify_request(&reporter, &failed);
        record_certify_result(&reporter, &failed, false);
        record_voter_trace(&reporter, VoterTraceKind::CertifyFailed, 1, None);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], failed.round).unwrap(),
        ));
        verify_child_of(&reporter, &participants, &failed);
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "non-leader requested proposal")]
    fn non_leader_proposal_request_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(1, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: automaton_context(participants[0].clone(), &proposal),
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "automaton contexts disagree on leader")]
    fn correct_automaton_contexts_with_different_leaders_are_rejected() {
        let (participants, schemes) = vote_fixture();
        let reporter_a = audit_reporter(0, &participants, &schemes);
        let reporter_b = audit_reporter(1, &participants, &schemes);
        let parent = proposal(4, 3, 0xF);
        record_certify_result(&reporter_a, &parent, true);
        record_certify_result(&reporter_b, &parent, true);
        let proposal = proposal(5, 4, 0xA);
        record_automaton(
            &reporter_a,
            AutomatonEvent::ProposeRequested {
                context: automaton_context(participants[0].clone(), &proposal),
            },
        );
        record_automaton(
            &reporter_b,
            AutomatonEvent::ProposeRequested {
                context: automaton_context(participants[1].clone(), &proposal),
            },
        );
        check_fuzz_invariants(TermLength::ONE, &[reporter_a, reporter_b]);
    }

    #[test]
    #[should_panic(expected = "certification/finalize proposal mismatch")]
    fn certification_and_finalize_with_different_parents_are_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let certified = proposal(5, 3, 0xA);
        let finalized = proposal(5, 4, 0xA);
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        record_certify_result(&reporter, &certified, true);
        reporter.report(Activity::Certification(notarization_activity(
            &schemes, 5, 3, 0xA,
        )));
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], finalized).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn local_notarize_accepts_complete_prior_parent_gap() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(5, 2, 0xA);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 3)));
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        record_propose_success(&reporter, &proposal);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local notarize skips view 4 without covering nullification")]
    fn local_notarize_rejects_missing_parent_gap_nullification() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(5, 2, 0xA);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 3)));
        record_propose_success(&reporter, &proposal);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local finalize without prior matching notarization")]
    fn local_finalize_rejects_notarization_with_different_parent() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let finalized = proposal(5, 4, 0xA);
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 3, 0xA,
        )));
        record_certify_result(&reporter, &finalized, true);
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], finalized).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn local_finalize_of_recovered_notarization_does_not_require_gap_history() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(5, 2, 0xA);
        // A finalizer may recover the notarization directly; the quorum that
        // formed it proves safe voting without requiring this node to retain
        // each earlier nullification locally.
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            5,
            2,
            0xA,
        )));
        record_certify_result(&reporter, &proposal, true);
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn received_finalization_does_not_require_local_notarization_observation() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(3, &participants, &schemes);
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 5, 4, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "disagree on the genesis parent digest")]
    fn diverging_genesis_contexts_are_rejected() {
        let (participants, schemes) = vote_fixture();
        let rep_a = audit_reporter(1, &participants, &schemes);
        let rep_b = audit_reporter(0, &participants, &schemes);
        record_automaton(
            &rep_a,
            AutomatonEvent::ProposeRequested {
                context: automaton_context_with_parent_digest(
                    participants[1].clone(),
                    &proposal(1, 0, 0xA),
                    digest(0xE),
                ),
            },
        );
        record_automaton(
            &rep_b,
            AutomatonEvent::VerifyRequested {
                context: automaton_context_with_parent_digest(
                    participants[1].clone(),
                    &proposal(1, 0, 0xA),
                    digest(0xD),
                ),
                payload: digest(0xA),
            },
        );
        check_fuzz_invariants(TermLength::ONE, &[rep_a, rep_b]);
    }

    #[test]
    #[should_panic(expected = "disagrees with elector-derived leader")]
    fn initial_context_leader_must_match_elector() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        // Epoch-0 rotation elects participant 1 for view 1; no certificate
        // unlocks the initial view, so only direct elector derivation can
        // catch a consistently wrong leader here.
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context_with_parent_digest(
                    participants[2].clone(),
                    &proposal(1, 0, 0xA),
                    digest(0xB),
                ),
                payload: digest(0xA),
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 5")]
    fn own_notarize_without_predecessor_certificate_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);
        record_propose_success(&reporter, &proposal);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local nullify without entry evidence for view 5")]
    fn own_nullify_without_predecessor_certificate_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(5)).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    /// Runs the audit checks after confirming that every reported activity
    /// verified, so a control cannot pass on dropped input.
    fn check_audited(term_length: TermLength, reporters: &[AuditReporter]) {
        for reporter in reporters {
            reporter.inner().assert_no_invalid();
        }
        check_fuzz_invariants(term_length, reporters);
    }

    /// Records `proposal` as proposed by the reporter's observer, whose index
    /// is `observer`, then its own notarize vote.
    fn record_own_notarize(
        reporter: &mut AuditReporter,
        schemes: &[MockScheme],
        observer: usize,
        proposal: Proposal<Sha256Digest>,
    ) {
        record_propose_success(reporter, &proposal);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[observer], proposal).unwrap(),
        ));
    }

    /// Reports a notarization of `proposal(view, view - 1, payload)` signed by
    /// participants 1 to 3.
    fn record_peer_notarization(
        reporter: &mut AuditReporter,
        schemes: &[MockScheme],
        view: u64,
        payload: u8,
    ) {
        reporter.report(Activity::Notarization(notarization_activity_from(
            schemes,
            &[1, 2, 3],
            view,
            view - 1,
            payload,
        )));
    }

    #[test]
    fn own_notarize_without_predecessor_certificate_passes_under_optimistic_lookahead() {
        // Five-view terms and lookahead 1: the notarization of view 3 anchors
        // views 4 and 5, the parent of 4, and the vote at 4 is the parent of 5.
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(1));
        record_peer_notarization(&mut reporter, &schemes, 3, 0xA);
        record_own_notarize(&mut reporter, &schemes, 0, proposal(4, 3, 0xB));
        record_own_notarize(&mut reporter, &schemes, 0, proposal(5, 4, 0xC));
        check_audited(term_length, std::slice::from_ref(&reporter));
    }

    /// Audit log of observer 0 under five-view terms and `lookahead`: it
    /// observes a notarization of view 2, then notarizes views `first` to
    /// `last` in a chain, each on the preceding view, and finally reports
    /// `extra`.
    fn check_audited_optimistic_chain(
        lookahead: ViewDelta,
        first: u64,
        last: u64,
        extra: Option<ExtraActivity>,
    ) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, lookahead);
        record_peer_notarization(&mut reporter, &schemes, 2, 0xA);
        for view in first..=last {
            record_own_notarize(
                &mut reporter,
                &schemes,
                0,
                proposal(view, view - 1, view as u8),
            );
        }
        if let Some(extra) = extra {
            reporter.report(extra(&schemes));
        }
        check_audited(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    fn own_optimistic_chain_within_issuance_window_passes() {
        check_audited_optimistic_chain(ViewDelta::new(2), 3, 5, None);
        check_audited_optimistic_chain(ViewDelta::new(1), 3, 4, None);
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 5")]
    fn own_optimistic_notarize_beyond_issuance_window_is_rejected() {
        // View 5's floor under lookahead 1 is view 3, above the anchor at 2.
        check_audited_optimistic_chain(ViewDelta::new(1), 3, 5, None);
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 4")]
    fn own_optimistic_notarize_without_parent_evidence_is_rejected() {
        // Anchored at view 2, but neither a vote nor a certificate at view 3.
        check_audited_optimistic_chain(ViewDelta::new(2), 4, 4, None);
    }

    #[test]
    #[should_panic(expected = "local nullify without entry evidence for view 4")]
    fn own_mid_term_nullify_is_never_optimistic() {
        // The same log would admit a notarize vote at view 4.
        check_audited_optimistic_chain(
            ViewDelta::new(2),
            3,
            3,
            Some(|schemes| {
                Activity::Nullify(Nullify::sign::<Sha256Digest>(&schemes[0], round(4)).unwrap())
            }),
        );
    }

    /// Observer 0 under five-view terms and lookahead 2 enters view 3 on a
    /// finalization of view 2, notarizes views 3 and 4 (view 4 ahead of view
    /// 3's certification), observes both notarizations, and its automaton
    /// certifies view 4. It certifies view 3 locally only when
    /// `certified_parent`, then reports `last` for view 4.
    fn check_own_mid_term_after_optimistic_vote(certified_parent: bool, last: ExtraActivity) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(2));
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 2, 1, 2,
        )));
        record_own_notarize(&mut reporter, &schemes, 0, proposal(3, 2, 3));
        record_own_notarize(&mut reporter, &schemes, 0, proposal(4, 3, 4));
        record_peer_notarization(&mut reporter, &schemes, 3, 3);
        record_peer_notarization(&mut reporter, &schemes, 4, 4);
        if certified_parent {
            record_certify_result(&reporter, &proposal(3, 2, 3), true);
            reporter.report(Activity::Certification(notarization_activity_from(
                &schemes,
                &[1, 2, 3],
                3,
                2,
                3,
            )));
        }
        record_certify_result(&reporter, &proposal(4, 3, 4), true);
        reporter.report(last(&schemes));
        check_audited(term_length, std::slice::from_ref(&reporter));
    }

    fn own_finalize_at_view_4(schemes: &[MockScheme]) -> Activity<MockScheme, Sha256Digest> {
        Activity::Finalize(Finalize::sign(&schemes[0], proposal(4, 3, 4)).unwrap())
    }

    fn own_certification_at_view_4(schemes: &[MockScheme]) -> Activity<MockScheme, Sha256Digest> {
        Activity::Certification(notarization_activity_from(schemes, &[1, 2, 3], 4, 3, 4))
    }

    #[test]
    fn own_mid_term_finalize_after_certified_parent_passes() {
        check_own_mid_term_after_optimistic_vote(true, own_certification_at_view_4);
        check_own_mid_term_after_optimistic_vote(true, own_finalize_at_view_4);
    }

    #[test]
    #[should_panic(expected = "local finalize without certified predecessor for mid-term view 4")]
    fn own_mid_term_finalize_is_never_optimistic() {
        // View 3 is notarized but not certified locally.
        check_own_mid_term_after_optimistic_vote(false, own_finalize_at_view_4);
    }

    #[test]
    #[should_panic(
        expected = "local certification without certified predecessor for mid-term view 4"
    )]
    fn own_mid_term_certification_is_never_optimistic() {
        check_own_mid_term_after_optimistic_vote(false, own_certification_at_view_4);
    }

    /// One entry of observer 0's scripted log, for `proposal(view, view - 1,
    /// view)`.
    enum Logged {
        /// A notarization signed by participants 1 to 3.
        Peer(u64),
        /// Observer 0's own proposal and notarize vote.
        Own(u64),
    }

    /// Replays `log` for observer 0 under five-view terms and `lookahead`,
    /// then runs the summary vote checks, which see only the union and so
    /// accept any order of the same entries, and then the audit checks.
    fn check_audited_log(lookahead: ViewDelta, log: &[Logged]) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, lookahead);
        for entry in log {
            match *entry {
                Logged::Peer(view) => {
                    record_peer_notarization(&mut reporter, &schemes, view, view as u8)
                }
                Logged::Own(view) => record_own_notarize(
                    &mut reporter,
                    &schemes,
                    0,
                    proposal(view, view - 1, view as u8),
                ),
            }
        }
        check_stable_term_votes(
            term_length,
            lookahead,
            Handoff::Wait,
            std::slice::from_ref(reporter.inner()),
        );
        check_audited(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    fn own_votes_in_log_order_pass() {
        // View 3's floor under lookahead 1 is view 1.
        check_audited_log(
            ViewDelta::new(1),
            &[
                Logged::Own(1),
                Logged::Own(2),
                Logged::Peer(1),
                Logged::Own(3),
            ],
        );
        check_audited_log(
            ViewDelta::new(2),
            &[Logged::Peer(2), Logged::Own(3), Logged::Own(4)],
        );
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 4")]
    fn own_vote_before_its_parent_vote_is_rejected_by_the_audit_only() {
        // Anchored by view 2, but the vote at view 3 is logged later.
        check_audited_log(
            ViewDelta::new(2),
            &[Logged::Peer(2), Logged::Own(4), Logged::Own(3)],
        );
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn own_vote_before_its_anchor_is_rejected_by_the_audit_only() {
        // The parent vote at view 2 is logged, but the only anchor, the
        // notarization of view 1, arrives after the vote at view 3.
        check_audited_log(
            ViewDelta::new(1),
            &[
                Logged::Own(1),
                Logged::Own(2),
                Logged::Own(3),
                Logged::Peer(1),
            ],
        );
    }

    /// Observer 0 under five-view terms and `lookahead` observes a bare
    /// notarization of view 4 and notarizes view 5 on it without voting at 4.
    fn check_vote_on_observed_parent(lookahead: ViewDelta) {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, lookahead);
        record_peer_notarization(&mut reporter, &schemes, 4, 0xB);
        let vote = proposal(5, 4, 0xC);
        record_verify_result(&reporter, participants[1].clone(), &vote, true);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], vote).unwrap(),
        ));
        check_audited(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    fn own_optimistic_notarize_on_observed_parent_notarization_passes() {
        check_vote_on_observed_parent(ViewDelta::new(1));
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 5")]
    fn bare_parent_notarization_is_no_entry_evidence_without_lookahead() {
        check_vote_on_observed_parent(ViewDelta::zero());
    }

    #[test]
    fn own_pipelined_handoff_vote_then_optimistic_vote_passes() {
        // Three-view terms and lookahead 2: the incoming leader of term start
        // 4 enters view 3 on a finalization of view 2, notarizes it, casts its
        // handoff vote at 4 on that vote, then notarizes view 5, whose only
        // anchor is the finalization of view 2 in the prior term.
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(3));
        let lookahead = ViewDelta::new(2);
        let elector = term_elector(term_length, lookahead);
        let leader = leader_index(&participants, elector.clone(), 4);
        let outgoing = leader_index(&participants, elector, 3);
        let mut reporter =
            optimistic_audit_reporter(leader, &participants, &schemes, term_length, lookahead);
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 2, 1, 0xA,
        )));
        let parent = proposal(3, 2, 0xB);
        record_verify_result(&reporter, participants[outgoing].clone(), &parent, true);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[leader], parent.clone()).unwrap(),
        ));
        let handoff = proposal(4, 3, 0xC);
        record_automaton(
            &reporter,
            AutomatonEvent::PrepareCompleted {
                context: Context {
                    round: handoff.round,
                    leader: participants[leader].clone(),
                    parent: (parent.round.view(), parent.payload),
                },
                outcome: Completion::Returned(Handoff::Vote(handoff.payload)),
            },
        );
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[leader], handoff).unwrap(),
        ));
        let next = proposal(5, 4, 0xD);
        record_propose_success(&reporter, &next);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[leader], next).unwrap(),
        ));
        check_audited(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    fn optimistic_evidence_survives_a_restart() {
        // Five-view terms and lookahead 1: the anchor at view 1 and the vote
        // at view 2 come from generation 0; generation 1 replays only the
        // vote, then notarizes view 3 on both.
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(1));
        record_peer_notarization(&mut reporter, &schemes, 1, 0xA);
        record_own_notarize(&mut reporter, &schemes, 0, proposal(2, 1, 0xB));
        reporter.set_generation(1);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(2, 1, 0xB)).unwrap(),
        ));
        record_own_notarize(&mut reporter, &schemes, 0, proposal(3, 2, 0xC));
        check_audited(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 6")]
    fn own_term_start_notarize_without_predecessor_certificate_is_rejected_under_optimistic_lookahead()
     {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(1));
        let proposal = proposal(6, 5, 0xA);
        record_propose_success(&reporter, &proposal);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    /// How the leader of a term start holds the outgoing view it builds on.
    enum ParentHold {
        /// Its own notarize vote for the parent.
        OwnVote,
        /// An observed notarization of `payload` at the parent view.
        Observed(u8),
    }

    /// Audit log of the leader of term start 3 under single-view terms: it
    /// holds the outgoing view 2 as `hold`, its application answers
    /// `decision` for the term-start candidate on parent `(2, 0xA)` (an
    /// ordinary proposal when `None`), and it casts its own notarize for that
    /// candidate while view 2 never certifies.
    fn audited_term_start_vote(
        hold: ParentHold,
        decision: Option<Handoff<Sha256Digest>>,
    ) -> AuditReporter {
        let (participants, schemes) = vote_fixture();
        let leader = leader_index(&participants, RoundRobin::default(), 3);
        let outgoing = leader_index(&participants, RoundRobin::default(), 2);
        let mut reporter = audit_reporter(leader, &participants, &schemes);
        let parent = proposal(2, 1, 0xA);
        let candidate = proposal(3, 2, 0xB);
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 1, 0, 0xC,
        )));
        match hold {
            ParentHold::OwnVote => {
                record_verify_result_with_parent_digest(
                    &reporter,
                    participants[outgoing].clone(),
                    &parent,
                    digest(0xC),
                    true,
                );
                reporter.report(Activity::Notarize(
                    Notarize::sign(&schemes[leader], parent.clone()).unwrap(),
                ));
            }
            ParentHold::Observed(payload) => {
                reporter.report(Activity::Notarization(notarization_activity(
                    &schemes, 2, 1, payload,
                )));
            }
        }
        let context = Context {
            round: candidate.round,
            leader: participants[leader].clone(),
            parent: (parent.round.view(), parent.payload),
        };
        let event = match decision {
            Some(handoff) => AutomatonEvent::PrepareCompleted {
                context,
                outcome: Completion::Returned(handoff),
            },
            None => AutomatonEvent::ProposeCompleted {
                context,
                outcome: Completion::Returned(candidate.payload),
            },
        };
        record_automaton(&reporter, event);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[leader], candidate).unwrap(),
        ));
        reporter
    }

    fn check_audited_term_start_vote(hold: ParentHold, decision: Option<Handoff<Sha256Digest>>) {
        let reporter = audited_term_start_vote(hold, decision);
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn audited_pipelined_handoff_vote_passes() {
        check_audited_term_start_vote(ParentHold::OwnVote, Some(Handoff::Vote(digest(0xB))));
    }

    #[test]
    fn audited_handoff_vote_on_observed_notarization_passes() {
        check_audited_term_start_vote(ParentHold::Observed(0xA), Some(Handoff::Vote(digest(0xB))));
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn audited_handoff_vote_on_other_notarized_payload_is_rejected() {
        check_audited_term_start_vote(ParentHold::Observed(0xD), Some(Handoff::Vote(digest(0xB))));
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn audited_staged_handoff_keeps_term_start_vote_checked() {
        check_audited_term_start_vote(ParentHold::OwnVote, Some(Handoff::Stage(digest(0xB))));
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn audited_term_start_vote_without_handoff_decision_is_rejected() {
        check_audited_term_start_vote(ParentHold::OwnVote, None);
    }

    /// Round robin whose built elector declares the `Dynamic` mode: it elects
    /// the leaders round robin elects, but never names one before the
    /// certificate that unlocks its view exists, so it never pipelines a
    /// handoff.
    #[derive(Clone, Default)]
    struct DynamicRoundRobin;

    #[derive(Clone)]
    struct DynamicRoundRobinElector(RoundRobinElector<MockScheme>);

    impl Elector<MockScheme> for DynamicRoundRobin {
        type Elector = DynamicRoundRobinElector;

        fn build(self, participants: &Set<Ed25519PublicKey>) -> DynamicRoundRobinElector {
            DynamicRoundRobinElector(RoundRobin::<Sha256>::default().build(participants))
        }
    }

    impl ElectorInstance<MockScheme> for DynamicRoundRobinElector {
        type Mode = Dynamic;

        fn terms(&self) -> Terms {
            self.0.terms()
        }

        fn elect(&self, round: Round, _: ElectorInput<'_, MockScheme, Self>) -> Participant {
            self.0.elect(round, ())
        }
    }

    /// Activity-only log (no application result) of `voter` under single-view
    /// terms: it notarizes the outgoing view 2 itself and then the term-start
    /// candidate `(3, 2, 0xB)` while view 2 never certifies, then runs the
    /// history checks with the run-wide decision `handoff`.
    fn check_activity_only_term_start_vote_by<L: Elector<MockScheme>>(
        elector: L,
        voter: usize,
        handoff: Handoff<()>,
    ) {
        let (participants, schemes) = vote_fixture();
        let mut reporter = ActivityRecorder::<TestRng, MockScheme, L, Sha256Digest>::new(
            test_rng(),
            participants[voter].clone(),
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[voter].clone(),
                elector,
            },
        )
        .recording()
        .clone();
        assert!(!reporter.audit().records_application());
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 1, 0, 0xC,
        )));
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[voter], proposal(2, 1, 0xA)).unwrap(),
        ));
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[voter], proposal(3, 2, 0xB)).unwrap(),
        ));
        check_history(TermLength::ONE, handoff, std::slice::from_ref(&reporter));
    }

    /// [`check_activity_only_term_start_vote_by`] for the round-robin leader of
    /// view 3.
    fn check_activity_only_term_start_vote(handoff: Handoff<()>) {
        let (participants, _) = vote_fixture();
        let leader = leader_index(&participants, RoundRobin::default(), 3);
        check_activity_only_term_start_vote_by(RoundRobin::<Sha256>::default(), leader, handoff);
    }

    #[test]
    fn activity_only_leader_handoff_vote_passes() {
        check_activity_only_term_start_vote(Handoff::Vote(()));
    }

    /// A planted control: the run's leaders wait for the parent, so the
    /// leader's handoff-shaped vote needs entry evidence.
    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn activity_only_handoff_shaped_vote_without_an_early_handoff_is_rejected() {
        check_activity_only_term_start_vote(Handoff::Wait);
    }

    /// A planted control: a staged handoff withholds the leader's vote until
    /// the parent certifies.
    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn activity_only_handoff_shaped_vote_under_a_staged_handoff_is_rejected() {
        check_activity_only_term_start_vote(Handoff::Stage(()));
    }

    /// A planted control: the voter is not the leader of view 3, so its
    /// handoff-shaped vote needs entry evidence under an early handoff too.
    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn activity_only_handoff_shaped_vote_of_a_non_leader_is_rejected() {
        let (participants, _) = vote_fixture();
        let leader = leader_index(&participants, RoundRobin::default(), 3);
        let voter = (leader + 1) % participants.len();
        check_activity_only_term_start_vote_by(
            RoundRobin::<Sha256>::default(),
            voter,
            Handoff::Vote(()),
        );
    }

    /// A planted control: the leader of view 3 under an elector that never
    /// pipelines a handoff (`Mode::early` is `None`) needs entry evidence
    /// under an early handoff too.
    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn activity_only_handoff_shaped_vote_under_an_elector_without_early_handoff_is_rejected() {
        let (participants, _) = vote_fixture();
        let leader = leader_index(&participants, RoundRobin::default(), 3);
        check_activity_only_term_start_vote_by(DynamicRoundRobin, leader, Handoff::Vote(()));
    }

    /// Per-request answers decide over the static decision: a recorded `Vote`
    /// answer for this candidate exempts the vote under a run-wide `Wait`.
    #[test]
    fn activity_only_per_request_handoff_vote_for_its_candidate_passes() {
        let _record = leader_voted_for(0xB);
        check_activity_only_term_start_vote(Handoff::Wait);
    }

    /// A planted control: under per-request answers the record holds the
    /// leader's `Vote` answer for another candidate at view 3 only, so its
    /// handoff-shaped vote for this one needs entry evidence, whatever the
    /// run-wide decision.
    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 3")]
    fn activity_only_per_request_handoff_vote_for_a_replaced_candidate_is_rejected() {
        let _record = leader_voted_for(0xC);
        check_activity_only_term_start_vote(Handoff::Vote(()));
    }

    /// A log without application results judged without the run's handoff
    /// decision is a harness error.
    #[test]
    #[should_panic(
        expected = "a log without application results is judged with the run's handoff decision"
    )]
    fn an_activity_only_log_without_a_handoff_decision_panics() {
        let (participants, schemes) = vote_fixture();
        let reporter = ActivityRecorder::<TestRng, MockScheme, RoundRobin, Sha256Digest>::new(
            test_rng(),
            participants[0].clone(),
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: RoundRobin::default(),
            },
        )
        .recording()
        .clone();
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn handoff_vote_does_not_advance_past_parent_trigger() {
        // The handoff vote at view 3 leaves the leader in view 2, so a
        // certification rejection of view 2 that lands after the vote arms a
        // timeout the leader has not yet advanced past.
        let reporter =
            audited_term_start_vote(ParentHold::OwnVote, Some(Handoff::Vote(digest(0xB))));
        record_certify_result(&reporter, &proposal(2, 1, 0xA), false);
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local nullify without entry evidence for view 5")]
    fn own_nullify_without_predecessor_certificate_is_rejected_under_optimistic_lookahead() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(1));
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(5)).unwrap(),
        ));
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "notarized multiple exact proposals")]
    fn optimistic_lookahead_keeps_exact_equivocation_check() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut reporter =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(1));
        // Optimistic entry evidence for view 5: a notarization of view 4.
        record_peer_notarization(&mut reporter, &schemes, 4, 0xC);
        for payload in [0xA, 0xB] {
            let proposal = proposal(5, 4, payload);
            record_propose_success(&reporter, &proposal);
            reporter.report(Activity::Notarize(
                Notarize::sign(&schemes[0], proposal).unwrap(),
            ));
        }
        check_fuzz_invariants(term_length, std::slice::from_ref(&reporter));
    }

    /// Records `observer`'s own notarize votes for views 1 to `last` of a
    /// chain from genesis, each proposed by `observer`.
    fn record_own_chain(
        reporter: &mut AuditReporter,
        schemes: &[MockScheme],
        observer: usize,
        last: u64,
    ) {
        for view in 1..=last {
            record_own_notarize(
                reporter,
                schemes,
                observer,
                proposal(view, view - 1, view as u8),
            );
        }
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 2")]
    fn engine_without_lookahead_is_checked_on_its_own_lookahead() {
        // Under five-view terms, view 2 on observer 1's own vote at view 1 is
        // a valid optimistic vote for an engine with lookahead 2, but observer
        // 1 runs none.
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let optimistic =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(2));
        let mut plain = term_audit_reporter(1, &participants, &schemes, term_length);
        record_own_chain(&mut plain, &schemes, 1, 2);
        check_audited(term_length, &[plain, optimistic]);
    }

    #[test]
    fn optimistic_engine_beside_one_without_lookahead_passes() {
        // Observer 0 (lookahead 2) notarizes views 1 to 3 with no certificate,
        // and observer 1 (no lookahead) only observes the notarization of
        // view 3 on the uncertified view 2. The audit checks judge each
        // engine on its own lookahead; the certificate graph is judged on the
        // largest, under which view 3's issuance floor is genesis.
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut optimistic =
            optimistic_audit_reporter(0, &participants, &schemes, term_length, ViewDelta::new(2));
        let mut plain = term_audit_reporter(1, &participants, &schemes, term_length);
        record_own_chain(&mut optimistic, &schemes, 0, 3);
        record_peer_notarization(&mut plain, &schemes, 3, 3);
        let reporters = [plain, optimistic];
        check_audited(term_length, &reporters);
        check::<SimplexCertificateMock>(N4F1C3, term_length, ViewDelta::new(2), &reporters[..]);
    }

    #[test]
    #[should_panic(expected = "local notarize without entry evidence for view 5")]
    fn bare_notarization_is_not_view_entry_evidence() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            4,
            3,
            0xB,
        )));
        let vote = proposal(5, 4, 0xB);
        record_verify_result(&reporter, participants[1].clone(), &vote, true);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], vote).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(
        expected = "local finalize after own same-term nullify without healing finalization"
    )]
    fn same_term_finalize_after_own_nullify_without_healing_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(2, 1, 0xA);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            2,
            1,
            0xA,
        )));
        record_certify_result(&reporter, &proposal, true);
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "mid-term context skips views")]
    fn mid_term_context_skip_is_rejected_despite_coverage() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        // Nullification of view 2 covers views 2-5, but a mid-term context at
        // view 4 must still extend exactly view 3.
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 2)));
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: automaton_context_with_parent_digest(
                    participants[0].clone(),
                    &proposal(4, 1, 0xC),
                    digest(0xB),
                ),
            },
        );
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    fn genesis_term_helpers_are_total() {
        let term_length = TermLength::new(NZU32!(5));
        assert_eq!(term_start(0, term_length), 0);
        assert_eq!(next_term_start(0, term_length), 1);
        assert!(!nullification_covers(0, 0, term_length));
        assert!(!nullification_covers(0, 3, term_length));
        assert_eq!(term_start(1, term_length), 1);
        assert_eq!(term_start(5, term_length), 1);
        assert_eq!(next_term_start(5, term_length), 6);
        assert_eq!(next_term_start(6, term_length), 11);
    }

    #[test]
    #[should_panic(
        expected = "local finalize after own same-term nullify without healing finalization"
    )]
    fn cross_epoch_finalization_does_not_heal_gate() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal_in_gap = proposal(2, 1, 0xA);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            2,
            1,
            0xA,
        )));
        record_certify_result(&reporter, &proposal_in_gap, true);
        // A finalization from another epoch covers the same numeric view but
        // must not heal this epoch's gap.
        let foreign = Proposal::new(
            Round::new(Epoch::new(1), View::new(1)),
            View::new(0),
            digest(0xB),
        );
        let votes: Vec<_> = [1usize, 2, 3]
            .iter()
            .map(|&signer| Finalize::sign(&schemes[signer], foreign.clone()).unwrap())
            .collect();
        let finalization =
            SimplexFinalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential)
                .unwrap();
        reporter.report(Activity::Finalization(finalization));
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal_in_gap).unwrap(),
        ));
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local notarize with parent 0 not below view 0")]
    fn genesis_notarize_is_rejected_by_parent_ordering() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let genesis_vote = proposal(0, 0, 0xA);
        record_propose_success(&reporter, &genesis_vote);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], genesis_vote).unwrap(),
        ));
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "not below child round")]
    fn genesis_context_is_rejected_by_parent_ordering() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: automaton_context_with_parent_digest(
                    participants[0].clone(),
                    &proposal(0, 0, 0xC),
                    digest(0xB),
                ),
            },
        );
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local notarize with parent 6 not below view 6")]
    fn term_start_notarize_with_unordered_parent_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(6, 6, 0xA);
        record_propose_success(&reporter, &proposal);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "not below child round")]
    fn term_start_context_with_unordered_parent_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: automaton_context_with_parent_digest(
                    participants[0].clone(),
                    &proposal(6, 7, 0xC),
                    digest(0xB),
                ),
            },
        );
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "context leader changes inside a stable term")]
    fn context_leader_change_inside_stable_term_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let reporter = term_audit_reporter(0, &participants, &schemes, TermLength::new(NZU32!(5)));
        record_certify_result(&reporter, &proposal(1, 0, 0xB), true);
        record_certify_result(&reporter, &proposal(2, 1, 0xC), true);
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context_with_parent_digest(
                    participants[1].clone(),
                    &proposal(2, 1, 0xC),
                    digest(0xB),
                ),
                payload: digest(0xC),
            },
        );
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context_with_parent_digest(
                    participants[2].clone(),
                    &proposal(3, 2, 0xD),
                    digest(0xC),
                ),
                payload: digest(0xD),
            },
        );
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(
        expected = "local finalize after own same-term nullify without healing finalization"
    )]
    fn finalization_at_or_above_finalize_view_does_not_heal_gate() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(2, 1, 0xA);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            2,
            1,
            0xA,
        )));
        record_certify_result(&reporter, &proposal, true);
        // A finalization at view 3 lies above the gap [1, 2): it proves
        // nothing about the abandoned view and must not heal the gate.
        reporter.report(Activity::Finalization(finalization_activity_from(
            &schemes,
            &[1, 2, 3],
            3,
            2,
            0xB,
        )));
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    fn same_term_finalize_after_own_nullify_with_healing_passes() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(2, 1, 0xA);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));
        // An observed finalization at (or above) the abandoned view heals the
        // gate: nullify(1) then finalize(2) in the same term becomes legal.
        reporter.report(Activity::Finalization(finalization_activity_from(
            &schemes,
            &[1, 2, 3],
            1,
            0,
            0xB,
        )));
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            2,
            1,
            0xA,
        )));
        record_certify_result(&reporter, &proposal, true);
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal).unwrap(),
        ));
        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    fn pre_restart_healing_survives_pruned_replay() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));
        reporter.report(Activity::Finalization(finalization_activity_from(
            &schemes,
            &[1, 2, 3],
            1,
            0,
            0xB,
        )));

        reporter.set_generation(1);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));
        let proposal = proposal(2, 1, 0xA);
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            2,
            1,
            0xA,
        )));
        record_certify_result(&reporter, &proposal, true);
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal).unwrap(),
        ));

        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    fn unreplayed_pre_restart_nullify_does_not_gate_live_finalize() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(1)).unwrap(),
        ));

        reporter.set_generation(1);
        // Finalizing mid-term view 2 needs view 1 certified locally first; a
        // certification, unlike a finalization, does not heal the nullify.
        let parent = proposal(1, 0, 0xB);
        record_certify_result(&reporter, &parent, true);
        reporter.report(Activity::Certification(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            1,
            0,
            0xB,
        )));
        let proposal = proposal(2, 1, 0xA);
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            2,
            1,
            0xA,
        )));
        record_certify_result(&reporter, &proposal, true);
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal).unwrap(),
        ));

        check_fuzz_invariants(TermLength::new(NZU32!(5)), std::slice::from_ref(&reporter));
    }

    #[test]
    fn peer_exact_vote_bucket_does_not_alias_signer_generation_zero() {
        let (participants, _) = vote_fixture();
        let signer = &participants[0];
        let peer_observer = &participants[1];
        let round = round(5);
        let mut votes = ExactVotes::new();

        record_exact_proposal(&mut votes, 0, signer, round, signer, &proposal(5, 4, 0xA));
        record_exact_proposal(
            &mut votes,
            1,
            peer_observer,
            round,
            signer,
            &proposal(5, 4, 0xB),
        );

        assert_eq!(votes.len(), 2);
    }

    #[test]
    fn finalization_reported_before_queued_local_finalize_is_legal() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            5,
            4,
            0xA,
        )));
        record_certify_result(&reporter, &proposal, true);
        reporter.report(Activity::Finalization(finalization_activity_from(
            &schemes,
            &[1, 2, 3],
            5,
            4,
            0xA,
        )));
        reporter.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal).unwrap(),
        ));

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn certified_predecessor_authorizes_own_vote() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Notarization(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            4,
            3,
            0xB,
        )));
        record_certify_result(&reporter, &proposal(4, 3, 0xB), true);
        reporter.report(Activity::Certification(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            4,
            3,
            0xB,
        )));
        let vote = proposal(5, 4, 0xA);
        record_verify_result(&reporter, participants[1].clone(), &vote, true);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], vote).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn notarize_then_own_nullify_is_legal() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        let vote = proposal(5, 4, 0xA);
        record_propose_success(&reporter, &vote);
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], vote).unwrap(),
        ));
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(5)).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn replayed_notarize_after_prior_generation_nullify_is_legal() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        let vote = proposal(5, 4, 0xA);
        record_propose_success(&reporter, &vote);
        let notarize = Notarize::sign(&schemes[0], vote).unwrap();
        let nullify = Nullify::sign::<Sha256Digest>(&schemes[0], round(5)).unwrap();
        reporter.report(Activity::Notarize(notarize.clone()));
        reporter.report(Activity::Nullify(nullify.clone()));

        reporter.set_generation(1);
        reporter.report(Activity::Notarize(notarize));
        reporter.report(Activity::Nullify(nullify));

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local notarize after own nullify")]
    fn live_notarize_after_replayed_nullify_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        let vote = proposal(5, 4, 0xA);
        record_propose_success(&reporter, &vote);
        let notarize = Notarize::sign(&schemes[0], vote).unwrap();
        let nullify = Nullify::sign::<Sha256Digest>(&schemes[0], round(5)).unwrap();
        reporter.report(Activity::Notarize(notarize.clone()));
        reporter.report(Activity::Nullify(nullify.clone()));

        reporter.set_generation(1);
        reporter.report(Activity::Notarize(notarize.clone()));
        reporter.report(Activity::Nullify(nullify));
        reporter.report(Activity::Notarize(notarize));

        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "local notarize after own nullify")]
    fn own_notarize_after_own_nullify_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        let vote = proposal(5, 4, 0xA);
        record_propose_success(&reporter, &vote);
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(5)).unwrap(),
        ));
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], vote).unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "application request after own nullify")]
    fn application_request_after_own_nullify_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        record_certify_result(&reporter, &proposal(4, 3, 0xF), true);
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(5)).unwrap(),
        ));
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context(participants[1].clone(), &proposal(5, 4, 0xA)),
                payload: digest(0xA),
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "verify requested in own leadership round")]
    fn verify_request_in_own_leadership_round_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        record_certify_result(&reporter, &proposal(4, 3, 0xF), true);
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context(participants[0].clone(), &proposal(5, 4, 0xA)),
                payload: digest(0xA),
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "context leader disagrees with certificate-derived leader")]
    fn context_leader_conflicting_with_recorded_schedule_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let reporter = audit_reporter(0, &participants, &schemes);
        reporter
            .inner()
            .leaders
            .lock()
            .insert(View::new(5), participants[1].clone());
        record_certify_result(&reporter, &proposal(4, 3, 0xF), true);
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: automaton_context(participants[0].clone(), &proposal(5, 4, 0xA)),
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn finalization_backed_by_quorum_certification_passes() {
        let (participants, schemes) = vote_fixture();
        let mut rep_a = audit_reporter(0, &participants, &schemes);
        let rep_b = audit_reporter(1, &participants, &schemes);
        let proposal = proposal(5, 4, 0xA);
        record_certify_result(&rep_a, &proposal, true);
        record_certify_result(&rep_b, &proposal, true);
        rep_a.report(Activity::Finalization(finalization_activity(
            &schemes, 5, 4, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, &[rep_a, rep_b]);
    }

    #[test]
    fn notarization_signer_acceptance_ignores_parent_digest() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        let vote = proposal(5, 4, 0xA);
        record_verify_result_with_parent_digest(
            &reporter,
            participants[1].clone(),
            &vote,
            digest(0xE),
            true,
        );
        reporter.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn proposer_building_on_highest_certified_view_passes() {
        let (participants, schemes) = vote_fixture();
        // Observer 1 is the round-robin leader of round 5, matching the
        // certificate-derived schedule the reported certificates create.
        let mut reporter = audit_reporter(1, &participants, &schemes);
        record_certify_result(&reporter, &proposal(3, 2, 0xC), true);
        reporter.report(Activity::Certification(notarization_activity_from(
            &schemes,
            &[0, 2, 3],
            3,
            2,
            0xC,
        )));
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: automaton_context_with_parent_digest(
                    participants[1].clone(),
                    &proposal(5, 3, 0xA),
                    digest(0xC),
                ),
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    #[should_panic(expected = "proposer skips locally certified view 3")]
    fn proposer_skipping_certified_view_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(1, &participants, &schemes);
        record_certify_result(&reporter, &proposal(2, 1, 0xB), true);
        record_certify_result(&reporter, &proposal(3, 2, 0xC), true);
        reporter.report(Activity::Certification(notarization_activity_from(
            &schemes,
            &[0, 2, 3],
            3,
            2,
            0xC,
        )));
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 3)));
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: automaton_context_with_parent_digest(
                    participants[1].clone(),
                    &proposal(5, 2, 0xA),
                    digest(0xB),
                ),
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn verifier_may_skip_past_its_certified_view() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(0, &participants, &schemes);
        record_certify_result(&reporter, &proposal(2, 1, 0xB), true);
        record_certify_result(&reporter, &proposal(3, 2, 0xC), true);
        reporter.report(Activity::Certification(notarization_activity_from(
            &schemes,
            &[1, 2, 3],
            3,
            2,
            0xC,
        )));
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 3)));
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context_with_parent_digest(
                    participants[1].clone(),
                    &proposal(5, 2, 0xD),
                    digest(0xB),
                ),
                payload: digest(0xD),
            },
        );
        check_fuzz_invariants(TermLength::ONE, std::slice::from_ref(&reporter));
    }

    #[test]
    fn leader_based_invariants_skip_missing_leader_observation() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[2], proposal(5, 4, 0xB)).unwrap(),
        ));
        // Without a retained leader, honest-leader coherence may not draw a
        // conclusion from the divergent raw observations.
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "correct leader has conflicting proposal payloads in view 5")]
    fn divergent_payloads_under_correct_leader_are_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.leaders
            .lock()
            .insert(View::new(5), participants[0].clone());
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(5, 4, 0xA)).unwrap(),
        ));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(5, 4, 0xB)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn payload_coherence_excludes_byzantine_leaders() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.leaders
            .lock()
            .insert(View::new(5), participants[0].clone());
        for (signer, payload) in [(0, 0xA), (0, 0xB), (1, 0xA), (2, 0xB)] {
            rep.report(Activity::Notarize(
                Notarize::sign(&schemes[signer], proposal(5, 4, payload)).unwrap(),
            ));
        }
        let byzantine = HashSet::from([0]);
        check_vote_invariants_with_byzantine(
            &byzantine,
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn finalize_vote_with_notarization_passes() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn finalize_vote_via_certification_activity_passes() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Certification(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn finalize_vote_backed_by_another_reporter_passes() {
        let (participants, schemes) = vote_fixture();
        let mut rep_a = vote_reporter(&participants, &schemes);
        let mut rep_b = vote_reporter(&participants, &schemes);
        rep_a.report(Activity::Finalize(
            Finalize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        rep_b.report(Activity::Certification(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep_a, rep_b],
        );
    }

    #[test]
    #[should_panic(expected = "finalize vote without notarization in view 5")]
    fn finalize_vote_without_notarization_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "finalize vote without notarization in view 5")]
    fn finalize_vote_with_mismatched_notarized_payload_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xB,
        )));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[1], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn byzantine_finalize_vote_without_notarization_is_allowed() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[0], proposal(5, 4, 0xA)).unwrap(),
        ));
        let byzantine: HashSet<usize> = [0].into_iter().collect();
        check_vote_invariants_with_byzantine(
            &byzantine,
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "nullification certificate at genesis view 0")]
    fn nullified_genesis_view_is_rejected() {
        let r = replica(
            views(vec![]),
            views(vec![(0, nullification())]),
            views(vec![]),
        );
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::ONE,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "nullify vote at genesis view 0")]
    fn correct_signer_genesis_vote_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[1], round(0)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn byzantine_genesis_vote_is_allowed() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[0], round(0)).unwrap(),
        ));
        let byzantine: HashSet<usize> = [0].into_iter().collect();
        check_vote_invariants_with_byzantine(
            &byzantine,
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "nullification certificate at genesis view 0")]
    fn nullification_certificate_at_genesis_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Nullification(nullification_activity(&schemes, 0)));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    fn certificates_with_legal_timeout_overlap_pass() {
        // A notarization and a nullification certificate in one view plus a
        // minority finalize vote is a legal Simplex outcome (notarize, then
        // time out) and must not be flagged.
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Nullification(nullification_activity(&schemes, 5)));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[3], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(
        expected = "finalization certificate at view 5 coexists with 2 correct nullify signers"
    )]
    fn finalization_with_excess_nullify_signers_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Finalization(finalization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[2], round(5)).unwrap(),
        ));
        rep.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[3], round(5)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(
        expected = "nullification certificate at view 5 coexists with 2 correct finalize signers"
    )]
    fn nullification_with_excess_finalize_signers_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Nullification(nullification_activity(&schemes, 5)));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[2], proposal(5, 4, 0xA)).unwrap(),
        ));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[3], proposal(5, 4, 0xA)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(
        expected = "notarization certificate at view 5 coexists with 2 correct conflicting notarize signers"
    )]
    fn notarization_with_excess_conflicting_notarize_signers_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[2], proposal(5, 4, 0xB)).unwrap(),
        ));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[3], proposal(5, 4, 0xB)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(
        expected = "finalization certificate at view 5 coexists with 2 correct conflicting finalize signers"
    )]
    fn finalization_with_excess_conflicting_finalize_signers_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Finalization(finalization_activity(
            &schemes, 5, 4, 0xA,
        )));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[2], proposal(5, 4, 0xB)).unwrap(),
        ));
        rep.report(Activity::Finalize(
            Finalize::sign(&schemes[3], proposal(5, 4, 0xB)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    type ThresholdScheme = bls12381_threshold_vrf::Scheme<Ed25519PublicKey, MinPk>;

    fn threshold_vote_fixture() -> (Vec<Ed25519PublicKey>, Vec<ThresholdScheme>) {
        let fixture = bls12381_threshold_vrf::fixture::<MinPk, _>(
            &mut test_rng(),
            b"invariants-threshold-tests",
            N,
        );
        (fixture.participants, fixture.schemes)
    }

    fn threshold_vote_reporter(
        participants: &[Ed25519PublicKey],
        schemes: &[ThresholdScheme],
    ) -> Reporter<TestRng, ThresholdScheme, RoundRobin, Sha256Digest> {
        let reporter = Reporter::new(
            test_rng(),
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: RoundRobin::default(),
            },
        );
        reporter.certified.lock().extend((1..=4).map(View::new));
        reporter
    }

    fn threshold_notarization(
        schemes: &[ThresholdScheme],
        payload: u8,
    ) -> SimplexNotarization<ThresholdScheme, Sha256Digest> {
        let votes: Vec<_> = schemes[..Q]
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal(5, 4, payload)).unwrap())
            .collect();

        SimplexNotarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    fn threshold_nullification(
        schemes: &[ThresholdScheme],
        view: u64,
    ) -> SimplexNullification<ThresholdScheme> {
        let votes: Vec<_> = schemes[..Q]
            .iter()
            .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round(view)).unwrap())
            .collect();
        SimplexNullification::from_nullifies(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    fn threshold_finalization(
        schemes: &[ThresholdScheme],
        view: u64,
        parent: u64,
        payload: u8,
    ) -> SimplexFinalization<ThresholdScheme, Sha256Digest> {
        let votes: Vec<_> = schemes[..Q]
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal(view, parent, payload)).unwrap())
            .collect();
        SimplexFinalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    type ThresholdAuditReporter =
        RecordingReporter<TestRng, ThresholdScheme, RoundRobin, Sha256Digest>;

    fn threshold_audit_reporter(
        observer: usize,
        participants: &[Ed25519PublicKey],
        schemes: &[ThresholdScheme],
    ) -> ThresholdAuditReporter {
        RecordingReporter::new(
            test_rng(),
            participants[observer].clone(),
            0,
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[observer].clone(),
                elector: RoundRobin::default(),
            },
        )
    }

    #[test]
    #[should_panic(expected = "certificate-derived leader disagrees with recorded leader")]
    fn recorded_leader_conflicting_with_certificate_derivation_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut rep = vote_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(notarization_activity(
            &schemes, 5, 4, 0xA,
        )));
        let derived = rep
            .leaders
            .lock()
            .get(&View::new(6))
            .cloned()
            .expect("leader derived from certificate");
        let conflicting = participants
            .iter()
            .find(|participant| **participant != derived)
            .expect("alternative participant")
            .clone();
        rep.leaders.lock().insert(View::new(6), conflicting);
        check_vote_invariants(
            0,
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "lacks a recorded leader at its target view 6")]
    fn nullification_recorded_at_wrong_target_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let term_length = TermLength::new(NZU32!(5));
        let mut rep = term_vote_reporter(&participants, &schemes, term_length);
        rep.report(Activity::Nullification(nullification_activity(&schemes, 2)));
        // Model a recording bug that used the rotation target: the election
        // for the term anchor (view 6) is moved to the next-view slot, leaving
        // the derived and recorded key sets disjoint.
        let recorded = rep
            .leaders
            .lock()
            .remove(&View::new(6))
            .expect("recorded target");
        rep.leaders.lock().insert(View::new(3), recorded);
        check_certificate_leader_derivation(
            RoundRobin::default().with_term(
                term_length,
                NZDuration!(Duration::from_secs(10)),
                ViewDelta::zero(),
            ),
            term_length,
            &[rep],
        );
    }

    fn record_threshold_certify_success(reporter: &ThresholdAuditReporter) {
        reporter
            .audit()
            .record(Event::Automaton(AutomatonEvent::CertifyCompleted {
                round: round(5),
                payload: digest(0xA),
                outcome: Completion::Returned(true),
            }));
    }

    fn record_threshold_verify_acceptance(
        reporter: &ThresholdAuditReporter,
        leader: Ed25519PublicKey,
    ) {
        reporter
            .audit()
            .record(Event::Automaton(AutomatonEvent::VerifyCompleted {
                context: Context {
                    round: round(5),
                    leader,
                    parent: (View::new(4), digest(0xF)),
                },
                payload: digest(0xA),
                outcome: Completion::Returned(true),
            }));
    }

    fn random_elector_reporter(
        participants: &[Ed25519PublicKey],
        schemes: &[ThresholdScheme],
    ) -> Reporter<TestRng, ThresholdScheme, Random, Sha256Digest> {
        Reporter::new(
            test_rng(),
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: Random::new(RandomVersion::V1),
            },
        )
    }

    #[test]
    fn seed_dependent_certificate_derivations_agree() {
        let (participants, schemes) = threshold_vote_fixture();
        let mut rep = random_elector_reporter(&participants, &schemes);
        rep.report(Activity::Notarization(threshold_notarization(
            &schemes, 0xA,
        )));
        rep.report(Activity::Nullification(threshold_nullification(
            &schemes, 5,
        )));
        check_certificate_leader_derivation(
            Random::new(RandomVersion::V1),
            TermLength::ONE,
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "voted in view 3 without entry evidence at predecessor view 2")]
    fn handoff_vote_requires_a_scheduled_elector() {
        // A Dynamic elector cannot name the incoming leader before the
        // certificate that unlocks the term exists, so nothing is exempt.
        let (participants, schemes) = threshold_vote_fixture();
        let mut rep = random_elector_reporter(&participants, &schemes);
        rep.certified.lock().insert(View::new(1));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(2, 1, 0xA)).unwrap(),
        ));
        rep.report(Activity::Notarize(
            Notarize::sign(&schemes[1], proposal(3, 2, 0xB)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            Random::new(RandomVersion::V1),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Vote(()),
            &[rep],
        );
    }

    #[test]
    #[should_panic(expected = "retained certificates derive conflicting leaders")]
    fn conflicting_certificate_derivations_are_rejected() {
        let (participants, schemes) = threshold_vote_fixture();
        let mut rep = random_elector_reporter(&participants, &schemes);
        let notarization = threshold_notarization(&schemes, 0xA);
        let elector = Random::<Sha256>::new(RandomVersion::V1).build(&rep.participants);
        let expected = elector.elect(round(6), Some(&notarization.certificate));
        rep.report(Activity::Notarization(notarization));

        // Model a seed fork by attaching a certificate body from a round whose
        // seed provably elects a different leader to a view-5 nullification.
        let mismatched = (6..=64)
            .map(|view| threshold_nullification(&schemes, view))
            .find(|certificate| elector.elect(round(6), Some(&certificate.certificate)) != expected)
            .expect("threshold fixture must contain a seed electing another participant");
        let doctored = SimplexNullification::<ThresholdScheme> {
            round: round(5),
            certificate: mismatched.certificate,
        };
        rep.nullifications.lock().insert(View::new(5), doctored);
        check_certificate_leader_derivation(
            Random::new(RandomVersion::V1),
            TermLength::ONE,
            &[rep],
        );
    }

    type RandomAuditReporter = RecordingReporter<TestRng, ThresholdScheme, Random, Sha256Digest>;

    fn random_audit_reporter(
        observer: usize,
        participants: &[Ed25519PublicKey],
        schemes: &[ThresholdScheme],
    ) -> RandomAuditReporter {
        RecordingReporter::new(
            test_rng(),
            participants[observer].clone(),
            0,
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[observer].clone(),
                elector: Random::new(RandomVersion::V1),
            },
        )
    }

    /// Records that the reporter's observer, as the named leader, asked its
    /// application for a proposal in `view` on top of `parent`.
    fn record_random_propose_request(reporter: &RandomAuditReporter, view: u64, parent: View) {
        reporter
            .audit()
            .record(Event::Automaton(AutomatonEvent::ProposeRequested {
                context: Context {
                    round: round(view),
                    leader: reporter.audit().observer().clone(),
                    parent: (parent, digest(0xF)),
                },
            }));
    }

    #[test]
    fn dynamic_context_after_view_1_without_a_recorded_leader_passes() {
        // The engine asked for a view 2 proposal, but the run ended before its
        // reporter saw the certificate that unlocks view 2: there is no seed to
        // derive the leader from.
        let (participants, schemes) = threshold_vote_fixture();
        let rep = random_audit_reporter(2, &participants, &schemes);
        record_random_propose_request(&rep, 2, View::new(1));
        check_fuzz_invariants(TermLength::ONE, &[rep]);
    }

    #[test]
    #[should_panic(expected = "automaton context leader disagrees with elector-derived leader")]
    fn dynamic_view_1_context_leader_mismatch_is_rejected() {
        // Random elects view 1 by round robin, with no certificate.
        let (participants, schemes) = threshold_vote_fixture();
        let elector = random_audit_reporter(0, &participants, &schemes);
        let elected = elector
            .inner()
            .participants
            .key(elector.elector().elect(round(1), None))
            .expect("elected leader is a participant")
            .clone();
        let other = participants
            .iter()
            .position(|participant| *participant != elected)
            .expect("another participant");
        let rep = random_audit_reporter(other, &participants, &schemes);
        record_random_propose_request(&rep, 1, View::zero());
        check_fuzz_invariants(TermLength::ONE, &[rep]);
    }

    #[test]
    #[should_panic(expected = "automaton context leader disagrees with certificate-derived leader")]
    fn dynamic_context_leader_mismatch_against_a_recorded_leader_is_rejected() {
        let (participants, schemes) = threshold_vote_fixture();
        let mut recorder = random_audit_reporter(0, &participants, &schemes);
        recorder.report(Activity::Nullification(threshold_nullification(
            &schemes, 5,
        )));
        let derived = recorder
            .inner()
            .leaders
            .lock()
            .get(&View::new(6))
            .cloned()
            .expect("leader derived from the view 5 seed");
        let other = participants
            .iter()
            .position(|participant| *participant != derived)
            .expect("another participant");
        let rep = random_audit_reporter(other, &participants, &schemes);
        record_random_propose_request(&rep, 6, View::new(4));
        check_fuzz_invariants(TermLength::ONE, &[recorder, rep]);
    }

    // The non-attributable backing tests model the real N4F1C3 audit boundary:
    // correct reporters 1, 2, and 3 with Byzantine prefix participant 0 omitted,
    // so the required holder count is quorum(4) - (4 - 3) = 2.
    #[test]
    fn finalization_with_quorum_certification_backing_passes() {
        let (participants, schemes) = threshold_vote_fixture();
        let mut rep_1 = threshold_audit_reporter(1, &participants, &schemes);
        let rep_2 = threshold_audit_reporter(2, &participants, &schemes);
        let rep_3 = threshold_audit_reporter(3, &participants, &schemes);
        record_threshold_certify_success(&rep_1);
        record_threshold_certify_success(&rep_2);
        rep_1.report(Activity::Finalization(threshold_finalization(
            &schemes, 5, 4, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, &[rep_1, rep_2, rep_3]);
    }

    #[test]
    #[should_panic(expected = "finalization certificate lacks quorum certification backing")]
    fn finalization_without_quorum_certification_backing_is_rejected() {
        let (participants, schemes) = threshold_vote_fixture();
        let mut rep_1 = threshold_audit_reporter(1, &participants, &schemes);
        let rep_2 = threshold_audit_reporter(2, &participants, &schemes);
        let rep_3 = threshold_audit_reporter(3, &participants, &schemes);
        record_threshold_certify_success(&rep_1);
        rep_1.report(Activity::Finalization(threshold_finalization(
            &schemes, 5, 4, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, &[rep_1, rep_2, rep_3]);
    }

    #[test]
    fn notarization_with_quorum_acceptance_backing_passes() {
        let (participants, schemes) = threshold_vote_fixture();
        let mut rep_1 = threshold_audit_reporter(1, &participants, &schemes);
        let rep_2 = threshold_audit_reporter(2, &participants, &schemes);
        let rep_3 = threshold_audit_reporter(3, &participants, &schemes);
        record_threshold_verify_acceptance(&rep_1, participants[3].clone());
        record_threshold_verify_acceptance(&rep_2, participants[3].clone());
        rep_1.report(Activity::Notarization(threshold_notarization(
            &schemes, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, &[rep_1, rep_2, rep_3]);
    }

    // A notarization whose second acceptance, the one that completes its
    // quorum backing, is recorded after the certificate. With `at_stop`, a stop
    // point falls between the two.
    fn acceptance_after_stop(at_stop: bool) {
        let (participants, schemes) = threshold_vote_fixture();
        let mut rep_1 = threshold_audit_reporter(1, &participants, &schemes);
        let rep_2 = threshold_audit_reporter(2, &participants, &schemes);
        let rep_3 = threshold_audit_reporter(3, &participants, &schemes);
        record_threshold_verify_acceptance(&rep_1, participants[3].clone());
        rep_1.report(Activity::Notarization(threshold_notarization(
            &schemes, 0xA,
        )));
        let reporters = [rep_1, rep_2, rep_3];
        let stops: Vec<Vec<usize>> = reporters
            .iter()
            .map(|reporter| vec![reporter.audit().len()])
            .collect();
        record_threshold_verify_acceptance(&reporters[1], participants[3].clone());

        let stops = if at_stop { stops } else { Vec::new() };
        check_fuzz_invariants_at(TermLength::ONE, &reporters, &stops);
    }

    #[test]
    fn later_acceptance_backing_passes_the_whole_log() {
        acceptance_after_stop(false);
    }

    #[test]
    #[should_panic(expected = "notarization certificate lacks quorum acceptance backing")]
    fn later_acceptance_backing_fails_an_earlier_stop_point() {
        acceptance_after_stop(true);
    }

    #[test]
    #[should_panic(expected = "notarization certificate lacks quorum acceptance backing")]
    fn notarization_without_quorum_acceptance_backing_is_rejected() {
        let (participants, schemes) = threshold_vote_fixture();
        let mut rep_1 = threshold_audit_reporter(1, &participants, &schemes);
        let rep_2 = threshold_audit_reporter(2, &participants, &schemes);
        let rep_3 = threshold_audit_reporter(3, &participants, &schemes);
        record_threshold_verify_acceptance(&rep_1, participants[3].clone());
        rep_1.report(Activity::Notarization(threshold_notarization(
            &schemes, 0xA,
        )));
        check_fuzz_invariants(TermLength::ONE, &[rep_1, rep_2, rep_3]);
    }

    type AttributableScheme = <SimplexCertificateMockAttributable as Simplex>::Scheme;

    /// The attributable base's fixture, whose certificates carry their signers.
    fn attributable_vote_fixture() -> (Vec<Ed25519PublicKey>, Vec<AttributableScheme>) {
        deterministic::Runner::default().start(|mut context| async move {
            SimplexCertificateMockAttributable::setup(&mut context, b"invariants-tests", N)
        })
    }

    fn attributable_vote_reporter(
        participants: &[Ed25519PublicKey],
        schemes: &[AttributableScheme],
    ) -> Reporter<TestRng, AttributableScheme, RoundRobin, Sha256Digest> {
        let reporter = Reporter::new(
            test_rng(),
            ReporterConfig {
                participants: Set::try_from(participants.to_vec()).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: RoundRobin::default(),
            },
        );
        reporter.certified.lock().extend((1..=4).map(View::new));
        reporter
    }

    /// A notarization of `proposal(5, 4, payload)` by `signers`.
    fn attributable_notarization(
        schemes: &[AttributableScheme],
        signers: &[usize],
        payload: u8,
    ) -> SimplexNotarization<AttributableScheme, Sha256Digest> {
        let votes: Vec<_> = signers
            .iter()
            .map(|&signer| Notarize::sign(&schemes[signer], proposal(5, 4, payload)).unwrap())
            .collect();
        SimplexNotarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    /// A recorder of the attributable base.
    type AttributableRecorder =
        RecordingReporter<TestRng, AttributableScheme, RoundRobin, Sha256Digest>;

    /// Recorders of the attributable base observing as `observers`.
    fn honest_local_recorders(
        observers: &[usize],
    ) -> (Vec<AttributableRecorder>, Vec<AttributableScheme>) {
        let (participants, schemes) = attributable_vote_fixture();
        let recorders = observers
            .iter()
            .map(|&observer| vote_recorder(observer, &participants, &schemes))
            .collect();
        (recorders, schemes)
    }

    /// A nullification of view 5 signed by `signers`.
    fn attributable_nullification(
        schemes: &[AttributableScheme],
        signers: &[usize],
    ) -> SimplexNullification<AttributableScheme> {
        let votes: Vec<_> = signers
            .iter()
            .map(|&signer| Nullify::sign::<Sha256Digest>(&schemes[signer], round(5)).unwrap())
            .collect();
        SimplexNullification::from_nullifies(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    /// Three Byzantine participants of four sign conflicting votes and
    /// certificates; the honest participant 3 notarizes and then nullifies
    /// view 5, which is legal.
    #[test]
    fn byzantine_conflicts_pass_the_honest_local_checks() {
        let byzantine = HashSet::from([0, 1, 2]);
        let (mut recorders, schemes) = honest_local_recorders(&[3]);
        let recorder = &mut recorders[0];
        for payload in [0xA, 0xB] {
            recorder.report(Activity::Notarize(
                Notarize::sign(&schemes[0], proposal(5, 4, payload)).unwrap(),
            ));
            recorder.report(Activity::Finalize(
                Finalize::sign(&schemes[1], proposal(5, 4, payload)).unwrap(),
            ));
        }
        recorder.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[1], round(5)).unwrap(),
        ));
        recorder.report(Activity::Notarization(attributable_notarization(
            &schemes,
            &[0, 1, 2],
            0xB,
        )));
        recorder.report(Activity::Notarize(
            Notarize::sign(&schemes[3], proposal(5, 4, 0xA)).unwrap(),
        ));
        recorder.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[3], round(5)).unwrap(),
        ));
        recorder.report(Activity::Nullification(attributable_nullification(
            &schemes,
            &[0, 1, 3],
        )));
        check_honest_local(&byzantine, &recorders);
    }

    /// Honest signer 3 appears in notarizations of two payloads of view 5,
    /// retained by two other honest recorders.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn an_honest_signer_of_two_notarizations_of_a_view_fails_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[1, 2]);
        for (recorder, (signers, payload)) in recorders
            .iter_mut()
            .zip([([0, 1, 3], 0xA), ([0, 2, 3], 0xB)])
        {
            recorder.report(Activity::Notarization(attributable_notarization(
                &schemes, &signers, payload,
            )));
        }
        check_honest_local(&HashSet::from([0]), &recorders);
    }

    /// Honest signer 3 finalizes two payloads of view 5.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn an_honest_signer_finalizing_two_payloads_fails_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[3]);
        for payload in [0xA, 0xB] {
            recorders[0].report(Activity::Finalize(
                Finalize::sign(&schemes[3], proposal(5, 4, payload)).unwrap(),
            ));
        }
        check_honest_local(&HashSet::from([0, 1, 2]), &recorders);
    }

    /// Honest signer 3 finalizes view 5 and signs a nullification of it, both
    /// retained by honest recorder 2.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn an_honest_signer_nullifying_and_finalizing_fails_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[2, 3]);
        recorders[0].report(Activity::Finalize(
            Finalize::sign(&schemes[3], proposal(5, 4, 0xA)).unwrap(),
        ));
        recorders[0].report(Activity::Nullification(attributable_nullification(
            &schemes,
            &[0, 1, 3],
        )));
        check_honest_local(&HashSet::from([0, 1]), &recorders);
    }

    /// Honest signer 3 notarizes two proposals of view 5 with one payload and
    /// different parents.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn an_honest_signer_notarizing_two_parents_fails_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[2, 3]);
        for parent in [4, 3] {
            recorders[0].report(Activity::Notarize(
                Notarize::sign(&schemes[3], proposal(5, parent, 0xA)).unwrap(),
            ));
        }
        check_honest_local(&HashSet::from([0, 1]), &recorders);
    }

    /// The only honest recorder of a committee of four with three Byzantine
    /// participants retains two notarizations of view 5, for two payloads,
    /// that both carry its own signature.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn one_recorder_with_two_notarizations_of_its_signer_fails_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[3]);
        for payload in [0xA, 0xB] {
            recorders[0].report(Activity::Notarization(attributable_notarization(
                &schemes,
                &[0, 1, 3],
                payload,
            )));
        }
        check_honest_local(&HashSet::from([0, 1, 2]), &recorders);
    }

    /// The only honest recorder finalizes view 5 and retains a nullification of
    /// it that carries its own signature, followed by a nullification of the
    /// three Byzantine participants alone.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn a_later_byzantine_nullification_keeps_an_honest_nullify_and_finalize_detected() {
        let (mut recorders, schemes) = honest_local_recorders(&[3]);
        recorders[0].report(Activity::Finalize(
            Finalize::sign(&schemes[3], proposal(5, 4, 0xA)).unwrap(),
        ));
        for signers in [[0, 1, 3], [0, 1, 2]] {
            recorders[0].report(Activity::Nullification(attributable_nullification(
                &schemes, &signers,
            )));
        }
        check_honest_local(&HashSet::from([0, 1, 2]), &recorders);
    }

    /// Honest signer 3 notarizes a proposal of view 5 in its own log, and
    /// honest recorder 2 holds its notarize of another proposal of view 5,
    /// with no restart.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn a_vote_split_across_two_honest_logs_fails_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[2, 3]);
        recorders[1].report(Activity::Notarize(
            Notarize::sign(&schemes[3], proposal(5, 4, 0xA)).unwrap(),
        ));
        recorders[0].report(Activity::Notarize(
            Notarize::sign(&schemes[3], proposal(5, 4, 0xB)).unwrap(),
        ));
        check_honest_local(&HashSet::from([0, 1]), &recorders);
    }

    /// Honest signer 3 finalizes view 5 in its own log, and honest recorder 2
    /// holds its nullify of view 5, with no restart.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn a_finalize_and_a_nullify_split_across_two_honest_logs_fail_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[2, 3]);
        recorders[1].report(Activity::Finalize(
            Finalize::sign(&schemes[3], proposal(5, 4, 0xA)).unwrap(),
        ));
        recorders[0].report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[3], round(5)).unwrap(),
        ));
        check_honest_local(&HashSet::from([0, 1]), &recorders);
    }

    /// Honest signer 3's own log holds a notarize of view 5 from an
    /// incarnation a restart replaced, then a notarize of another proposal of
    /// view 5 from the next incarnation, which honest recorder 2 also holds:
    /// the replaced incarnation keeps its own scope.
    #[test]
    fn an_own_vote_of_a_replaced_incarnation_passes_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[2, 3]);
        recorders[1].report(Activity::Notarize(
            Notarize::sign(&schemes[3], proposal(5, 4, 0xA)).unwrap(),
        ));
        recorders[1].set_generation(1);
        for recorder in &mut recorders {
            recorder.report(Activity::Notarize(
                Notarize::sign(&schemes[3], proposal(5, 4, 0xB)).unwrap(),
            ));
        }
        check_honest_local(&HashSet::from([0, 1]), &recorders);
    }

    /// An honest recorder holds a notarization whose payload no longer matches
    /// its certificate.
    #[test]
    #[should_panic(expected = "HONEST-LOCAL violated")]
    fn an_unverifiable_certificate_fails_the_honest_local_checks() {
        let (mut recorders, schemes) = honest_local_recorders(&[3]);
        let mut notarization = attributable_notarization(&schemes, &[0, 1, 2], 0xA);
        notarization.proposal.payload = digest(0xB);
        recorders[0].report(Activity::Notarization(notarization));
        check_honest_local(&HashSet::from([0, 1, 2]), &recorders);
    }

    #[test]
    fn attributable_mock_certificates_decode_to_their_signers() {
        let (_, schemes) = attributable_vote_fixture();
        for signers in [vec![0, 1, 2], vec![1, 2, 3], vec![0, 1, 2, 3]] {
            let certificate = attributable_notarization(&schemes, &signers, 0xA).certificate;
            let decoded = get_signers::<AttributableScheme>(&certificate, N as usize)
                .expect("the attributable base exposes its signers");
            assert_eq!(decoded.iter().map(usize::from).collect::<Vec<_>>(), signers);
        }
    }

    #[test]
    #[should_panic(expected = "certificate signers must span the participant set")]
    fn an_opaque_attributable_certificate_is_rejected() {
        // The plain attributable mock certifies with an id, and id 0 reads as an
        // empty signer bitmap.
        type Opaque = cert_mock::Scheme<Ed25519PublicKey, true>;
        let _ = get_signers::<Opaque>(&U64::from(0), N as usize);
    }

    /// Reports a notarization of 0xA by signers 0, 1 and 2, and signer 2's own
    /// notarize vote for `payload`, then checks the votes.
    fn check_certificate_signer_vote(payload: u8) {
        let (participants, schemes) = attributable_vote_fixture();
        let mut reporter = attributable_vote_reporter(&participants, &schemes);
        reporter.report(Activity::Notarization(attributable_notarization(
            &schemes,
            &[0, 1, 2],
            0xA,
        )));
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[2], proposal(5, 4, payload)).unwrap(),
        ));
        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[reporter],
        );
    }

    #[test]
    fn a_certificate_signer_with_a_matching_vote_passes() {
        check_certificate_signer_vote(0xA);
    }

    #[test]
    #[should_panic(expected = "correct signer notarized multiple payloads in view 5")]
    fn a_certificate_signer_with_a_conflicting_vote_is_rejected() {
        // Signer 2's vote for 0xA exists only inside the certificate.
        check_certificate_signer_vote(0xB);
    }

    /// Observer 1, the leader of view 5, proposes `proposal(5, 4, 0xB)`, and
    /// observer 0 verifies it. Observer 1 then records participant 0's notarize
    /// vote for `proposal(5, 4, 0xA)` and a notarization of 0xB by `signers`.
    /// Participants 0 and 1 are the audited correct nodes; the log holds no vote
    /// of participant 0 for 0xB.
    fn check_certificate_signer_against_peer_vote<P>(signers: &[usize])
    where
        P: Simplex<Elector = RoundRobin>,
        P::Scheme: certificate::Roster<Name = Ed25519PublicKey>,
    {
        let (participants, schemes) = deterministic::Runner::default()
            .start(|mut context| async move { P::setup(&mut context, b"invariants-tests", N) });
        let reporter = |observer: usize| {
            RecordingReporter::<TestRng, P::Scheme, RoundRobin, Sha256Digest>::new(
                test_rng(),
                participants[observer].clone(),
                0,
                ReporterConfig {
                    participants: Set::try_from(participants.clone()).expect("unique keys"),
                    scheme: schemes[observer].clone(),
                    elector: RoundRobin::default(),
                },
            )
        };
        let (peer, mut leader) = (reporter(0), reporter(1));
        let conflicting = proposal(5, 4, 0xB);
        assert_eq!(
            usize::from(leader.elector().elect(conflicting.round, ())),
            1
        );
        let context = Context {
            round: conflicting.round,
            leader: participants[1].clone(),
            parent: (conflicting.parent, digest(0xF)),
        };
        leader
            .audit()
            .record(Event::Automaton(AutomatonEvent::ProposeCompleted {
                context: context.clone(),
                outcome: Completion::Returned(conflicting.payload),
            }));
        peer.audit()
            .record(Event::Automaton(AutomatonEvent::VerifyCompleted {
                context,
                payload: conflicting.payload,
                outcome: Completion::Returned(true),
            }));
        leader.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal(5, 4, 0xA)).unwrap(),
        ));
        let votes: Vec<_> = signers
            .iter()
            .map(|&signer| Notarize::sign(&schemes[signer], conflicting.clone()).unwrap())
            .collect();
        leader.report(Activity::Notarization(
            SimplexNotarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential)
                .unwrap(),
        ));
        check_fuzz_invariants(TermLength::ONE, &[peer, leader]);
    }

    #[test]
    fn an_attributable_certificate_without_the_peer_voter_passes_the_audit() {
        check_certificate_signer_against_peer_vote::<SimplexCertificateMockAttributable>(&[
            1, 2, 3,
        ]);
    }

    #[test]
    #[should_panic(expected = "notarized multiple exact proposals")]
    fn an_attributable_certificate_signer_with_a_conflicting_peer_vote_fails_the_audit() {
        check_certificate_signer_against_peer_vote::<SimplexCertificateMockAttributable>(&[
            0, 2, 3,
        ]);
    }

    #[test]
    fn a_non_attributable_certificate_hides_its_signers_from_the_audit() {
        check_certificate_signer_against_peer_vote::<SimplexCertificateMock>(&[0, 2, 3]);
    }

    #[test]
    #[should_panic(
        expected = "notarization certificate at view 5 coexists with 2 correct conflicting notarize signers"
    )]
    fn non_attributable_certificate_with_f_plus_one_opposing_votes_is_rejected() {
        assert!(
            !<ThresholdScheme as commonware_cryptography::certificate::Attester>::is_attributable()
        );

        let (participants, schemes) = threshold_vote_fixture();
        let mut reporter = threshold_vote_reporter(&participants, &schemes);

        let certificate = threshold_notarization(&schemes, 0xA);
        assert!(get_signers::<ThresholdScheme>(&certificate.certificate, N as usize,).is_none());

        reporter.report(Activity::Notarization(certificate));

        // N=4, f=1: two opposing correct voters exceed f.
        for signer in [2, 3] {
            reporter.report(Activity::Notarize(
                Notarize::sign(&schemes[signer], proposal(5, 4, 0xB)).unwrap(),
            ));
        }

        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[reporter],
        );
    }

    #[test]
    fn non_attributable_certificate_with_exactly_f_opposing_votes_passes() {
        let (participants, schemes) = threshold_vote_fixture();
        let mut reporter = threshold_vote_reporter(&participants, &schemes);

        reporter.report(Activity::Notarization(threshold_notarization(
            &schemes, 0xA,
        )));

        // Exactly f=1 opposing correct voter can be outside the certificate.
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[3], proposal(5, 4, 0xB)).unwrap(),
        ));

        check_vote_invariants_with_byzantine(
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[reporter],
        );
    }

    /// Runs `check` and returns the panic message, so each test can assert
    /// its named invariant fired (fixtures can violate more than one rule).
    fn check_panics(
        configuration: Configuration,
        term_length: TermLength,
        replicas: Vec<ReplicaState>,
    ) -> String {
        let result = std::panic::catch_unwind(|| {
            check::<SimplexCertificateMockAttributable>(
                configuration,
                term_length,
                ViewDelta::zero(),
                replicas,
            );
        });
        let err = result.expect_err("check must panic");
        err.downcast_ref::<String>()
            .cloned()
            .or_else(|| err.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .expect("panic payload must be a string")
    }

    #[test]
    fn same_term_nullification_blocks_later_finalization() {
        // Parent 2 keeps the ancestry rules satisfied so only the same-term
        // nullification invariant can fire.
        let message = check_panics(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            vec![replica(
                views(vec![(3, notarization(2, 0x7))]),
                views(vec![(1, nullification())]),
                views(vec![(3, finalization(2, 0x7))]),
            )],
        );
        assert!(
            message.contains("finalized in the same term"),
            "wrong invariant fired: {message}"
        );
    }

    #[test]
    fn parent_mismatch_requires_honest_quorum() {
        let conflicted = |parent| {
            replica(
                views(vec![(3, notarization(parent, 0x9))]),
                views(vec![]),
                views(vec![(3, finalization(parent, 0x9))]),
            )
        };

        // A Byzantine quorum can mint a certificate with a mutated parent
        // alongside the honest one, so a parent mismatch must not fire
        // without an honest quorum.
        check::<SimplexCertificateMockAttributable>(
            N4F3C1,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![conflicted(1), conflicted(2)],
        );

        // With an honest quorum, a parent mismatch is a real violation. Pin
        // the message: whether the fixture's other violation (parent 1 skips
        // view 2) can also fire depends on how the checker flattens replicas.
        let message = check_panics(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            vec![conflicted(1), conflicted(2)],
        );
        assert!(
            message.contains("finalized parent mismatch"),
            "wrong invariant fired: {message}"
        );
    }

    #[test]
    fn same_term_nullification_requires_honest_quorum() {
        // A Byzantine quorum can mint both certificates on its own (and a
        // finalization without any notarization), so neither the same-term
        // exclusion nor the notarization-backing check may fire without an
        // honest quorum.
        check::<SimplexCertificateMockAttributable>(
            N4F3C1,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![replica(
                views(vec![]),
                views(vec![(1, nullification())]),
                views(vec![(3, finalization(2, 0x8))]),
            )],
        );
    }

    #[test]
    fn finalization_between_parent_and_child_fires() {
        // View 5 finalized with parent 1, but view 2 is also finalized: view 2
        // is forked around, so the ancestry invariant must fire. The fixture
        // also skips unnullified terms, so pin the message to the
        // forked-around invariant.
        let message = check_panics(
            N4F1C3,
            TermLength::ONE,
            vec![replica(
                views(vec![(2, notarization(1, 0x2)), (5, notarization(1, 0x5))]),
                views(vec![]),
                views(vec![(2, finalization(1, 0x2)), (5, finalization(1, 0x5))]),
            )],
        );
        assert!(
            message.contains("finalized strictly between parent"),
            "wrong invariant fired: {message}"
        );
    }

    #[test]
    fn intra_term_parent_skip_fires() {
        let state = || {
            vec![replica(
                views(vec![(4, notarization(2, 0x4))]),
                views(vec![]),
                views(vec![(4, finalization(2, 0x4))]),
            )]
        };

        // View 4 is not a term start, so it must build on view 3.
        let message = check_panics(N4F1C3, TermLength::new(NZU32!(5)), state());
        assert!(
            message.contains("finalized with non-immediate parent"),
            "wrong invariant fired: {message}"
        );

        // Without an honest quorum the parent is not trustworthy, so the rule
        // must not fire (see `parent_mismatch_requires_honest_quorum`).
        check::<SimplexCertificateMockAttributable>(
            N4F3C1,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            state(),
        );
    }

    #[test]
    fn term_start_skip_requires_nullification() {
        // View 11 starts a term under term_length 5, so it may skip back to
        // view 3 only if the terms it skips (containing views 4 and 6) were
        // nullified. Views 1..=3 carry the certified chain the skip builds on.
        let state = |nullified: &[u64]| {
            let mut nullifications = views(vec![]);
            for &view in nullified {
                nullifications.insert(view, nullification());
            }
            vec![replica(
                views(vec![
                    (1, notarization(0, 0x1)),
                    (2, notarization(1, 0x2)),
                    (3, notarization(2, 0x3)),
                    (11, notarization(3, 0x6)),
                ]),
                nullifications,
                views(vec![(11, finalization(3, 0x6))]),
            )]
        };

        let message = check_panics(N4F1C3, TermLength::new(NZU32!(5)), state(&[]));
        assert!(
            message.contains("with no nullification"),
            "skip over an unnullified term must fire: {message}"
        );

        // Nullifying only the first skipped term leaves the second uncovered.
        let message = check_panics(N4F1C3, TermLength::new(NZU32!(5)), state(&[4]));
        assert!(
            message.contains("with no nullification"),
            "partial coverage must fire: {message}"
        );

        // A nullification covers only its own view and the rest of its term:
        // late nullifications (views 5 and 10) leave views 4 and 6 uncovered.
        // Pin the first uncovered view so coverage of view 4 cannot regress
        // while the assert still fires at view 6.
        let message = check_panics(N4F1C3, TermLength::new(NZU32!(5)), state(&[5, 10]));
        assert!(
            message.contains("over view 4"),
            "late nullifications must not cover earlier views: {message}"
        );

        // Both skipped terms nullified: the skip is legal.
        check::<SimplexCertificateMockAttributable>(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            state(&[4, 6]),
        );
    }

    #[test]
    fn parent_at_or_above_child_fires() {
        let message = check_panics(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            vec![replica(
                views(vec![]),
                views(vec![]),
                views(vec![(3, finalization(3, 0x3))]),
            )],
        );
        assert!(
            message.contains("not strictly below it"),
            "wrong invariant fired: {message}"
        );
    }

    #[test]
    fn finalization_without_notarization_fires() {
        // Complements `same_term_nullification_requires_honest_quorum`, which
        // proves this check is suppressed without an honest quorum.
        let message = check_panics(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            vec![replica(
                views(vec![]),
                views(vec![]),
                views(vec![(3, finalization(2, 0xA))]),
            )],
        );
        assert!(
            message.contains("finalization without notarization"),
            "wrong invariant fired: {message}"
        );
    }

    #[test]
    fn notarization_parent_mismatch_with_finalization_fires() {
        let payload = Sha256Digest::from([11u8; 32]);
        let mut notarizations = HashMap::new();
        notarizations.insert(
            3,
            Notarization {
                payload,
                parent: 1,
                signature_count: Some(3),
            },
        );
        let mut finalizations = HashMap::new();

        // Parent 2 keeps the ancestry rules satisfied, so the first arm to
        // fire is the notarization naming a different parent for the same
        // payload (the unbacked finalization would fire next).
        finalizations.insert(
            3,
            Finalization {
                payload,
                parent: 2,
                signature_count: Some(3),
            },
        );

        let message = check_panics(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            vec![(notarizations, HashMap::new(), finalizations)],
        );
        assert!(
            message.contains("notarized view 3"),
            "wrong invariant fired: {message}"
        );
    }

    #[test]
    fn quorum_notarization_parent_conflict_fires() {
        let payload = Sha256Digest::from([12u8; 32]);
        let replica = |parent| {
            let mut notarizations = HashMap::new();
            notarizations.insert(
                3,
                Notarization {
                    payload,
                    parent,
                    signature_count: Some(3),
                },
            );
            (notarizations, HashMap::new(), HashMap::new())
        };

        // Without an honest quorum the parent is not trustworthy, so the rule
        // must not fire (see `parent_mismatch_requires_honest_quorum`).
        check::<SimplexCertificateMockAttributable>(
            N4F3C1,
            TermLength::new(NZU32!(5)),
            ViewDelta::zero(),
            vec![replica(1), replica(2)],
        );

        // Two quorum notarizations for the same payload but different parents
        // are different proposals, so they conflict.
        let message = check_panics(
            N4F1C3,
            TermLength::new(NZU32!(5)),
            vec![replica(1), replica(2)],
        );
        assert!(
            message.contains("conflicting quorum notarizations in view 3"),
            "wrong invariant fired: {message}"
        );
    }

    /// The audit logs of two reporters of a WOTS+C committee: the first holds `first`, the
    /// second `second`, each signed by participant 1.
    fn wots_c_logs(
        first: impl FnOnce(
            &[<SimplexWotsC as Simplex>::Scheme],
        ) -> Vec<Activity<<SimplexWotsC as Simplex>::Scheme, Sha256Digest>>,
        second: impl FnOnce(
            &[<SimplexWotsC as Simplex>::Scheme],
        ) -> Vec<Activity<<SimplexWotsC as Simplex>::Scheme, Sha256Digest>>,
    ) -> Vec<AuditLog<<SimplexWotsC as Simplex>::Scheme, Sha256Digest>> {
        deterministic::Runner::default().start(|mut context| async move {
            let (participants, schemes) = SimplexWotsC::setup(&mut context, NAMESPACE, 4);
            let mut logs = Vec::new();
            for (observer, activities) in [(2, first(&schemes)), (3, second(&schemes))] {
                let mut reporter = RecordingReporter::<_, _, RoundRobin, Sha256Digest>::new(
                    context.child("reporter"),
                    participants[observer].clone(),
                    0,
                    ReporterConfig {
                        participants: participants
                            .as_slice()
                            .try_into()
                            .expect("public keys are unique"),
                        scheme: schemes[observer].clone(),
                        elector: RoundRobin::default(),
                    },
                );
                for activity in activities {
                    reporter.report(activity);
                }
                logs.push(reporter.audit());
            }
            logs
        })
    }

    fn wots_c_nullify(
        scheme: &<SimplexWotsC as Simplex>::Scheme,
        view: u64,
    ) -> Activity<<SimplexWotsC as Simplex>::Scheme, Sha256Digest> {
        let round = Round::new(Epoch::new(EPOCH), View::new(view));
        Activity::Nullify(Nullify::sign::<Sha256Digest>(scheme, round).expect("signs"))
    }

    fn wots_c_proposal(view: u64, payload: u8) -> Proposal<Sha256Digest> {
        Proposal::new(
            Round::new(Epoch::new(EPOCH), View::new(view)),
            View::new(view - 1),
            digest(payload),
        )
    }

    /// Each vote of conflict evidence is checked: three pieces of evidence carry six slots.
    #[test]
    fn the_votes_of_conflict_evidence_are_checked() {
        let logs = wots_c_logs(
            |schemes| {
                let signer = &schemes[1];
                let notarize =
                    |payload| Notarize::sign(signer, wots_c_proposal(1, payload)).expect("signs");
                let finalize = |view, payload| {
                    Finalize::sign(signer, wots_c_proposal(view, payload)).expect("signs")
                };
                let nullify = Nullify::sign::<Sha256Digest>(
                    signer,
                    Round::new(Epoch::new(EPOCH), View::new(3)),
                )
                .expect("signs");
                vec![
                    Activity::ConflictingNotarize(ConflictingNotarize::new(
                        notarize(0xA),
                        notarize(0xB),
                    )),
                    Activity::ConflictingFinalize(ConflictingFinalize::new(
                        finalize(2, 0xA),
                        finalize(2, 0xB),
                    )),
                    Activity::NullifyFinalize(NullifyFinalize::new(nullify, finalize(3, 0xA))),
                ]
            },
            |_| Vec::new(),
        );
        assert_eq!(check_one_time_slots::<SimplexWotsC>(&logs), 6);
    }

    /// A reuse that a log holds only inside conflict evidence violates.
    #[test]
    #[should_panic(expected = "ONE-TIME-SLOT violated: participant 1 spent slot 0")]
    fn a_reuse_inside_conflict_evidence_violates() {
        let logs = wots_c_logs(
            |schemes| {
                let rebuilt = SimplexWotsC::restart_scheme(&schemes[1], NAMESPACE);
                vec![Activity::ConflictingNotarize(ConflictingNotarize::new(
                    Notarize::sign(&schemes[1], wots_c_proposal(1, 0xA)).expect("signs"),
                    Notarize::sign(&rebuilt, wots_c_proposal(1, 0xB)).expect("signs"),
                ))]
            },
            |_| Vec::new(),
        );
        check_one_time_slots::<SimplexWotsC>(&logs);
    }

    /// A retried nullify resends its signature on the same round, which uses its slot once.
    #[test]
    fn a_retried_vote_spends_its_slot_once() {
        let logs = wots_c_logs(
            |schemes| {
                let vote = wots_c_nullify(&schemes[1], 1);
                vec![vote.clone(), vote]
            },
            |schemes| vec![wots_c_nullify(&schemes[1], 2)],
        );
        assert_eq!(check_one_time_slots::<SimplexWotsC>(&logs), 3);
    }

    /// A signer rebuilt with every slot unspent signs another round with a slot it spent.
    #[test]
    #[should_panic(expected = "ONE-TIME-SLOT violated: participant 1 spent slot 0")]
    fn one_slot_on_two_rounds_violates() {
        let logs = wots_c_logs(
            |schemes| vec![wots_c_nullify(&schemes[1], 1)],
            |schemes| {
                let rebuilt = SimplexWotsC::restart_scheme(&schemes[1], NAMESPACE);
                vec![wots_c_nullify(&rebuilt, 2)]
            },
        );
        check_one_time_slots::<SimplexWotsC>(&logs);
    }

    /// The floor anchor of the floor tests: view 6, the start of the second
    /// five-view term, whose parent 2 skips views 3 to 5.
    fn floor_anchor() -> FloorAnchor {
        FloorAnchor {
            proposal: proposal(6, 2, 0xA),
        }
    }

    const FLOOR_TERM: TermLength = TermLength::new(NZU32!(5));

    #[test]
    fn floor_anchor_is_exempt_from_basic_coverage_and_backing() {
        let r = replica(
            views(vec![(7, notarization(6, 0xB))]),
            views(vec![]),
            views(vec![(6, finalization(2, 0xA)), (7, finalization(6, 0xB))]),
        );
        check_basic_invariants_from::<SimplexCertificateMockAttributable>(
            Some(&floor_anchor()),
            N4F1C3,
            FLOOR_TERM,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "view 6 finalized over view 3 (parent 2) with no nullification")]
    fn floor_anchor_without_the_anchor_needs_coverage() {
        let r = replica(
            views(vec![(6, notarization(2, 0xA))]),
            views(vec![]),
            views(vec![(6, finalization(2, 0xA))]),
        );
        check_basic_invariants_from::<SimplexCertificateMockAttributable>(
            None,
            N4F1C3,
            FLOOR_TERM,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "view 6 finalized over view 3 (parent 2) with no nullification")]
    fn another_proposal_at_the_anchor_view_is_not_exempt() {
        let r = replica(
            views(vec![(6, notarization(2, 0xB))]),
            views(vec![]),
            views(vec![(6, finalization(2, 0xB))]),
        );
        check_basic_invariants_from::<SimplexCertificateMockAttributable>(
            Some(&floor_anchor()),
            N4F1C3,
            FLOOR_TERM,
            ViewDelta::zero(),
            vec![r],
        );
    }

    #[test]
    #[should_panic(expected = "finalization without notarization: view 7")]
    fn a_finalization_above_the_anchor_still_needs_its_notarization() {
        let r = replica(
            views(vec![]),
            views(vec![]),
            views(vec![(6, finalization(2, 0xA)), (7, finalization(6, 0xB))]),
        );
        check_basic_invariants_from::<SimplexCertificateMockAttributable>(
            Some(&floor_anchor()),
            N4F1C3,
            FLOOR_TERM,
            ViewDelta::zero(),
            vec![r],
        );
    }

    /// A finalization of `proposal(view, parent, payload)` by signers 0 to 2 of
    /// the attributable base, whose certificates carry their signers.
    fn attributable_finalization(
        schemes: &[AttributableScheme],
        view: u64,
        parent: u64,
        payload: u8,
    ) -> SimplexFinalization<AttributableScheme, Sha256Digest> {
        let votes: Vec<_> = [0, 1, 2]
            .iter()
            .map(|&signer| {
                Finalize::sign(&schemes[signer], proposal(view, parent, payload)).unwrap()
            })
            .collect();
        SimplexFinalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap()
    }

    /// A summary reporter of the attributable base holding the anchor's
    /// finalization; with `history`, views 1 to 5 are certified as well, so
    /// the anchor's view has entry evidence.
    fn anchored_vote_reporter(
        history: bool,
    ) -> (
        Reporter<TestRng, AttributableScheme, RoundRobin, Sha256Digest>,
        Vec<AttributableScheme>,
    ) {
        let (participants, schemes) = attributable_vote_fixture();
        let mut reporter = Reporter::new(
            test_rng(),
            ReporterConfig {
                participants: Set::try_from(participants).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: RoundRobin::default(),
            },
        );
        if history {
            reporter.certified.lock().extend((1..=5).map(View::new));
        }
        reporter.report(Activity::Finalization(attributable_finalization(
            &schemes, 6, 2, 0xA,
        )));
        (reporter, schemes)
    }

    /// The vote checks over `reporter`, whose round-robin elector has terms of
    /// one view, so every view may skip.
    fn check_anchored_votes(
        anchor: Option<&FloorAnchor>,
        reporter: Reporter<TestRng, AttributableScheme, RoundRobin, Sha256Digest>,
    ) {
        check_vote_invariants_with_byzantine_from(
            anchor,
            &HashSet::new(),
            RoundRobin::default(),
            Epoch::new(0),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &[reporter],
        );
    }

    #[test]
    fn floor_anchor_is_exempt_from_entry_and_implicit_vote_checks() {
        let (reporter, _) = anchored_vote_reporter(false);
        check_anchored_votes(Some(&floor_anchor()), reporter);
    }

    #[test]
    #[should_panic(expected = "certificate progression reaches view 6")]
    fn the_anchor_certificate_without_the_anchor_needs_entry() {
        let (reporter, _) = anchored_vote_reporter(false);
        check_anchored_votes(None, reporter);
    }

    #[test]
    #[should_panic(expected = "finalize vote without notarization in view 6")]
    fn the_anchor_signers_without_the_anchor_need_a_notarization() {
        let (reporter, _) = anchored_vote_reporter(true);
        check_anchored_votes(None, reporter);
    }

    #[test]
    #[should_panic(expected = "finalize vote without notarization in view 7")]
    fn a_finalization_certificate_above_the_anchor_is_judged() {
        let (mut reporter, schemes) = anchored_vote_reporter(false);
        reporter.report(Activity::Finalization(attributable_finalization(
            &schemes, 7, 6, 0xB,
        )));
        check_anchored_votes(Some(&floor_anchor()), reporter);
    }

    /// Recording reporters of the correct participants 1 to 3, the first of
    /// which retains the anchor's finalization.
    fn anchored_audit_reporters() -> Vec<AuditReporter> {
        let (participants, schemes) = vote_fixture();
        let mut reporters: Vec<_> = (1..4)
            .map(|observer| term_audit_reporter(observer, &participants, &schemes, FLOOR_TERM))
            .collect();
        reporters[0].report(Activity::Finalization(finalization_activity_from(
            &schemes,
            &[1, 2, 3],
            6,
            2,
            0xA,
        )));
        reporters
    }

    #[test]
    fn floor_anchor_is_exempt_from_certification_backing() {
        check_fuzz_invariants_at_from(
            Some(&floor_anchor()),
            FLOOR_TERM,
            None,
            &anchored_audit_reporters(),
            &[],
        );
    }

    #[test]
    #[should_panic(expected = "finalization certificate lacks quorum certification backing")]
    fn the_anchor_finalization_without_the_anchor_needs_backing() {
        check_fuzz_invariants_at_from(None, FLOOR_TERM, None, &anchored_audit_reporters(), &[]);
    }

    /// A recording reporter of participant 1 that retains the anchor's
    /// finalization, with the fixture's schemes and participants.
    fn floored_reporter() -> (AuditReporter, Vec<Ed25519PublicKey>, Vec<MockScheme>) {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(1, &participants, &schemes);
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 6, 2, 0xA,
        )));
        (reporter, participants, schemes)
    }

    fn check_floored(reporter: AuditReporter, cold_start: bool) {
        let floor = floor_anchor().proposal;
        check_floor_invariants(
            &floor,
            std::slice::from_ref(&reporter),
            std::slice::from_ref(&reporter),
            cold_start,
        );
    }

    #[test]
    fn floor_invariants_accept_activity_above_the_floor() {
        let (mut reporter, participants, schemes) = floored_reporter();
        // Own votes above the floor, a peer's vote below it, and requests
        // whose round lies above the floor and whose parent is the floor.
        record_own_notarize(&mut reporter, &schemes, 1, proposal(7, 6, 0xB));
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[1], round(8)).unwrap(),
        ));
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[2], round(5)).unwrap(),
        ));
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context(participants[0].clone(), &proposal(7, 6, 0xB)),
                payload: digest(0xB),
            },
        );
        check_floored(reporter, true);
    }

    #[test]
    #[should_panic(expected = "FLOOR-NO-BELOW-VOTE violated")]
    fn an_own_vote_at_the_floor_view_is_rejected() {
        let (mut reporter, _, schemes) = floored_reporter();
        reporter.report(Activity::Nullify(
            Nullify::sign::<Sha256Digest>(&schemes[1], round(6)).unwrap(),
        ));
        check_floored(reporter, false);
    }

    #[test]
    #[should_panic(expected = "FLOOR-NO-BELOW-CONTEXT violated")]
    fn a_request_at_the_floor_view_is_rejected() {
        let (reporter, participants, _) = floored_reporter();
        record_automaton(
            &reporter,
            AutomatonEvent::ProposeRequested {
                context: automaton_context(participants[1].clone(), &proposal(6, 5, 0xC)),
            },
        );
        check_floored(reporter, false);
    }

    #[test]
    #[should_panic(expected = "FLOOR-NO-BELOW-PARENT violated")]
    fn a_request_on_a_parent_below_the_floor_is_rejected() {
        let (reporter, participants, _) = floored_reporter();
        record_automaton(
            &reporter,
            AutomatonEvent::VerifyRequested {
                context: automaton_context(participants[0].clone(), &proposal(8, 5, 0xC)),
                payload: digest(0xC),
            },
        );
        check_floored(reporter, false);
    }

    #[test]
    #[should_panic(
        expected = "FLOOR-NO-CONFLICTING-FLOOR violated: reporter 0 retains finalization"
    )]
    fn another_finalization_at_the_floor_view_is_rejected() {
        let (participants, schemes) = vote_fixture();
        let mut reporter = audit_reporter(1, &participants, &schemes);
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 6, 2, 0xB,
        )));
        check_floored(reporter, false);
    }

    #[test]
    fn a_late_joiner_may_retain_certificates_below_the_floor() {
        let (mut reporter, _, schemes) = floored_reporter();
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 2, 1, 0xD,
        )));
        check_floored(reporter, false);
    }

    #[test]
    #[should_panic(
        expected = "FLOOR-NO-CONFLICTING-FLOOR violated: reporter 0 retains a nullification in view 4"
    )]
    fn a_cold_start_retains_no_nullification_below_the_floor() {
        let (mut reporter, _, schemes) = floored_reporter();
        reporter.report(Activity::Nullification(nullification_activity(&schemes, 4)));
        check_floored(reporter, true);
    }

    #[test]
    #[should_panic(
        expected = "FLOOR-NO-CONFLICTING-FLOOR violated: reporter 0 retains finalization"
    )]
    fn a_cold_start_retains_no_finalization_below_the_floor() {
        let (mut reporter, _, schemes) = floored_reporter();
        reporter.report(Activity::Finalization(finalization_activity(
            &schemes, 2, 1, 0xD,
        )));
        check_floored(reporter, true);
    }

    #[test]
    fn a_journal_with_the_floor_persists_it() {
        let journaled = JournaledVotes {
            max_finalized: Some(View::new(6)),
            ..JournaledVotes::default()
        };
        check_floor_journal_persisted(&"node", View::new(6), &journaled);
        let higher = JournaledVotes {
            max_finalized: Some(View::new(9)),
            ..JournaledVotes::default()
        };
        check_floor_journal_persisted(&"node", View::new(6), &higher);
    }

    #[test]
    #[should_panic(expected = "FLOOR-JOURNAL-PERSISTED violated")]
    fn a_journal_below_the_floor_lost_it() {
        let journaled = JournaledVotes {
            max_finalized: Some(View::new(5)),
            ..JournaledVotes::default()
        };
        check_floor_journal_persisted(&"node", View::new(6), &journaled);
    }

    #[test]
    #[should_panic(expected = "FLOOR-JOURNAL-PERSISTED violated")]
    fn an_empty_journal_lost_the_floor() {
        check_floor_journal_persisted(&"node", View::new(6), &JournaledVotes::default());
    }
}
