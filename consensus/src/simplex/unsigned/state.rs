//! Pure state machine for signature-free Simplex consensus.
//!
//! All protocol rules (R0-R9, CERTIFY, transitive statement finality, durability ordering,
//! per-sender validity, future view bounds, and periodic summaries) live here with no I/O, clocks
//! or async tasks.
//! Signed finalization checks use a generator supplied by the caller.
//! An actor feeds inputs and executes returned [`Output`] values in order, appending every
//! [`Output::Record`] before the effects that follow it.

use crate::{
    Epochable, Viewable,
    simplex::{
        elector::{Elector, Scheduled},
        types::{CertificateActivity, Context, Finalization, Notarization, Nullification},
        unsigned::{
            types::{
                Batch, Candidate, FINALIZED_STATEMENTS_PER_SENDER, FUTURE_VIEW_BUDGET, Id,
                MAX_BATCH_SIZE, MAX_ECHO_PER_SENDER, MAX_NOTARIZED_PER_SENDER,
                MAX_NULLIFIED_BITMAP_VIEWS, MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap, Record,
                Statement, Vote,
            },
            verifier::{Certificate, FinalizeSignature, Finalizer, Unsigned, Verifier},
        },
    },
    types::{Epoch, Participant, Round, TermLength, View},
};
use commonware_cryptography::{Digest, PublicKey, certificate::Roster as _};
use commonware_utils::{N3f1, bitmap::BitMap, ordered::Quorum};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
};
use thiserror::Error;

mod signed;

/// Timer trigger fed to [`State::timeout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeoutReason {
    /// Leader timeout (`t_l`), triggers `Nullify` only while no leader proposal is held.
    Leader,
    /// Certification timeout (`t_a`), triggers `Nullify` whenever unlocked in the current view.
    Certification,
}

/// Local peer-validity violation reported by [`Output::Block`].
///
/// Wrong-epoch statements and per-sender `Echo`/`Notarized` excess beyond bounds are dropped
/// silently and never reported as faults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockReason {
    /// Sender index is outside the epoch committee.
    UnknownParticipant,
    /// Sender sent two different `Notarize` votes in the same view.
    ConflictingNotarize,
    /// Sender sent two different `Finalize` votes in the same view.
    ConflictingFinalize,
    /// Sender sent both `Nullify` and `Finalize` in the same view.
    NullifyFinalize,
    /// Sender sent a `Finalize` signature that failed verification.
    InvalidSignature,
    /// Sender sent a finalization certificate that is malformed or failed verification.
    InvalidCertificate,
}

/// Error returned when replaying an inconsistent or mismatched journal [`Record`].
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ReplayError {
    /// Journal record belongs to a different epoch.
    #[error("record epoch {got} does not match engine epoch {expected}")]
    WrongEpoch {
        /// Expected engine epoch.
        expected: Epoch,
        /// Epoch found on the record.
        got: Epoch,
    },
    /// An own-vote record was replayed on an observer or member instance.
    #[error("own-vote record replayed on a non-voter")]
    NotAVoter,
    /// Journal contained two distinct own `Notarize` votes for the same view.
    #[error("conflicting own notarize in view {0}")]
    ConflictingNotarize(View),
    /// Journal contained two distinct own `Finalize` votes for the same view.
    #[error("conflicting own finalize in view {0}")]
    ConflictingFinalize(View),
    /// Journal contained both own `Nullify` and own `Finalize` for the same view.
    #[error("own nullify conflicts with own finalize in view {0}")]
    NullifyFinalizeConflict(View),
    /// Journal contained an own `Echo` vote record without its triggering voters.
    #[error("own echo without triggers in view {0}")]
    EchoWithoutTriggers(View),
    /// A signed floor lacks a certificate or has an invalid view or parent.
    #[error("invalid finality record in view {0}")]
    InvalidFinalized(View),
    /// The journal or configuration names two finalized candidates in one view.
    #[error("conflicting finalized candidate in view {0}")]
    ConflictingFinalized(View),
}

/// Ordered side effects emitted by [`State`].
///
/// Every [`Output::Record`] precedes the effects that depend on it. Only the proposal payload
/// relay can run first. A turn that records an own vote, a decision or a floor syncs before
/// all remaining effects. Every consensus broadcast and prune requires a clean journal. Other
/// receipts can stay dirty until a section switch, timer, required sync or clean stop.
#[derive(Clone, Debug)]
pub enum Output<P: PublicKey, D: Digest, F: Finalizer = Unsigned> {
    /// Append this record to the journal before executing the effects that follow it.
    Record(Record<D, F::WireSignature, F::Certificate>),
    /// Broadcast a newly cast live vote to all participants.
    Broadcast(Vote<D, F::WireSignature>),
    /// Broadcast `Finalized(c)` for a newly decided candidate to all participants with the live
    /// votes, after its `Record::Finalized`.
    BroadcastFinalized(Candidate<D>),
    /// Broadcast a pre-built summary batch of already-durable statements to all participants.
    BroadcastBatch(Batch<D, F::WireSignature>),
    /// Advertise the signed floor and optionally ask one peer for a newer certificate.
    BroadcastHave(Round, Option<Participant>),
    /// Send this node's floor certificate to one participant (signed-finalize variant only).
    SendFinalization {
        /// Destination participant.
        to: Participant,
        /// Floor candidate and its certificate.
        finalization: Finalization<Verifier<P, F>, D>,
    },
    /// Relay a locally constructed proposal payload to peers.
    Relay {
        /// Round in which the proposal was built.
        round: Round,
        /// Payload digest to relay.
        payload: D,
    },
    /// Request a proposal payload from the application for `context`.
    Propose(Context<D, P>),
    /// Request application verification of the leader's proposal in the current view.
    Verify {
        /// Consensus context including the verified parent.
        context: Context<D, P>,
        /// Hash-chained identifier of the candidate being verified.
        candidate_id: Id,
        /// Candidate payload digest.
        payload: D,
    },
    /// Request application certification of a payload that reached `Q1` or `notarized`.
    Certify {
        /// Round of the candidate.
        round: Round,
        /// Payload digest to certify.
        payload: D,
    },
    /// Entered a current view (at boot, at end-of-replay, or on view exit).
    ///
    /// Callers must start `t_l` and `t_a` afresh from zero on every `Entered` output.
    /// `t_a` must never be cancelled by a leader proposal or by sending `Finalize` because
    /// liveness in a stuck view depends on `t_a` firing to emit current-view summaries.
    /// `t_a` ends only when leaving `view`.
    Entered {
        /// Newly entered view.
        view: View,
        /// Elected leader for `view`.
        leader: Participant,
    },
    /// Report a local quorum or certification [`CertificateActivity`] to the reporter.
    Report(CertificateActivity<Verifier<P, F>, D>),
    /// Local fault detected for `sender`. Block this peer without removing counted statements.
    Block {
        /// Faulty peer index.
        sender: Participant,
        /// Rule violated by `sender`.
        reason: BlockReason,
    },
    /// Views strictly below this view are finalized behind the tip and may be pruned.
    Pruned(View),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertifyStatus {
    Pending,
    Certified(bool),
}

/// Verification state of a stored `Finalize` signature.
///
/// Signed peer votes start pending. A failed quorum attempt gives each one a verdict.
/// Local and unsigned votes start verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignatureState {
    Pending,
    Verified,
    Invalid,
}

/// Per-candidate vote sets and monotone quorum predicates in a single view.
#[derive(Clone, Debug)]
struct CandidateState<D: Digest, F: Finalizer> {
    candidate: Candidate<D>,
    notarize: BTreeSet<Participant>,
    echo: BTreeSet<Participant>,
    notarized_votes: BTreeSet<Participant>,
    /// `Finalize` senders with their signature and its verification state.
    finalize: BTreeMap<Participant, (F::WireSignature, SignatureState)>,
    is_notarized: bool,
    notarized_signers: Option<Certificate>,
    certification_reported: bool,
    is_finalized: bool,
    statement_supporters: BTreeSet<Participant>,
}

/// Retained `Finalized` statement indexed by `(view, id)` (at most `4 * n` entries).
#[derive(Clone, Debug)]
struct FinalizedStmtEntry<D: Digest> {
    candidate: Candidate<D>,
    direct_senders: BTreeSet<Participant>,
    supporters: BTreeSet<Participant>,
}

impl<D: Digest, F: Finalizer> CandidateState<D, F> {
    const fn new(candidate: Candidate<D>) -> Self {
        Self {
            candidate,
            notarize: BTreeSet::new(),
            echo: BTreeSet::new(),
            notarized_votes: BTreeSet::new(),
            finalize: BTreeMap::new(),
            is_notarized: false,
            notarized_signers: None,
            certification_reported: false,
            is_finalized: false,
            statement_supporters: BTreeSet::new(),
        }
    }

    /// `Q1(c) := |Notarize(c)| >= Q`.
    fn q1(&self, quorum: usize) -> bool {
        self.notarize.len() >= quorum
    }

    /// `Q2(c) := |Notarize(c) UNION Echo(c)| >= Q`.
    fn q2(&self, quorum: usize) -> bool {
        union2_len(&self.notarize, &self.echo) >= quorum
    }

    /// `|N(c)| = |Notarized(c) UNION Finalize(c) UNION F(c)|`. Every stored `Finalize` sender
    /// counts.
    /// The state of its signature does not matter.
    fn n_count(&self) -> usize {
        self.notarized_votes.len()
            + self
                .finalize
                .keys()
                .filter(|p| !self.notarized_votes.contains(p))
                .count()
            + self
                .statement_supporters
                .iter()
                .filter(|p| !self.notarized_votes.contains(p) && !self.finalize.contains_key(p))
                .count()
    }

    /// Distinct senders in `N(c) = Notarized(c) UNION Finalize(c) UNION F(c)`.
    fn n_senders(&self) -> BTreeSet<Participant> {
        let mut set = self.notarized_votes.clone();
        set.extend(self.finalize.keys().copied());
        set.extend(self.statement_supporters.iter().copied());
        set
    }

    /// `|FV(c)| = |Finalize(c) UNION F(c)|` of the pure variant.
    fn fv_count(&self) -> usize {
        self.finalize.len()
            + self
                .statement_supporters
                .iter()
                .filter(|p| !self.finalize.contains_key(p))
                .count()
    }

    /// Distinct senders in `FV(c) = Finalize(c) UNION F(c)` of the pure variant.
    fn fv_senders(&self) -> BTreeSet<Participant> {
        let mut set: BTreeSet<Participant> = self.finalize.keys().copied().collect();
        set.extend(self.statement_supporters.iter().copied());
        set
    }

    fn remove_sender(&mut self, sender: Participant) {
        self.notarize.remove(&sender);
        self.echo.remove(&sender);
        self.notarized_votes.remove(&sender);
        self.finalize.remove(&sender);
    }

    fn is_empty_volatile(&self) -> bool {
        !self.is_notarized
            && !self.is_finalized
            && self.notarize.is_empty()
            && self.echo.is_empty()
            && self.notarized_votes.is_empty()
            && self.finalize.is_empty()
    }
}

/// Per-sender validity state within one view.
///
/// Conflicts are checked on full candidate [`Id`]s. Missing entries are treated as unknown,
/// never as a conflict.
#[derive(Clone, Debug, Default)]
struct SenderViewState {
    notarize: Option<Id>,
    finalize: Option<Id>,
    // The candidate sets identify duplicates. These counts enforce the per-sender limits.
    echo: usize,
    notarized: usize,
}

/// All own votes cast by this participant in a single view.
///
/// Each vote except `Nullified` stores the `tick_seq` at which it was cast (`0` for replayed
/// votes) so periodic summaries omit votes cast since the previous summary tick. Summaries send own
/// `Nullified` votes from their buckets.
#[derive(Clone, Debug)]
struct OwnVotes<D: Digest, S> {
    notarize: Option<(Id, Candidate<D>, u64)>,
    echo: BTreeMap<Id, (Candidate<D>, u64)>,
    notarized: BTreeMap<Id, (Candidate<D>, u64)>,
    nullify: Option<u64>,
    nullified: bool,
    /// The lock keeps the exact journaled signature for summaries and replay.
    finalize: Option<(Id, Candidate<D>, S, u64)>,
}

impl<D: Digest, S> Default for OwnVotes<D, S> {
    fn default() -> Self {
        Self {
            notarize: None,
            echo: BTreeMap::new(),
            notarized: BTreeMap::new(),
            nullify: None,
            nullified: false,
            finalize: None,
        }
    }
}

impl<D: Digest, S: Clone> OwnVotes<D, S> {
    fn is_empty(&self) -> bool {
        self.notarize.is_none()
            && self.echo.is_empty()
            && self.notarized.is_empty()
            && self.nullify.is_none()
            && !self.nullified
            && self.finalize.is_none()
    }

    /// Returns every own vote cast in `round` in deterministic order.
    #[cfg(test)]
    fn all_votes(&self, round: Round) -> Vec<Vote<D, S>> {
        let mut votes = Vec::new();
        if let Some((_, c, _)) = &self.notarize {
            votes.push(Vote::Notarize(c.clone()));
        }
        for (c, _) in self.echo.values() {
            votes.push(Vote::Echo(c.clone()));
        }
        for (c, _) in self.notarized.values() {
            votes.push(Vote::Notarized(c.clone()));
        }
        if self.nullify.is_some() {
            votes.push(Vote::Nullify(round));
        }
        if self.nullified {
            votes.push(Vote::Nullified(round));
        }
        if let Some((_, c, sig, _)) = &self.finalize {
            votes.push(Vote::Finalize(c.clone(), sig.clone()));
        }
        votes
    }
}

/// Per-view state created lazily on the first statement or record for that view.
#[derive(Clone, Debug)]
struct ViewState<D: Digest, F: Finalizer> {
    candidates: BTreeMap<Id, CandidateState<D, F>>,
    senders: BTreeMap<Participant, SenderViewState>,
    nullify: BTreeSet<Participant>,
    nullified_votes: BTreeSet<Participant>,
    is_nullified: bool,
    leader_proposal: Option<(Id, Candidate<D>)>,
    leader_static_failed: bool,
    certify: BTreeMap<D, CertifyStatus>,
    own: OwnVotes<D, F::WireSignature>,
}

impl<D: Digest, F: Finalizer> Default for ViewState<D, F> {
    fn default() -> Self {
        Self {
            candidates: BTreeMap::new(),
            senders: BTreeMap::new(),
            nullify: BTreeSet::new(),
            nullified_votes: BTreeSet::new(),
            is_nullified: false,
            leader_proposal: None,
            leader_static_failed: false,
            certify: BTreeMap::new(),
            own: OwnVotes::default(),
        }
    }
}

impl<D: Digest, F: Finalizer> ViewState<D, F> {
    fn certified(&self, payload: &D) -> bool {
        matches!(
            self.certify.get(payload),
            Some(CertifyStatus::Certified(true))
        )
    }

    fn certify_failed(&self, payload: &D) -> bool {
        matches!(
            self.certify.get(payload),
            Some(CertifyStatus::Certified(false))
        )
    }

    fn has_certify_failed(&self) -> bool {
        self.certify
            .values()
            .any(|status| matches!(status, CertifyStatus::Certified(false)))
    }

    /// Returns `exit(v)` from the view facts. Only the test oracle of the exit indexes reads it.
    #[cfg(test)]
    fn exit(&self) -> bool {
        self.is_nullified
            || self.candidates.values().any(|cs| {
                cs.is_finalized || (cs.is_notarized && self.certified(&cs.candidate.payload))
            })
    }

    /// Returns the first eligible parent candidate in this view, if any.
    fn eligible_parent(&self) -> Option<&Candidate<D>> {
        self.candidates.values().find_map(|cs| {
            (cs.is_finalized || (cs.is_notarized && self.certified(&cs.candidate.payload)))
                .then_some(&cs.candidate)
        })
    }

    /// Checks whether `id` names an eligible parent candidate in this view.
    fn parent_if_eligible(&self, id: &Id) -> Option<&Candidate<D>> {
        let cs = self.candidates.get(id)?;
        (cs.is_finalized || (cs.is_notarized && self.certified(&cs.candidate.payload)))
            .then_some(&cs.candidate)
    }

    fn has_durable_or_own(&self) -> bool {
        self.is_nullified
            || !self.own.is_empty()
            || !self.certify.is_empty()
            || self
                .candidates
                .values()
                .any(|cs| cs.is_notarized || cs.is_finalized)
    }

    /// For a view below `cv`, drops `Notarize` and `Echo` sets and the sender
    /// entries left empty, returning `(child_key, parent_key)` for every dropped candidate tuple.
    /// It keeps the `Nullify` senders, so a later `Finalize` from one of them is still a fault.
    fn compact_below_cv(&mut self) -> Vec<((View, Id), (View, Id))> {
        self.leader_proposal = None;
        self.senders.retain(|_, sv| {
            sv.notarize = None;
            sv.echo = 0;
            sv.finalize.is_some() || sv.notarized != 0
        });
        let mut removed = Vec::new();
        self.candidates.retain(|&id, cs| {
            cs.notarize.clear();
            cs.echo.clear();
            if cs.is_empty_volatile() {
                removed.push((
                    (cs.candidate.view(), id),
                    (cs.candidate.parent_view, cs.candidate.parent_id),
                ));
                false
            } else {
                true
            }
        });
        removed
    }
}

fn union2_len(a: &BTreeSet<Participant>, b: &BTreeSet<Participant>) -> usize {
    a.len() + b.iter().filter(|p| !a.contains(p)).count()
}

/// Position of a statement in the rotating tail of bounded periodic summaries. The rotation visits
/// own `Notarized` and `Finalize` votes by view from the highest, then
/// by kind and id, and then the older own `Nullified` buckets from the highest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RotationKey {
    /// Own `Notarized` (`false`) or `Finalize` (`true`) vote for a candidate in a view.
    Value(Reverse<View>, bool, Id),
    /// Older own `Nullified` bucket.
    Bucket(Reverse<u64>),
}

/// The views whose own votes the fixed prefix of one emission holds, and its recent-vote filter.
struct Rotation {
    w_star: View,
    cv: View,
    prev_cv: Option<View>,
    include_cv_all: bool,
    skip_recent: bool,
    tick_seq: u64,
    /// Bucket of the newest bitmap, which the prefix holds. The rotation holds the buckets below.
    newest_bucket: u64,
}

impl Rotation {
    /// Returns whether the fixed prefix holds the own votes of `view`.
    fn in_prefix(&self, view: View) -> bool {
        view == self.w_star
            || self.prev_cv == Some(view)
            || (self.include_cv_all && view == self.cv)
    }
}

/// Maximum number of bitmaps in one summary batch.
const SUMMARY_BITMAPS_PER_BATCH: usize = 2;

/// Number of views per `Nullified` bucket. Bucket `b` holds views `b * 2048 + 1` to
/// `(b + 1) * 2048`. A batch with `SUMMARY_BITMAPS_PER_BATCH` bitmaps then holds at most
/// `MAX_NULLIFIED_BITMAP_VIEWS` set views.
const SUMMARY_BITMAP_VIEWS: u64 = (MAX_NULLIFIED_BITMAP_VIEWS / SUMMARY_BITMAPS_PER_BATCH) as u64;

/// Pure state machine for signature-free Simplex.
///
/// ```text
///   replay(Record)* -> end_replay() -> statement / batch / proposed / verified / certified
///                                      / timeout / summary_tick / have / finalization
///                                                  |
///                                                  v
///                                            +-----------+
///                                            |   State   | ---> Output::Record (append first)
///                                            +-----------+ ---> Relay / Broadcast
///                                                  |       ---> BroadcastFinalized
///                                                  |       ---> BroadcastBatch
///                                                  |       ---> BroadcastHave / SendFinalization
///                                                  |       ---> Propose / Verify / Certify
///                                                  |       ---> Entered / Report / Block / Pruned
///                                                  v
///                               tracked views [highest_finalized, cv]
///                               + per-sender votes in K future views
///                               + 4 recent Finalized statements per sender
/// ```
#[derive(Clone, Debug)]
pub struct State<P, D, E, F = Unsigned>
where
    P: PublicKey,
    D: Digest,
    F: Finalizer,
    E: Elector<Verifier<P, F>, Mode = Scheduled>,
{
    epoch: Epoch,
    verifier: Verifier<P, F>,
    elector: E,
    voter: Option<Participant>,
    n: usize,
    quorum: usize,
    weak_quorum: usize,
    started: bool,
    replayed_any: bool,
    configured_floor_view: View,
    journal_floor_view: View,
    replayed_nullifications: BTreeMap<View, (Round, Certificate)>,
    /// Replayed finality records at or above the replay floor, the first one of each view. The
    /// other replayed facts are also kept at or above the replay floor only.
    replayed_finalizations: BTreeMap<View, (Candidate<D>, Certificate<F::Certificate>)>,
    /// Check signed floor conflicts even below the replay window. Keep only IDs there.
    replayed_finalized_ids: BTreeMap<View, Id>,
    cv: View,
    /// True after a timer deadline passed in `cv` or after restarting into `cv`.
    cv_stuck: bool,
    /// Monotone counter incremented at the end of every summary emission to omit recent votes.
    tick_seq: u64,
    highest_finalized: Candidate<D>,
    /// Proof of the signed floor after replay. Genesis has no proof.
    floor_cert: Option<Certificate<F::Certificate>>,
    /// Randomness for quorum attempts and certificates received from peers.
    generator: F::Generator,
    /// Committee members blocked in this run (signed-finalize variant only). Their later input is
    /// dropped and none of their pending `Finalize` signatures counts.
    blocked: BTreeSet<Participant>,
    /// One slot per committee member on signed voters and members. Hints only select requests.
    peers: Vec<signed::Peer>,
    /// Start the next cyclic search here. The first search starts after this member.
    next_peer: usize,
    views: BTreeMap<View, ViewState<D, F>>,
    /// Disjoint maximal contiguous runs `start -> end` of nullified views above `highest_finalized`.
    /// With `eligible_parent_views`, it holds every exit above the floor.
    nullified_runs: BTreeMap<View, View>,
    /// Tracked views strictly above `highest_finalized` that hold at least one eligible parent.
    eligible_parent_views: BTreeSet<View>,
    /// Each peer's up to `FUTURE_VIEW_BUDGET` highest views strictly above `cv` admitted for its
    /// votes.
    future_views: BTreeMap<Participant, BTreeSet<View>>,
    /// Each peer's up to `FINALIZED_STATEMENTS_PER_SENDER` highest `Finalized` statements.
    sender_finalized: BTreeMap<Participant, BTreeMap<(View, Id), Candidate<D>>>,
    /// Retained `Finalized` statements indexed by `(view, id)` (at most `4 * n` entries).
    finalized_stmt_index: BTreeMap<(View, Id), FinalizedStmtEntry<D>>,
    /// Maps a parent `(view, id)` strictly above `highest_finalized` to every currently held
    /// child `(view, id)` (in `views` or `finalized_stmt_index`) pointing to it.
    held_children: BTreeMap<(View, Id), BTreeSet<(View, Id)>>,
    /// Own `Nullified` votes at or above `highest_finalized` cast before the last summary
    /// emission, in buckets of `SUMMARY_BITMAP_VIEWS` views. Bit `i` of bucket `b` is view
    /// `b * SUMMARY_BITMAP_VIEWS + 1 + i`. The bucket of the floor can also hold lower views.
    own_nullified_buckets: BTreeMap<u64, BitMap<1>>,
    /// Own `Nullified` views cast since the last summary emission.
    recent_own_nullified: Vec<View>,
    /// Tracked non-zero views with at least one eligible own `Notarized` or own `Finalize` vote.
    own_value_views: BTreeSet<View>,
    /// Key of the last rotating statement that the previous emission took when the rotation did
    /// not fit. The next emission starts after it.
    summary_cursor: Option<RotationKey>,
    /// Key of the last rotating statement that batch 0 took. Batch 0 owes the first rotating
    /// statement after it, and only the run that batch 0 takes from that statement moves it.
    summary_b0_cursor: Option<RotationKey>,
    pending_propose: Option<(View, Candidate<D>)>,
    pending_verify: Option<(View, Id, Candidate<D>)>,
    verified_rejected: Option<(View, Id)>,
    // Step counters for the work-bound tests. Test builds only.
    #[cfg(test)]
    statement_walk_steps: usize,
    #[cfg(test)]
    summary_scan_steps: usize,
}

impl<P, D, E> State<P, D, E, Unsigned>
where
    P: PublicKey,
    D: Digest,
    E: Elector<Verifier<P>, Mode = Scheduled>,
{
    /// Creates a state machine of the pure variant ([`Unsigned`]) rooted at `floor`.
    ///
    /// Feed durable journal records with [`Self::replay`], then call [`Self::end_replay`] to
    /// enter the initial view. Before [`Self::end_replay`], all live inputs emit nothing.
    ///
    /// # Panics
    ///
    /// Panics if the committee is empty, `elector` does not use single-view rotating terms, `floor`
    /// belongs to a different epoch, or `floor` is at view `u64::MAX`.
    #[cfg(test)]
    pub fn new(epoch: Epoch, verifier: Verifier<P>, elector: E, floor: Candidate<D>) -> Self {
        Self::from_resolved_floor(epoch, verifier, elector, floor, None, ())
    }
}

impl<P, D, E, F> State<P, D, E, F>
where
    P: PublicKey,
    D: Digest,
    F: Finalizer,
    E: Elector<Verifier<P, F>, Mode = Scheduled>,
{
    /// Resolves the configured [`Floor`] and creates the state machine on it, as the engine does.
    /// The state keeps the generator that checked the configured floor.
    ///
    /// Signed mode checks the certificate of a non-genesis floor and derives its candidate.
    ///
    /// # Panics
    ///
    /// Panics if the committee is empty, `elector` does not use single-view rotating terms, or
    /// `floor` fails validation or verification.
    #[cfg(test)]
    pub fn with_floor(
        epoch: Epoch,
        verifier: Verifier<P, F>,
        elector: E,
        floor: crate::simplex::unsigned::types::Floor<D, F::FloorAnchor<P, D>>,
        rng: &mut impl rand_core::CryptoRng,
    ) -> Self {
        let mut generator = F::generator(rng);
        let (candidate, cert) = floor.resolve::<P, F>(epoch, verifier.finalizer(), &mut generator);
        Self::from_resolved_floor(epoch, verifier, elector, candidate, cert, generator)
    }

    /// Creates a state machine rooted at `floor`.
    /// The caller verifies any floor certificate with the supplied generator.
    ///
    /// # Panics
    ///
    /// Panics if the committee is empty, `elector` does not use single-view rotating terms, or
    /// `floor` belongs to another epoch or is at view `u64::MAX`.
    pub(super) fn from_resolved_floor(
        epoch: Epoch,
        verifier: Verifier<P, F>,
        elector: E,
        floor: Candidate<D>,
        floor_cert: Option<Certificate<F::Certificate>>,
        generator: F::Generator,
    ) -> Self {
        assert!(
            !verifier.participants().is_empty(),
            "committee must be non-empty"
        );
        assert_eq!(
            elector.terms().length(),
            TermLength::ONE,
            "unsigned simplex requires single-view rotating leaders"
        );
        assert_eq!(
            floor.epoch(),
            epoch,
            "floor candidate epoch must match engine epoch"
        );
        assert!(
            floor.view().get() < u64::MAX,
            "floor view cannot be u64::MAX"
        );

        let n = verifier.participants().len();
        let quorum = verifier.participants().quorum::<N3f1>() as usize;
        let weak_quorum = verifier.participants().max_faults::<N3f1>() as usize + 1;
        let voter = verifier.me().and_then(|m| m.signer());
        let configured_floor_view = floor.view();
        let cv = View::new(
            configured_floor_view
                .get()
                .checked_add(1)
                .expect("floor view validated < u64::MAX"),
        );

        let mut replayed_finalized_ids = BTreeMap::new();
        if floor_cert.is_some() {
            replayed_finalized_ids.insert(configured_floor_view, floor.id());
        }
        let (peers, next_peer) = match verifier.me() {
            Some(member) if F::TRANSFER.finalizations() => (
                vec![signed::Peer::default(); n],
                member.index().get() as usize + 1,
            ),
            _ => (Vec::new(), 0),
        };

        Self {
            epoch,
            verifier,
            elector,
            voter,
            n,
            quorum,
            weak_quorum,
            started: false,
            replayed_any: false,
            configured_floor_view,
            journal_floor_view: View::zero(),
            replayed_nullifications: BTreeMap::new(),
            replayed_finalizations: BTreeMap::new(),
            replayed_finalized_ids,
            cv,
            cv_stuck: false,
            tick_seq: 0,
            highest_finalized: floor,
            floor_cert,
            generator,
            blocked: BTreeSet::new(),
            peers,
            next_peer,
            views: BTreeMap::new(),
            nullified_runs: BTreeMap::new(),
            eligible_parent_views: BTreeSet::new(),
            future_views: BTreeMap::new(),
            sender_finalized: BTreeMap::new(),
            finalized_stmt_index: BTreeMap::new(),
            held_children: BTreeMap::new(),
            own_nullified_buckets: BTreeMap::new(),
            recent_own_nullified: Vec::new(),
            own_value_views: BTreeSet::new(),
            summary_cursor: None,
            summary_b0_cursor: None,
            pending_propose: None,
            pending_verify: None,
            verified_rejected: None,
            #[cfg(test)]
            statement_walk_steps: 0,
            #[cfg(test)]
            summary_scan_steps: 0,
        }
    }

    /// Returns this member's index, including a member without a signing key.
    pub fn me(&self) -> Option<Participant> {
        self.verifier.me().map(|member| member.index())
    }

    /// Returns the current view `cv`.
    pub const fn current_view(&self) -> View {
        self.cv
    }

    /// Returns the highest finalized candidate (or the configured floor).
    pub const fn highest_finalized(&self) -> &Candidate<D> {
        &self.highest_finalized
    }

    /// Returns whether `view` is at or above the finalized floor.
    pub const fn tracks(&self, view: View) -> bool {
        view.get() >= self.highest_finalized.round.view().get()
    }

    /// Returns the tracked window length (`cv - highest_finalized.view()`) for metrics.
    pub const fn window_len(&self) -> u64 {
        self.cv
            .get()
            .saturating_sub(self.highest_finalized.round.view().get())
    }

    /// Returns the elected leader for `view`.
    pub fn leader(&self, view: View) -> Participant {
        self.elector.elect(Round::new(self.epoch, view), ())
    }

    /// Returns the quorum size `Q = n - f`.
    #[cfg(test)]
    pub const fn quorum(&self) -> usize {
        self.quorum
    }

    /// Returns the weak quorum size `W = f + 1`.
    #[cfg(test)]
    pub const fn weak_quorum(&self) -> usize {
        self.weak_quorum
    }

    /// Returns all own votes cast in `view`, if `view` is tracked.
    #[cfg(test)]
    pub fn own_votes(&self, view: View) -> Vec<Vote<D, F::WireSignature>> {
        if !self.tracks(view) {
            return Vec::new();
        }
        let Some(vs) = self.views.get(&view) else {
            return Vec::new();
        };
        vs.own.all_votes(Round::new(self.epoch, view))
    }

    /// Returns whether `notarized(c)` holds for `id` in `view`.
    #[cfg(test)]
    pub fn is_notarized(&self, view: View, id: &Id) -> bool {
        self.views
            .get(&view)
            .and_then(|vs| vs.candidates.get(id))
            .is_some_and(|cs| cs.is_notarized)
    }

    /// Returns whether `nullified(view)` holds.
    #[cfg(test)]
    pub fn is_nullified(&self, view: View) -> bool {
        self.views.get(&view).is_some_and(|vs| vs.is_nullified)
    }

    /// Returns whether `finalized(c)` holds for `id` in `view`.
    #[cfg(test)]
    pub fn is_finalized(&self, view: View, id: &Id) -> bool {
        if view == self.highest_finalized.view() && self.highest_finalized.id() == *id {
            return true;
        }
        self.views
            .get(&view)
            .and_then(|vs| vs.candidates.get(id))
            .is_some_and(|cs| cs.is_finalized)
    }

    /// Returns every candidate that holds `notarized(c)` in `view`.
    #[cfg(test)]
    pub fn notarized_candidates(&self, view: View) -> Vec<Candidate<D>> {
        self.views
            .get(&view)
            .map(|vs| {
                vs.candidates
                    .values()
                    .filter(|cs| cs.is_notarized)
                    .map(|cs| cs.candidate.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns the number of tracked view entries currently allocated in memory.
    #[cfg(test)]
    pub fn tracked_view_count(&self) -> usize {
        self.views.len()
    }

    /// Replays one durable journal [`Record`] during restart recovery.
    ///
    /// Emits nothing. Own votes restore `my_*` flags and count as received from self. Fact
    /// records restore predicates directly because local disk records are trusted receipts.
    pub fn replay(
        &mut self,
        record: Record<D, F::WireSignature, F::Certificate>,
    ) -> Result<(), ReplayError> {
        assert!(!self.started, "cannot replay after end_replay");

        if record.epoch() != self.epoch {
            return Err(ReplayError::WrongEpoch {
                expected: self.epoch,
                got: record.epoch(),
            });
        }
        let view = record.view();
        match &record {
            Record::Nullified { round, signers }
                if view > self.configured_floor_view && self.tracks(view) =>
            {
                self.replayed_nullifications
                    .entry(view)
                    .or_insert_with(|| (*round, signers.clone()));
            }
            Record::Finalized { candidate, signers } => {
                // Check signed records before the window filter. A later record can conflict
                // with a configured or journaled floor that replay has already passed.
                if F::TRANSFER.finalizations() {
                    if view.is_zero()
                        || view.get() == u64::MAX
                        || candidate.parent_view >= view
                        || !matches!(
                            signers,
                            Certificate::Finalization { parent_id, .. }
                                if *parent_id == candidate.parent_id
                        )
                    {
                        return Err(ReplayError::InvalidFinalized(view));
                    }
                    let id = candidate.id();
                    if *self.replayed_finalized_ids.entry(view).or_insert(id) != id {
                        return Err(ReplayError::ConflictingFinalized(view));
                    }
                }
                self.journal_floor_view = self.journal_floor_view.max(view);
            }
            Record::Floor(_) if F::TRANSFER.finalizations() => {
                return Err(ReplayError::InvalidFinalized(view));
            }
            Record::Floor(_) if view > self.journal_floor_view => {
                self.journal_floor_view = view;
            }
            _ => {}
        }
        if view.is_zero() || !self.tracks(view) {
            return Ok(());
        }
        self.replayed_any = true;

        match record {
            Record::Vote(vote) => {
                if self.voter.is_none() {
                    return Err(ReplayError::NotAVoter);
                }
                let own = self.views.get(&view).map(|vs| &vs.own);
                match &vote {
                    Vote::Notarize(c) => {
                        if own
                            .and_then(|own| own.notarize.as_ref())
                            .is_some_and(|(prev, _, _)| *prev != c.id())
                        {
                            return Err(ReplayError::ConflictingNotarize(view));
                        }
                    }
                    Vote::Echo(_) => return Err(ReplayError::EchoWithoutTriggers(view)),
                    Vote::Nullify(_) => {
                        if own.is_some_and(|own| own.finalize.is_some()) {
                            return Err(ReplayError::NullifyFinalizeConflict(view));
                        }
                    }
                    Vote::Finalize(c, _) => {
                        if own.is_some_and(|own| own.nullify.is_some()) {
                            return Err(ReplayError::NullifyFinalizeConflict(view));
                        }
                        if own
                            .and_then(|own| own.finalize.as_ref())
                            .is_some_and(|(prev, _, _, _)| *prev != c.id())
                        {
                            return Err(ReplayError::ConflictingFinalize(view));
                        }
                    }
                    Vote::Notarized(_) | Vote::Nullified(_) => {}
                }
                self.insert_own_vote(vote, 0);
            }
            Record::Echo {
                candidate,
                triggers,
            } => {
                if self.voter.is_none() {
                    return Err(ReplayError::NotAVoter);
                }
                let id = candidate.id();
                let leader = self.leader(view);
                self.insert_own_vote(Vote::Echo(candidate.clone()), 0);
                // Restore triggering Notarize senders so the 3-Echo per-view bound holds across
                // restarts. A restart enters the Echo's view (the journal keeps its entry), so
                // these votes are never future votes.
                let vs = self
                    .views
                    .get_mut(&view)
                    .expect("the own Echo is in its view");
                for sender in triggers.signers().iter() {
                    let sv = vs.senders.entry(sender).or_default();
                    if sv.notarize.is_none() {
                        sv.notarize = Some(id);
                        vs.candidates
                            .get_mut(&id)
                            .expect("the own Echo registered its candidate")
                            .notarize
                            .insert(sender);
                        if sender == leader && vs.leader_proposal.is_none() {
                            vs.leader_proposal = Some((id, candidate.clone()));
                        }
                    }
                }
            }
            Record::Notarized { candidate, signers } => {
                self.latch_notarized(candidate.id(), &candidate, signers);
            }
            Record::Nullified { .. } => self.latch_nullified(view),
            Record::Finalized { candidate, signers } => {
                // Keep the first proof of each tracked view. It takes precedence over a
                // configured proof of the same candidate, even with a different signer set.
                if F::TRANSFER.finalizations() || view > self.configured_floor_view {
                    self.replayed_finalizations
                        .entry(view)
                        .or_insert_with(|| (candidate.clone(), signers));
                }
                self.restore_finalized(candidate);
            }
            Record::Certified {
                payload, success, ..
            } => self.record_certify(view, payload, success),
            Record::Floor(candidate) => self.restore_finalized(candidate),
        }

        Ok(())
    }

    /// Marks the end of journal replay and activates live execution.
    ///
    /// Journals a configured floor above the journal floor. Signed floors carry a certificate.
    /// Reports the signed floor certificate even if the configuration supplied it.
    /// Re-reports replayed `Notarization`, `Certification`, `Nullification`, and `Finalized`
    /// records strictly above the configured floor and at or above the restored floor.
    /// Prunes below any restored floor, enters `1 + highest restored exit` (emitting
    /// [`Output::Entered`] so callers arm `t_l` and `t_a` afresh), re-requests missing
    /// certifications, and evaluates all rules on restored state.
    pub fn end_replay(&mut self) -> Vec<Output<P, D, F>> {
        if self.started {
            return Vec::new();
        }
        self.started = true;
        self.fold_recent_own_nullified();

        self.cv = View::new(
            self.highest_exit()
                .get()
                .checked_add(1)
                .expect("restored view validated < u64::MAX"),
        );
        // After replay, summaries can include eligible current-view votes before either timeout.
        self.cv_stuck = self.replayed_any;
        if self.replayed_any {
            self.tick_seq = 1;
        }

        let mut outputs = Vec::new();
        let replayed_nulls = std::mem::take(&mut self.replayed_nullifications);
        let mut replayed_fins = std::mem::take(&mut self.replayed_finalizations);
        self.replayed_finalized_ids.clear();
        if F::TRANSFER.finalizations()
            && let Some((_, cert)) = replayed_fins.get(&self.highest_finalized.view())
        {
            self.floor_cert = Some(cert.clone());
        }
        if self.configured_floor_view > self.journal_floor_view {
            // Persist the configured floor before any effect so a lower configuration cannot
            // roll it back on restart. Only a signed floor has a proof to report.
            let candidate = self.highest_finalized.clone();
            let record = match &self.floor_cert {
                Some(cert) => Record::Finalized {
                    candidate,
                    signers: cert.clone(),
                },
                None => Record::Floor(candidate),
            };
            outputs.push(Output::Record(record));
            self.journal_floor_view = self.configured_floor_view;
        }

        // The loop below skips the configured view, even when its proof came from the journal.
        if self.highest_finalized.view() == self.configured_floor_view
            && let Some(cert) = &self.floor_cert
        {
            outputs.push(Output::Report(CertificateActivity::Finalization(
                Finalization {
                    proposal: self.highest_finalized.proposal(),
                    certificate: cert.clone(),
                },
            )));
        }

        // Replay prunes views below the restored floor. Report the remaining facts in view
        // and candidate order before evaluating any rules.
        for (&v, vs) in &mut self.views {
            if v <= self.configured_floor_view {
                continue;
            }
            for cs in vs.candidates.values_mut() {
                let Some(signers) = &cs.notarized_signers else {
                    continue;
                };
                let notarization = || Notarization {
                    proposal: cs.candidate.proposal(),
                    certificate: signers.clone().into_certificate(),
                };
                outputs.push(Output::Report(CertificateActivity::Notarization(
                    notarization(),
                )));
                if matches!(
                    vs.certify.get(&cs.candidate.payload),
                    Some(CertifyStatus::Certified(true))
                ) {
                    cs.certification_reported = true;
                    outputs.push(Output::Report(CertificateActivity::Certification(
                        notarization(),
                    )));
                }
            }
            if let Some((round, signers)) = replayed_nulls.get(&v) {
                outputs.push(Output::Report(CertificateActivity::Nullification(
                    Nullification {
                        round: *round,
                        certificate: signers.clone().into_certificate(),
                    },
                )));
            }
            if let Some((candidate, signers)) = replayed_fins.remove(&v) {
                outputs.push(Output::Report(CertificateActivity::Finalization(
                    Finalization {
                        proposal: candidate.proposal(),
                        certificate: signers,
                    },
                )));
            }
        }

        let leader = self.leader(self.cv);
        outputs.push(Output::Entered {
            view: self.cv,
            leader,
        });

        // R0: evaluate every rule against restored state in every tracked view before compacting
        // views strictly below cv, then settle any resulting view advances and run R1/R2.
        let restored_views: Vec<View> = self
            .views
            .keys()
            .copied()
            .filter(|v| *v > self.highest_finalized.view())
            .collect();
        for view in restored_views {
            self.evaluate_view_fixpoint(view, &mut outputs);
        }

        let cv = self.cv;
        let floor_after = self.highest_finalized.view();
        let compact_views: Vec<View> = self
            .views
            .range(..cv)
            .map(|(&v, _)| v)
            .filter(|&v| v > floor_after)
            .collect();
        for view in compact_views {
            self.compact_view_below_cv(view);
        }

        let _ = self.advance_views_and_settle(&mut outputs);
        self.evaluate_current_view(&mut outputs);
        // Remove any journal sections below the section of the restored floor left behind by a
        // crash between journal sync and prune.
        let restored_floor = self.highest_finalized.view();
        if !restored_floor.is_zero() {
            outputs.push(Output::Pruned(restored_floor));
        }
        outputs
    }

    /// Processes a wire [`Batch`] of statements received directly from `sender`.
    ///
    /// Stops processing the rest of the batch once an [`Output::Block`] names `sender`.
    pub fn batch(
        &mut self,
        sender: Participant,
        batch: Batch<D, F::WireSignature>,
    ) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let mut outputs = Vec::new();
        for stmt in batch.into_statements() {
            let start_len = outputs.len();
            self.process_statement(sender, stmt, &mut outputs);
            if outputs[start_len..]
                .iter()
                .any(|o| matches!(o, Output::Block { sender: blocked, .. } if *blocked == sender))
            {
                break;
            }
        }
        outputs
    }

    /// Processes a single [`Statement`] received directly from `sender`.
    #[cfg(test)]
    pub fn statement(
        &mut self,
        sender: Participant,
        stmt: Statement<D, F::WireSignature>,
    ) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let mut outputs = Vec::new();
        self.process_statement(sender, stmt, &mut outputs);
        outputs
    }

    /// Convenience wrapper that feeds a [`Vote`] as a [`Statement`].
    #[cfg(test)]
    pub fn vote(
        &mut self,
        sender: Participant,
        vote: Vote<D, F::WireSignature>,
    ) -> Vec<Output<P, D, F>> {
        self.statement(sender, Statement::from(vote))
    }

    /// Returns `w*`, the highest view strictly below `cv` in which this node holds an
    /// R1-eligible parent candidate (finalized, notarized and certified, or the floor).
    fn summary_priority_view(&self) -> View {
        let floor_view = self.highest_finalized.view();
        self.eligible_parent_views
            .range(..self.cv)
            .next_back()
            .copied()
            .filter(|&v| v > floor_view)
            .unwrap_or(floor_view)
    }

    /// Builds the next bounded summary (at most `MAX_SUMMARY_BATCHES_PER_TICK` batches) and
    /// advances the rotation. Includes eligible own votes cast since the last emission.
    #[cfg(test)]
    pub fn build_summary(&mut self) -> Vec<Batch<D, F::WireSignature>> {
        self.build_summary_inner(false)
    }

    /// Records own nullified `view` for summaries. It waits in `recent_own_nullified` until the
    /// end of replay or the next summary emission moves it to its bucket.
    fn record_own_nullified(&mut self, view: View) {
        if view.is_zero() || view < self.highest_finalized.view() {
            return;
        }
        self.recent_own_nullified.push(view);
    }

    fn refresh_own_value_view(&mut self, view: View) {
        if view.is_zero() || view < self.highest_finalized.view() {
            return;
        }
        let has_eligible = self.views.get(&view).is_some_and(|vs| {
            vs.own.finalize.is_some()
                || vs
                    .own
                    .notarized
                    .values()
                    .any(|(c, _)| !vs.certify_failed(&c.payload))
        });
        if has_eligible {
            self.own_value_views.insert(view);
        } else {
            self.own_value_views.remove(&view);
        }
    }

    /// Moves the recent own `Nullified` votes into their buckets.
    fn fold_recent_own_nullified(&mut self) {
        for view in std::mem::take(&mut self.recent_own_nullified) {
            let index = view.get() - 1;
            let offset = index % SUMMARY_BITMAP_VIEWS;
            let bits = self
                .own_nullified_buckets
                .entry(index / SUMMARY_BITMAP_VIEWS)
                .or_default();
            if offset >= bits.len() {
                bits.extend_to(offset + 1);
            }
            bits.set(offset, true);
        }
    }

    /// Advances `tick_seq` after a summary emission and moves the recent own `Nullified` votes
    /// into their buckets.
    fn advance_tick_seq(&mut self) {
        self.tick_seq += 1;
        self.fold_recent_own_nullified();
    }

    /// Returns the own `Nullified` votes of `bucket` at or above the floor as one bitmap that
    /// starts at the lowest of them, or `None` if the bucket holds no such vote.
    fn bucket_bitmap(&self, bucket: u64, bits: &BitMap<1>) -> Option<NullifiedBitmap> {
        let base = bucket * SUMMARY_BITMAP_VIEWS + 1;
        let floor_view = self.highest_finalized.view().get();
        let first = bits
            .ones_iter()
            .find(|&offset| base + offset >= floor_view)?;
        let mut trimmed = BitMap::new();
        for bit in bits.iter().skip(first as usize) {
            trimmed.push(bit);
        }
        NullifiedBitmap::new(self.epoch, View::new(base + first), trimmed)
    }

    /// Yields this node's eligible votes for `view` in rotation order after the cursor.
    /// With `skip_recent`, it omits votes cast at `tick_seq` or later.
    fn view_value_stmts(
        &self,
        view: View,
        skip_recent: bool,
        tick_seq: u64,
        after: Option<RotationKey>,
    ) -> impl Iterator<Item = (RotationKey, Statement<D, F::WireSignature>)> {
        self.views.get(&view).into_iter().flat_map(move |vs| {
            let include = move |key, cast_tick| {
                (!skip_recent || cast_tick < tick_seq) && after.is_none_or(|cursor| key > cursor)
            };
            let notarized = vs.own.notarized.iter().filter_map(move |(id, (c, tick))| {
                let key = RotationKey::Value(Reverse(view), false, *id);
                (include(key, *tick) && !vs.certify_failed(&c.payload))
                    .then(|| (key, Statement::Notarized(c.clone())))
            });
            let finalize = vs
                .own
                .finalize
                .iter()
                .filter_map(move |(id, c, sig, tick)| {
                    let key = RotationKey::Value(Reverse(view), true, *id);
                    include(key, *tick).then(|| (key, Statement::Finalize(c.clone(), sig.clone())))
                });
            notarized.chain(finalize)
        })
    }

    /// Returns the first rotating statement after `after` in rotation order, or the first one
    /// when `after` is `None`, with its key.
    fn next_rotating(
        &mut self,
        rotation: &Rotation,
        after: Option<RotationKey>,
    ) -> Option<(RotationKey, Statement<D, F::WireSignature>)> {
        let mut upper = match after {
            None => Some(View::new(u64::MAX)),
            Some(RotationKey::Value(Reverse(view), ..)) => Some(view),
            Some(RotationKey::Bucket(_)) => None,
        };
        while let Some(view) =
            upper.and_then(|upper| self.own_value_views.range(..=upper).next_back().copied())
        {
            #[cfg(test)]
            {
                self.summary_scan_steps += 1;
            }
            if !rotation.in_prefix(view)
                && let Some(next) = self
                    .view_value_stmts(view, rotation.skip_recent, rotation.tick_seq, after)
                    .next()
            {
                return Some(next);
            }
            upper = view.previous();
        }
        let below = match after {
            Some(RotationKey::Bucket(Reverse(bucket))) => bucket,
            _ => rotation.newest_bucket,
        };
        // Only the lowest bucket can hold no view at or above the floor.
        let (&bucket, bits) = self.own_nullified_buckets.range(..below).next_back()?;
        let bitmap = self.bucket_bitmap(bucket, bits)?;
        Some((
            RotationKey::Bucket(Reverse(bucket)),
            Statement::NullifiedBitmap(bitmap),
        ))
    }

    fn build_summary_inner(&mut self, skip_recent: bool) -> Vec<Batch<D, F::WireSignature>> {
        if !self.started || self.voter.is_none() {
            return Vec::new();
        }
        if !skip_recent {
            self.fold_recent_own_nullified();
        }

        let tick_seq = self.tick_seq;
        let include = |cast_tick: u64| !skip_recent || cast_tick < tick_seq;
        let floor_view = self.highest_finalized.view();
        let cv = self.cv;
        let prev_cv = cv.previous().filter(|v| !v.is_zero() && *v >= floor_view);
        let w_star = self.summary_priority_view();
        let include_cv_all = self.cv_stuck;
        let newest = self.own_nullified_buckets.last_key_value();
        let newest_bucket = newest.map_or(0, |(&bucket, _)| bucket);

        // The fixed prefix holds at most 34 statements under the per-view bounds. Batch 0
        // reserves 61 places for it. Any excess continues in batch 1.
        // 1. Finalized(c*) for highest finalized candidate (when above genesis).
        // 2. Bitmap of the newest own Nullified bucket.
        // 3. Own Notarized and Finalize votes of w*.
        // 4. Own votes of cv if stuck (t_l or t_a passed, or restarted into cv).
        // 5. Own Notarized and Finalize votes of cv - 1.
        let mut fixed_priority: Vec<Statement<D, F::WireSignature>> = Vec::new();
        if !floor_view.is_zero() {
            fixed_priority.push(Statement::Finalized(self.highest_finalized.clone()));
        }
        if let Some(bm) = newest.and_then(|(&bucket, bits)| self.bucket_bitmap(bucket, bits)) {
            fixed_priority.push(Statement::NullifiedBitmap(bm));
        }
        let value_stmts = |view| {
            self.view_value_stmts(view, skip_recent, tick_seq, None)
                .map(|(_, stmt)| stmt)
        };
        if !w_star.is_zero() && w_star >= floor_view {
            fixed_priority.extend(value_stmts(w_star));
        }
        if include_cv_all && let Some(vs) = self.views.get(&cv) {
            let round = Round::new(self.epoch, cv);
            if let Some((_, c, t)) = &vs.own.notarize
                && include(*t)
            {
                fixed_priority.push(Statement::Notarize(c.clone()));
            }
            for (c, t) in vs.own.echo.values() {
                if include(*t) {
                    fixed_priority.push(Statement::Echo(c.clone()));
                }
            }
            for (c, t) in vs.own.notarized.values() {
                if !vs.certify_failed(&c.payload) && include(*t) {
                    fixed_priority.push(Statement::Notarized(c.clone()));
                }
            }
            if vs.own.nullify.is_some_and(include) {
                fixed_priority.push(Statement::Nullify(round));
            }
            if let Some((_, c, sig, t)) = &vs.own.finalize
                && include(*t)
            {
                fixed_priority.push(Statement::Finalize(c.clone(), sig.clone()));
            }
        }
        if let Some(prev) = prev_cv
            && prev != w_star
        {
            fixed_priority.extend(value_stmts(prev));
        }

        // Place the fixed prefix and find the free statement and bitmap slots of each batch. A
        // batch holds at most MAX_BATCH_SIZE statements and SUMMARY_BITMAPS_PER_BATCH bitmaps.
        // The fixed prefix leaves batch 0 at least one free slot beyond its bitmap slots, and a
        // longer fixed prefix continues in batch 1.
        let is_bitmap =
            |stmt: &Statement<D, F::WireSignature>| matches!(stmt, Statement::NullifiedBitmap(_));
        let free_bitmap_slots = |batch: &[Statement<D, F::WireSignature>]| {
            let bitmaps = batch.iter().filter(|stmt| is_bitmap(stmt)).count();
            SUMMARY_BITMAPS_PER_BATCH
                .saturating_sub(bitmaps)
                .min(MAX_BATCH_SIZE - batch.len())
        };
        let fixed_cap = MAX_BATCH_SIZE - 1 - SUMMARY_BITMAPS_PER_BATCH;
        let fixed_overflow = if fixed_priority.len() > fixed_cap {
            fixed_priority.split_off(fixed_cap)
        } else {
            Vec::new()
        };
        let mut batches: Vec<Vec<Statement<D, F::WireSignature>>> =
            vec![Vec::new(); MAX_SUMMARY_BATCHES_PER_TICK];
        batches[0] = fixed_priority;
        for stmt in fixed_overflow {
            let Some(batch) = batches[1..]
                .iter_mut()
                .find(|batch| batch.len() < MAX_BATCH_SIZE)
            else {
                break;
            };
            batch.push(stmt);
        }
        let item_cap: usize = batches
            .iter()
            .map(|batch| MAX_BATCH_SIZE - batch.len())
            .sum();
        let bitmap_cap: usize = batches.iter().map(|batch| free_bitmap_slots(batch)).sum();

        // Take statements in rotation order after summary_cursor until
        // the next statement exceeds the free slots of this emission or the rotation wraps to the
        // first statement of the window.
        let rotation = Rotation {
            w_star,
            cv,
            prev_cv,
            include_cv_all,
            skip_recent,
            tick_seq,
            newest_bucket,
        };
        let mut after = self.summary_cursor;
        let mut wrapped = false;
        let mut full_cycle = true;
        let mut window: Vec<(RotationKey, Statement<D, F::WireSignature>)> = Vec::new();
        let mut window_bitmaps = 0usize;
        loop {
            let Some((key, stmt)) = self.next_rotating(&rotation, after) else {
                if wrapped {
                    break;
                }
                wrapped = true;
                after = None;
                continue;
            };
            if window.first().is_some_and(|(first, _)| *first == key) {
                break;
            }
            let bitmap = usize::from(is_bitmap(&stmt));
            if window.len() == item_cap || window_bitmaps + bitmap > bitmap_cap {
                full_cycle = false;
                break;
            }
            window_bitmaps += bitmap;
            window.push((key, stmt));
            after = Some(key);
        }
        if !full_cycle && let Some((key, _)) = window.last() {
            self.summary_cursor = Some(*key);
        }

        // Batch 0 takes a run of the window that starts at the rotating statement owed to batch
        // 0, and the batch-0 cursor moves to the end of that run. The owed statement is the first
        // rotating statement after the cursor, so the run starts in whichever window holds that
        // statement. Outside a full cycle the run ends at the end of the window.
        let owed = self
            .next_rotating(&rotation, self.summary_b0_cursor)
            .or_else(|| self.next_rotating(&rotation, None))
            .map(|(key, _)| key);
        let run_start = owed.and_then(|owed| window.iter().position(|(key, _)| *key == owed));
        let mut run: Vec<usize> = Vec::new();
        if let Some(run_start) = run_start {
            // Leave batch 0 a free slot for every bitmap slot it has, so the bitmaps of the window
            // still fit after the run.
            let bitmap_slots = free_bitmap_slots(&batches[0]);
            let value_slots = MAX_BATCH_SIZE - batches[0].len() - bitmap_slots;
            let (mut values, mut bitmaps) = (0usize, 0usize);
            for offset in 0..window.len() {
                let mut i = run_start + offset;
                if i >= window.len() {
                    if !full_cycle {
                        break;
                    }
                    i -= window.len();
                }
                if is_bitmap(&window[i].1) {
                    if bitmaps == bitmap_slots {
                        break;
                    }
                    bitmaps += 1;
                } else {
                    if values == value_slots {
                        break;
                    }
                    values += 1;
                }
                run.push(i);
            }
        }
        if let Some(&last) = run.last() {
            self.summary_b0_cursor = Some(window[last].0);
        }

        // Batch 0 takes the run. Every other bitmap then takes the first batch with a free bitmap
        // slot, and every other statement takes the first batch with a free slot. The pull
        // admitted no more statements and bitmaps than these slots hold.
        let mut rest: Vec<Option<Statement<D, F::WireSignature>>> =
            window.into_iter().map(|(_, stmt)| Some(stmt)).collect();
        for i in run {
            batches[0].push(rest[i].take().expect("run indices are distinct"));
        }
        for slot in rest.iter_mut() {
            if slot.as_ref().is_some_and(is_bitmap) {
                let batch = batches
                    .iter_mut()
                    .find(|batch| free_bitmap_slots(batch) > 0)
                    .expect("pull admits no more bitmaps than bitmap slots");
                batch.push(slot.take().expect("slot holds a bitmap"));
            }
        }
        for stmt in rest.into_iter().flatten() {
            let batch = batches
                .iter_mut()
                .find(|batch| batch.len() < MAX_BATCH_SIZE)
                .expect("pull admits no more statements than slots");
            batch.push(stmt);
        }

        batches
            .into_iter()
            .filter(|batch| !batch.is_empty())
            .map(|batch| Batch::new(batch).expect("batch is non-empty"))
            .collect()
    }

    /// On a periodic tick (`t_s`), broadcasts up to `B` summary batches. Omits own
    /// votes cast since the previous periodic or timeout emission.
    /// Signed voters and members also advertise their floor and request at most one certificate.
    pub fn summary_tick(&mut self) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let batches = self.build_summary_inner(true);
        self.advance_tick_seq();
        let mut outputs: Vec<_> = batches.into_iter().map(Output::BroadcastBatch).collect();
        if !self.peers.is_empty() {
            let target = self.recovery_target();
            outputs.push(Output::BroadcastHave(self.highest_finalized.round, target));
        }
        outputs
    }

    /// Handles the application response to an [`Output::Propose`] request.
    ///
    /// Passing `None` indicates the application failed to build a proposal, which is a timeout
    /// trigger for `view` (R5). An answer on a parent that the floor has passed is one too.
    pub fn proposed(&mut self, view: View, payload: Option<D>) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let mut outputs = Vec::new();

        let Some((req_view, parent)) = self.pending_propose.as_ref() else {
            return outputs;
        };
        if *req_view != view || view != self.cv {
            return outputs;
        }
        let parent = parent.clone();
        self.pending_propose = None;

        if self
            .views
            .get(&view)
            .is_some_and(|vs| vs.own.notarize.is_some() || vs.own.nullify.is_some())
        {
            return outputs;
        }

        // An answer on a parent that the floor has passed counts as a decline (R5).
        // The engine asks the application only once per view.
        let parent_id = parent.id();
        let passed = self.floor_passed(parent.view(), parent_id);
        let Some(payload) = payload.filter(|_| !passed) else {
            self.trigger_timeout_nullify(view, &mut outputs);
            return outputs;
        };

        let round = Round::new(self.epoch, view);
        let candidate = Candidate::new(round, parent.view(), parent_id, payload);

        // Relay payload when the application returns it. Journal Notarize before sending.
        outputs.push(Output::Relay { round, payload });
        if let Some((v, id)) = self.cast_own_vote(Vote::Notarize(candidate), &mut outputs) {
            self.on_new_view_candidate(v, id, &mut outputs);
            if view <= self.highest_finalized.view() {
                return outputs;
            }
        }
        self.after_view_updated(view, &mut outputs);
        outputs
    }

    /// Handles the application response to an [`Output::Verify`] request.
    pub fn verified(&mut self, view: View, candidate_id: Id, ok: bool) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let mut outputs = Vec::new();

        let Some((req_view, req_id, candidate)) = self.pending_verify.as_ref() else {
            return outputs;
        };
        if *req_view != view || *req_id != candidate_id || view != self.cv {
            return outputs;
        }
        let candidate = candidate.clone();
        self.pending_verify = None;

        if self.views.get(&view).is_some_and(|vs| {
            vs.own.notarize.is_some()
                || vs.own.nullify.is_some()
                || vs
                    .own
                    .finalize
                    .as_ref()
                    .is_some_and(|(fid, _, _, _)| *fid != candidate_id)
        }) {
            return outputs;
        }

        if !ok {
            self.verified_rejected = Some((view, candidate_id));
            self.trigger_timeout_nullify(view, &mut outputs);
            return outputs;
        }

        if self.floor_passed(candidate.parent_view, candidate.parent_id) {
            self.trigger_timeout_nullify(view, &mut outputs);
            return outputs;
        }

        self.cast_own_vote(Vote::Notarize(candidate), &mut outputs);
        self.after_view_updated(view, &mut outputs);
        outputs
    }

    /// Handles the application response to an [`Output::Certify`] request.
    pub fn certified(&mut self, round: Round, payload: D, success: bool) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let mut outputs = Vec::new();

        if round.epoch() != self.epoch {
            return outputs;
        }
        let view = round.view();
        if view <= self.highest_finalized.view() || view.get() == u64::MAX {
            return outputs;
        }

        let vs = self.views.entry(view).or_default();
        if matches!(vs.certify.get(&payload), Some(CertifyStatus::Certified(_))) {
            return outputs;
        }

        self.record_certify(view, payload, success);
        outputs.push(Output::Record(Record::Certified {
            round,
            payload,
            success,
        }));

        if success {
            let vs = self
                .views
                .get_mut(&view)
                .expect("the certify answer is in its view");
            for cs in vs.candidates.values_mut() {
                if cs.candidate.payload == payload
                    && cs.is_notarized
                    && !cs.certification_reported
                    && let Some(signers) = cs.notarized_signers.clone()
                {
                    cs.certification_reported = true;
                    outputs.push(Output::Report(CertificateActivity::Certification(
                        Notarization {
                            proposal: cs.candidate.proposal(),
                            certificate: signers.into_certificate(),
                        },
                    )));
                }
            }
            self.after_view_updated(view, &mut outputs);
        } else if view == self.cv {
            // certify returning false is a timeout trigger in the current view.
            self.after_view_updated(view, &mut outputs);
        }

        outputs
    }

    /// Handles a `t_l` (leader) or `t_a` (certification) timeout firing in `view`.
    ///
    /// Runs R5 when applicable and immediately emits the node's summary.
    pub fn timeout(&mut self, view: View, reason: TimeoutReason) -> Vec<Output<P, D, F>> {
        if !self.started || view != self.cv {
            return Vec::new();
        }
        let mut outputs = Vec::new();

        let should_nullify = match reason {
            TimeoutReason::Certification => true,
            TimeoutReason::Leader => {
                // t_l fires R5 only if no proposal from the leader is held.
                !self
                    .views
                    .get(&view)
                    .is_some_and(|vs| vs.leader_proposal.is_some() || vs.own.notarize.is_some())
            }
        };

        self.cv_stuck = true;
        if should_nullify {
            self.trigger_timeout_nullify(view, &mut outputs);
        }
        for batch in self.build_summary_inner(false) {
            outputs.push(Output::BroadcastBatch(batch));
        }
        // Advance tick_seq because timeout emitted a summary. Votes cast before or during this
        // timeout stay eligible for the next periodic summary tick.
        self.advance_tick_seq();
        outputs
    }

    fn process_statement(
        &mut self,
        sender: Participant,
        stmt: Statement<D, F::WireSignature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        if self.verifier.participants().key(sender).is_none() {
            outputs.push(Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            });
            return;
        }
        if self.blocked.contains(&sender) {
            return;
        }
        // Wrong epoch is dropped silently, never a fault.
        if stmt.epoch() != self.epoch {
            return;
        }

        match stmt {
            Statement::Finalized(cand) => {
                self.process_finalized_statement(sender, cand, outputs);
            }
            Statement::NullifiedBitmap(bm) => {
                self.process_nullified_bitmap(sender, bm, outputs);
            }
            Statement::Notarize(c) => self.process_vote(sender, Vote::Notarize(c), outputs),
            Statement::Echo(c) => self.process_vote(sender, Vote::Echo(c), outputs),
            Statement::Notarized(c) => self.process_vote(sender, Vote::Notarized(c), outputs),
            Statement::Nullify(r) => self.process_vote(sender, Vote::Nullify(r), outputs),
            Statement::Nullified(r) => self.process_vote(sender, Vote::Nullified(r), outputs),
            Statement::Finalize(c, sig) => {
                self.process_vote(sender, Vote::Finalize(c, sig), outputs)
            }
        }
    }

    /// Counts the views of `bm` in ascending order. A view above `cv` counts only if it is one of
    /// the `K` highest views of the bitmap. Each view is tested against the current view when it
    /// is reached, because a lower view of the bitmap can enter a later view.
    fn process_nullified_bitmap(
        &mut self,
        sender: Participant,
        bm: NullifiedBitmap,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let len = bm.bits().count_ones();
        for (i, v) in (0..).zip(bm.views()) {
            if v <= self.cv || len - i <= FUTURE_VIEW_BUDGET as u64 {
                self.process_vote(sender, Vote::Nullified(Round::new(self.epoch, v)), outputs);
            }
        }
    }

    fn process_finalized_statement(
        &mut self,
        sender: Participant,
        cand: Candidate<D>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        // Reject structurally invalid, View::MAX, or already-covered finality statements.
        if cand.view().is_zero() || cand.view().get() == u64::MAX || cand.parent_view >= cand.view()
        {
            return;
        }
        let floor_view = self.highest_finalized.view();
        if cand.view() <= floor_view {
            return;
        }

        let id = cand.id();
        let key = (cand.view(), id);
        let evicted = {
            let map = self.sender_finalized.entry(sender).or_default();
            if map.contains_key(&key) {
                return;
            }
            let evicted = if map.len() >= FINALIZED_STATEMENTS_PER_SENDER {
                let min_key = *map.keys().next().expect("non-empty map");
                if key < min_key {
                    return;
                }
                map.remove(&min_key).map(|c| (min_key, c))
            } else {
                None
            };
            map.insert(key, cand.clone());
            evicted
        };

        // Evicting a sender's older Finalized statement removes only its direct index entry.
        // Existing CandidateState::statement_supporters bits stay set because an honest sender's
        // finalized chain only extends forward and monotonic support avoids walking descendants.
        if let Some((old_key, old_cand)) = evicted
            && let Some(entry) = self.finalized_stmt_index.get_mut(&old_key)
        {
            entry.direct_senders.remove(&sender);
            if entry.direct_senders.is_empty() {
                self.finalized_stmt_index.remove(&old_key);
                self.maybe_unregister_held_child(
                    old_key,
                    (old_cand.parent_view, old_cand.parent_id),
                );
            }
        }

        let newly_indexed = !self.finalized_stmt_index.contains_key(&key);
        self.finalized_stmt_index
            .entry(key)
            .or_insert_with(|| FinalizedStmtEntry {
                candidate: cand.clone(),
                direct_senders: BTreeSet::new(),
                supporters: BTreeSet::new(),
            })
            .direct_senders
            .insert(sender);
        if newly_indexed {
            self.register_held_child(id, &cand);
        }

        // Propagate sender, plus any supporters from a peer views entry or held children.
        let mut to_propagate = BTreeSet::new();
        to_propagate.insert(sender);
        if newly_indexed {
            self.collect_supporters_for(key, &mut to_propagate);
        }

        let mut best = None;
        let mut dirty_views = BTreeSet::new();
        for s in to_propagate {
            self.propagate_statement_support(s, cand.view(), id, &mut best, &mut dirty_views);
        }
        self.settle_statement_propagation(best, dirty_views, outputs);
    }

    fn is_tuple_held(&self, key: (View, Id)) -> bool {
        self.views
            .get(&key.0)
            .is_some_and(|vs| vs.candidates.contains_key(&key.1))
            || self.finalized_stmt_index.contains_key(&key)
    }

    fn register_held_child(&mut self, id: Id, cand: &Candidate<D>) {
        let floor_view = self.highest_finalized.view();
        let cv = cand.view();
        let pv = cand.parent_view;
        if cv > floor_view && pv > floor_view && pv < cv {
            self.held_children
                .entry((pv, cand.parent_id))
                .or_default()
                .insert((cv, id));
        }
    }

    fn maybe_unregister_held_child(&mut self, child_key: (View, Id), parent_key: (View, Id)) {
        if self.is_tuple_held(child_key) {
            return;
        }
        if let Some(children) = self.held_children.get_mut(&parent_key) {
            children.remove(&child_key);
            if children.is_empty() {
                self.held_children.remove(&parent_key);
            }
        }
    }

    /// Compacts a view strictly below `cv` and drops parent-index edges for removed tuples.
    fn compact_view_below_cv(&mut self, view: View) {
        let removed = self
            .views
            .get_mut(&view)
            .expect("compacted views are held")
            .compact_below_cv();
        for (child_key, parent_key) in removed {
            self.maybe_unregister_held_child(child_key, parent_key);
        }
    }

    /// Collects statement supporters already held for `key` from its other representation
    /// (`views` or `finalized_stmt_index`) and from every currently held child pointing to `key`.
    fn collect_supporters_for(&self, key: (View, Id), out: &mut BTreeSet<Participant>) {
        if let Some(cs) = self
            .views
            .get(&key.0)
            .and_then(|vs| vs.candidates.get(&key.1))
        {
            out.extend(cs.statement_supporters.iter().copied());
        }
        if let Some(entry) = self.finalized_stmt_index.get(&key) {
            out.extend(entry.direct_senders.iter().copied());
            out.extend(entry.supporters.iter().copied());
        }
        if let Some(children) = self.held_children.get(&key) {
            for &child_key in children {
                if let Some(cs) = self
                    .views
                    .get(&child_key.0)
                    .and_then(|vs| vs.candidates.get(&child_key.1))
                {
                    out.extend(cs.statement_supporters.iter().copied());
                }
                if let Some(child_entry) = self.finalized_stmt_index.get(&child_key) {
                    out.extend(child_entry.direct_senders.iter().copied());
                    out.extend(child_entry.supporters.iter().copied());
                }
            }
        }
    }

    /// Propagates `sender`'s finality support down held parent links starting at
    /// `(start_v, start_id)`, stopping when `sender` is already recorded on every held copy.
    ///
    /// Queues in `dirty_views` each walked view where adding `sender` to `N` made `|N| >= W` while
    /// own `Notarized` is owed, or made `|N| >= Q` while `notarized` is unset. Pure mode tracks in
    /// `best` the highest walked candidate that meets finality (`|F| >= W` or `|FV| >= Q`).
    fn propagate_statement_support(
        &mut self,
        sender: Participant,
        start_v: View,
        start_id: Id,
        best: &mut Option<(View, Id)>,
        dirty_views: &mut BTreeSet<View>,
    ) {
        let floor_view = self.highest_finalized.view();
        let can_vote = self.voter.is_some();
        let mut cur_v = start_v;
        let mut cur_id = start_id;
        while cur_v > floor_view {
            #[cfg(test)]
            {
                self.statement_walk_steps += 1;
            }
            let key = (cur_v, cur_id);
            let mut parent: Option<(View, Id)> = None;
            let mut inserted = false;
            let mut is_final = false;

            if let Some(vs) = self.views.get_mut(&cur_v)
                && let Some(cs) = vs.candidates.get_mut(&cur_id)
            {
                let was_in_n = cs.notarized_votes.contains(&sender)
                    || cs.finalize.contains_key(&sender)
                    || cs.statement_supporters.contains(&sender);
                let owe_notarized = can_vote && !vs.own.notarized.contains_key(&cur_id);
                if cs.statement_supporters.insert(sender) {
                    inserted = true;
                }
                if !F::TRANSFER.finalizations()
                    && (cs.statement_supporters.len() >= self.weak_quorum
                        || cs.fv_count() >= self.quorum)
                {
                    is_final = true;
                }
                if !was_in_n {
                    let n_after = cs.n_count();
                    if (owe_notarized && n_after >= self.weak_quorum)
                        || (!cs.is_notarized && n_after >= self.quorum)
                    {
                        dirty_views.insert(cur_v);
                    }
                }
                parent = Some((cs.candidate.parent_view, cs.candidate.parent_id));
            }
            if let Some(entry) = self.finalized_stmt_index.get_mut(&key) {
                if entry.supporters.insert(sender) {
                    inserted = true;
                }
                if !F::TRANSFER.finalizations() && entry.supporters.len() >= self.weak_quorum {
                    is_final = true;
                }
                parent = Some((entry.candidate.parent_view, entry.candidate.parent_id));
            }

            let Some((parent_v, parent_id)) = parent else {
                break;
            };
            if !inserted {
                break;
            }
            if is_final && best.is_none_or(|(bv, _)| cur_v > bv) {
                *best = Some(key);
            }
            if parent_v <= floor_view || parent_v >= cur_v {
                break;
            }
            cur_v = parent_v;
            cur_id = parent_id;
        }
    }

    /// Pulls statement supporters from held children (and any statement-index entry) when a
    /// candidate tuple arrives or returns to `self.views`.
    fn on_new_view_candidate(&mut self, view: View, id: Id, outputs: &mut Vec<Output<P, D, F>>) {
        let key = (view, id);
        let mut senders = BTreeSet::new();
        self.collect_supporters_for(key, &mut senders);
        if senders.is_empty() {
            return;
        }
        let mut best = None;
        let mut dirty_views = BTreeSet::new();
        for s in senders {
            self.propagate_statement_support(s, view, id, &mut best, &mut dirty_views);
        }
        self.settle_statement_propagation(best, dirty_views, outputs);
    }

    /// Settles statement propagation in three steps.
    ///
    /// ```text
    /// 1. Adopt highest finalized candidate above floor (prunes below)
    /// 2. Run view fixpoints for remaining dirty views above the new floor, highest first
    /// 3. If step 1 or 2 acted, advance views and re-evaluate R1/R2 in cv
    /// ```
    fn settle_statement_propagation(
        &mut self,
        best: Option<(View, Id)>,
        dirty_views: BTreeSet<View>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let adopted = self.adopt_best_statement_finality(best, outputs);
        let mut ran_fixpoint = false;
        for v in dirty_views.into_iter().rev() {
            if v <= self.highest_finalized.view() {
                break;
            }
            self.evaluate_view_fixpoint(v, outputs);
            ran_fixpoint = true;
        }
        if adopted || ran_fixpoint {
            let _ = self.advance_views_and_settle(outputs);
            // A new floor or a newly latched parent can enable R1 and R2
            // even when cv did not advance.
            self.evaluate_current_view(outputs);
        }
    }

    fn adopt_best_statement_finality(
        &mut self,
        best: Option<(View, Id)>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) -> bool {
        let Some((view, id)) = best else {
            return false;
        };
        if view <= self.highest_finalized.view() {
            return false;
        }
        let mut cand: Option<Candidate<D>> = None;
        let mut stmt_supporters = BTreeSet::new();
        let mut fv_senders = BTreeSet::new();
        if let Some(cs) = self.views.get(&view).and_then(|vs| vs.candidates.get(&id)) {
            cand = Some(cs.candidate.clone());
            stmt_supporters.extend(cs.statement_supporters.iter().copied());
            fv_senders.extend(cs.fv_senders());
        }
        if let Some(entry) = self.finalized_stmt_index.get(&(view, id)) {
            if cand.is_none() {
                cand = Some(entry.candidate.clone());
            }
            stmt_supporters.extend(entry.supporters.iter().copied());
            fv_senders.extend(entry.supporters.iter().copied());
        }
        if let Some(cand) = cand
            && (stmt_supporters.len() >= self.weak_quorum || fv_senders.len() >= self.quorum)
        {
            self.adopt_statement_finality(cand, fv_senders, outputs);
            return true;
        }
        false
    }

    /// R8 via `|F(c)| >= W` or `|FV(c)| >= Q` during statement propagation
    /// decides `candidate` with the `FV` sender bitmap directly, without latching
    /// `Record::Notarized`.
    fn adopt_statement_finality(
        &mut self,
        candidate: Candidate<D>,
        supporters: BTreeSet<Participant>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let view = candidate.view();
        if view <= self.highest_finalized.view() {
            return;
        }
        let signers = Certificate::<F::Certificate>::new(self.n as u32, supporters)
            .expect("non-empty set of distinct in-range supporters");
        let id = candidate.id();
        if let Some(vs) = self.views.get_mut(&view) {
            let cs = vs
                .candidates
                .entry(id)
                .or_insert_with(|| CandidateState::new(candidate.clone()));
            cs.is_finalized = true;
        }
        self.decide(candidate, signers, outputs);
    }

    /// R8: journals `Finalized(candidate)` with `signers` and reports it. A voter also broadcasts
    /// the decision as `Finalized(candidate)` once. Then `highest_finalized` moves to
    /// `candidate` and views strictly below it are pruned. Receivers can count the statement
    /// in `N` and, in pure mode, in `FV` before the next summary.
    fn decide(
        &mut self,
        candidate: Candidate<D>,
        signers: Certificate<F::Certificate>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let view = candidate.view();
        debug_assert!(
            !F::TRANSFER.finalizations() || signers.is_finalization(),
            "a signed floor moves only by a certificate"
        );
        outputs.push(Output::Record(Record::Finalized {
            candidate: candidate.clone(),
            signers: signers.clone(),
        }));
        if F::TRANSFER.finalizations() {
            self.floor_cert = Some(signers.clone());
        }
        outputs.push(Output::Report(CertificateActivity::Finalization(
            Finalization {
                proposal: candidate.proposal(),
                certificate: signers,
            },
        )));
        if self.voter.is_some() {
            outputs.push(Output::BroadcastFinalized(candidate.clone()));
        }
        self.highest_finalized = candidate;
        self.prune_below(view);
        outputs.push(Output::Pruned(view));
    }

    /// Emits [`Output::Block`] for `sender`.
    /// Under the signed-finalize variant, a committee member also enters the blocked set and each
    /// of its pending `Finalize` signatures, in every view, becomes invalid.
    fn block(
        &mut self,
        sender: Participant,
        reason: BlockReason,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        outputs.push(Output::Block { sender, reason });
        if !F::TRANSFER.finalizations()
            || self.verifier.participants().key(sender).is_none()
            || !self.blocked.insert(sender)
        {
            return;
        }
        for vs in self.views.values_mut() {
            if let Some(id) = vs.senders.get(&sender).and_then(|sv| sv.finalize)
                && let Some(cs) = vs.candidates.get_mut(&id)
                && let Some((_, state)) = cs.finalize.get_mut(&sender)
                && *state == SignatureState::Pending
            {
                *state = SignatureState::Invalid;
            }
        }
    }

    /// Only signed peer votes need verification.
    const fn peer_signature_state() -> SignatureState {
        if F::TRANSFER.finalizations() {
            SignatureState::Pending
        } else {
            SignatureState::Verified
        }
    }

    /// R8 under the pure variant: returns a candidate in `view` that is not finalized and has
    /// `|FV(c)| >= Q`, with the receipt of its `FV` senders.
    fn vote_quorum(&self, view: View) -> Option<(Candidate<D>, Certificate<F::Certificate>)> {
        let vs = self.views.get(&view).expect("view exists");
        vs.candidates.values().find_map(|cs| {
            (!cs.is_finalized && cs.fv_count() >= self.quorum).then(|| {
                let signers = self
                    .verifier
                    .receipt(cs.fv_senders())
                    .expect("quorum of distinct in-range senders");
                (cs.candidate.clone(), signers)
            })
        })
    }

    fn process_vote(
        &mut self,
        sender: Participant,
        vote: Vote<D, F::WireSignature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let view = vote.view();
        // Drop incoming peer votes at View::MAX or at or below highest_finalized (including view 0).
        if view <= self.highest_finalized.view() || view.get() == u64::MAX {
            return;
        }

        // Below cv, count only N(c), Nullified, Finalize, and Finalized.
        // Drop Notarize, Echo, and Nullify.
        if view < self.cv {
            match &vote {
                Vote::Notarize(_) | Vote::Echo(_) | Vote::Nullify(_) => return,
                Vote::Notarized(_) | Vote::Nullified(_) | Vote::Finalize(..) => {}
            }
        }

        // Above cv, enforce per-sender future-view budget K for peer votes.
        if view > self.cv && Some(sender) != self.voter && !self.admit_future_view(sender, view) {
            return;
        }

        let (inserted, new_tuple) = match self.insert_peer_vote(sender, vote) {
            Ok(result) => result,
            Err(reason) => {
                self.block(sender, reason, outputs);
                return;
            }
        };
        if !inserted {
            return;
        }

        // A newly seen tuple can link held Finalized statements to a common ancestor.
        if let Some(id) = new_tuple {
            self.on_new_view_candidate(view, id, outputs);
            if view <= self.highest_finalized.view() {
                return;
            }
        }

        self.after_view_updated(view, outputs);
    }

    /// Admits `view > self.cv` into `sender`'s bounded future-view budget `K`.
    fn admit_future_view(&mut self, sender: Participant, view: View) -> bool {
        let entry = self.future_views.entry(sender).or_default();
        if entry.contains(&view) {
            return true;
        }
        if entry.len() < FUTURE_VIEW_BUDGET {
            entry.insert(view);
            return true;
        }
        let min_view = *entry.first().expect("budget is non-empty");
        if view < min_view {
            return false;
        }
        entry.remove(&min_view);
        entry.insert(view);
        self.evict_sender_from_future_view(sender, min_view);
        true
    }

    /// Removes all volatile votes cast by `sender` in an evicted future view `view > self.cv`.
    fn evict_sender_from_future_view(&mut self, sender: Participant, view: View) {
        let leader = self.leader(view);
        let mut remove_view = false;
        let mut removed = Vec::new();
        if let Some(vs) = self.views.get_mut(&view) {
            vs.senders.remove(&sender);
            vs.nullify.remove(&sender);
            vs.nullified_votes.remove(&sender);
            if sender == leader {
                vs.leader_proposal = None;
                vs.leader_static_failed = false;
            }
            vs.candidates.retain(|&id, cs| {
                cs.remove_sender(sender);
                if cs.is_empty_volatile() {
                    removed.push((
                        (view, id),
                        (cs.candidate.parent_view, cs.candidate.parent_id),
                    ));
                    false
                } else {
                    true
                }
            });
            remove_view = !vs.has_durable_or_own()
                && vs.senders.is_empty()
                && vs.nullify.is_empty()
                && vs.nullified_votes.is_empty();
        }
        if remove_view {
            self.views.remove(&view);
        }
        for (child_key, parent_key) in removed {
            self.maybe_unregister_held_child(child_key, parent_key);
        }
    }

    /// Validates per-sender rules and inserts a peer vote into its view.
    ///
    /// Returns whether it inserted the vote and the id of a candidate tuple that the vote
    /// registered, or the fault that blocks `sender`. Excess `Echo` (> 3) and `Notarized` (> 8)
    /// candidates per sender per view are dropped silently without blocking.
    fn insert_peer_vote(
        &mut self,
        sender: Participant,
        vote: Vote<D, F::WireSignature>,
    ) -> Result<(bool, Option<Id>), BlockReason> {
        let view = vote.view();
        let leader = self.leader(view);
        let vs = self.views.entry(view).or_default();

        match vote {
            Vote::Notarize(c) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if let Some(prev) = sv.notarize {
                    if prev == id {
                        return Ok((false, None));
                    }
                    return Err(BlockReason::ConflictingNotarize);
                }
                sv.notarize = Some(id);
                if sender == leader && vs.leader_proposal.is_none() {
                    vs.leader_proposal = Some((id, c.clone()));
                }
                let (cs, new_tuple) = self.candidate_state(id, &c);
                cs.notarize.insert(sender);
                Ok((true, new_tuple.then_some(id)))
            }
            Vote::Echo(ref c) | Vote::Notarized(ref c) => {
                let echo = matches!(vote, Vote::Echo(_));
                let sv = vs.senders.entry(sender).or_default();
                let (count, cap) = if echo {
                    (&mut sv.echo, MAX_ECHO_PER_SENDER)
                } else {
                    (&mut sv.notarized, MAX_NOTARIZED_PER_SENDER)
                };
                if *count >= cap {
                    return Ok((false, None));
                }

                let id = c.id();
                let (cs, new_tuple) = match vs.candidates.entry(id) {
                    Entry::Occupied(e) => (e.into_mut(), false),
                    Entry::Vacant(e) => (e.insert(CandidateState::new(c.clone())), true),
                };
                let voters = if echo {
                    &mut cs.echo
                } else {
                    &mut cs.notarized_votes
                };
                if !voters.insert(sender) {
                    return Ok((false, None));
                }
                *count += 1;
                if new_tuple {
                    self.register_held_child(id, c);
                }
                Ok((true, new_tuple.then_some(id)))
            }
            Vote::Nullify(_) => {
                if vs
                    .senders
                    .get(&sender)
                    .is_some_and(|sv| sv.finalize.is_some())
                {
                    return Err(BlockReason::NullifyFinalize);
                }
                Ok((vs.nullify.insert(sender), None))
            }
            // A latched view needs no more Nullified votes.
            Vote::Nullified(_) => Ok((!vs.is_nullified && vs.nullified_votes.insert(sender), None)),
            Vote::Finalize(c, sig) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if let Some(prev) = sv.finalize {
                    if prev == id {
                        return Ok((false, None));
                    }
                    return Err(BlockReason::ConflictingFinalize);
                }
                if vs.nullify.contains(&sender) {
                    return Err(BlockReason::NullifyFinalize);
                }
                sv.finalize = Some(id);
                let (cs, new_tuple) = self.candidate_state(id, &c);
                cs.finalize
                    .insert(sender, (sig.detached(), Self::peer_signature_state()));
                Ok((true, new_tuple.then_some(id)))
            }
        }
    }

    /// Journals an own `Echo(c)` together with its triggering `Notarize(c)` senders,
    /// broadcasts it, and counts it locally.
    fn cast_own_echo(
        &mut self,
        candidate: Candidate<D>,
        triggers: Certificate,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let view = candidate.view();
        debug_assert!(
            self.views
                .get(&view)
                .is_none_or(|vs| !vs.own.echo.contains_key(&candidate.id()))
        );
        outputs.push(Output::Record(Record::Echo {
            candidate: candidate.clone(),
            triggers,
        }));
        outputs.push(Output::Broadcast(Vote::Echo(candidate.clone())));
        self.insert_own_vote(Vote::Echo(candidate), self.tick_seq);
        // The trigger sets of own Echo votes in one view are disjoint, and each holds at least W
        // peers, so they stay within the per-sender bound.
        debug_assert!(self.views[&view].own.echo.len() <= MAX_ECHO_PER_SENDER);
    }

    /// Journals, broadcasts, and locally counts an own vote (all kinds except `Echo`).
    /// Returns `Some((view, id))` if this vote inserted a new candidate tuple into `self.views`.
    fn cast_own_vote(
        &mut self,
        vote: Vote<D, F::WireSignature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) -> Option<(View, Id)> {
        debug_assert!(
            self.views.get(&vote.view()).is_none_or(|vs| {
                let own = &vs.own;
                match &vote {
                    Vote::Notarize(_) => own.notarize.is_none() && own.nullify.is_none(),
                    Vote::Echo(_) => false,
                    Vote::Notarized(c) => !own.notarized.contains_key(&c.id()),
                    Vote::Nullify(_) => own.nullify.is_none() && own.finalize.is_none(),
                    Vote::Nullified(_) => !own.nullified,
                    Vote::Finalize(..) => {
                        own.finalize.is_none() && own.nullify.is_none() && !own.nullified
                    }
                }
            }) && !matches!(vote, Vote::Echo(_)),
            "an own vote is cast once, against no conflicting own vote, and Echo uses cast_own_echo"
        );
        outputs.push(Output::Record(Record::Vote(vote.clone())));
        outputs.push(Output::Broadcast(vote.clone()));
        self.insert_own_vote(vote, self.tick_seq)
    }

    /// Inserts an own vote cast at `tick` (0 for a replayed vote) into its view and counts it as
    /// received from this node. An exact duplicate keeps the tick of the first vote and changes
    /// nothing. Returns the view and id of the candidate of the vote when the vote registered its
    /// candidate tuple.
    fn insert_own_vote(
        &mut self,
        vote: Vote<D, F::WireSignature>,
        tick: u64,
    ) -> Option<(View, Id)> {
        let me = self.voter.expect("only a voter holds own votes");
        let view = vote.view();
        let leader = self.leader(view);
        let vs = self.views.entry(view).or_default();
        match vote {
            Vote::Notarize(c) => {
                if vs.own.notarize.is_some() {
                    return None;
                }
                let id = c.id();
                vs.own.notarize = Some((id, c.clone(), tick));
                vs.senders.entry(me).or_default().notarize = Some(id);
                if me == leader && vs.leader_proposal.is_none() {
                    vs.leader_proposal = Some((id, c.clone()));
                }
                let (cs, new) = self.candidate_state(id, &c);
                cs.notarize.insert(me);
                new.then_some((view, id))
            }
            Vote::Echo(c) => {
                let id = c.id();
                if vs.own.echo.contains_key(&id) {
                    return None;
                }
                vs.own.echo.insert(id, (c.clone(), tick));
                vs.senders.entry(me).or_default().echo += 1;
                let (cs, new) = self.candidate_state(id, &c);
                cs.echo.insert(me);
                new.then_some((view, id))
            }
            Vote::Notarized(c) => {
                let id = c.id();
                if vs.own.notarized.contains_key(&id) {
                    return None;
                }
                vs.own.notarized.insert(id, (c.clone(), tick));
                vs.senders.entry(me).or_default().notarized += 1;
                let (cs, new) = self.candidate_state(id, &c);
                cs.notarized_votes.insert(me);
                self.refresh_own_value_view(view);
                new.then_some((view, id))
            }
            Vote::Nullify(_) => {
                if vs.own.nullify.is_some() {
                    return None;
                }
                vs.own.nullify = Some(tick);
                vs.nullify.insert(me);
                None
            }
            Vote::Nullified(_) => {
                if vs.own.nullified {
                    return None;
                }
                vs.own.nullified = true;
                vs.nullified_votes.insert(me);
                self.record_own_nullified(view);
                None
            }
            Vote::Finalize(c, sig) => {
                if vs.own.finalize.is_some() {
                    return None;
                }
                let id = c.id();
                vs.own.finalize = Some((id, c.clone(), sig.clone(), tick));
                vs.senders.entry(me).or_default().finalize = Some(id);
                let (cs, new) = self.candidate_state(id, &c);
                cs.finalize.insert(me, (sig, SignatureState::Verified));
                self.refresh_own_value_view(view);
                new.then_some((view, id))
            }
        }
    }

    /// Returns the state of `candidate`, whose id is `id`, in its view and whether this call
    /// registered it. A new candidate tuple also gets its parent edge.
    fn candidate_state(
        &mut self,
        id: Id,
        candidate: &Candidate<D>,
    ) -> (&mut CandidateState<D, F>, bool) {
        let view = candidate.view();
        let vs = self.views.entry(view).or_default();
        let new = !vs.candidates.contains_key(&id);
        if new {
            vs.candidates
                .insert(id, CandidateState::new(candidate.clone()));
            self.register_held_child(id, candidate);
        }
        let cs = self
            .views
            .get_mut(&view)
            .and_then(|vs| vs.candidates.get_mut(&id))
            .expect("the candidate is registered");
        (cs, new)
    }

    /// Latches `notarized(candidate)`, whose id is `id`, with its signers and marks the view in
    /// `eligible_parent_views` when the payload is certified. Returns whether it is certified.
    fn latch_notarized(&mut self, id: Id, candidate: &Candidate<D>, signers: Certificate) -> bool {
        let view = candidate.view();
        let cs = self.candidate_state(id, candidate).0;
        cs.is_notarized = true;
        cs.notarized_signers.get_or_insert(signers);
        let certified = self.views[&view].certified(&candidate.payload);
        if certified {
            self.mark_eligible_parent(view);
        }
        certified
    }

    /// Latches `nullified(view)`, drops the `Nullified` votes of the view, and adds the view to
    /// `nullified_runs`. A voter casts its own `Nullified` vote before the latch, so R6 reads
    /// the votes no more.
    fn latch_nullified(&mut self, view: View) {
        let vs = self.views.entry(view).or_default();
        vs.is_nullified = true;
        vs.nullified_votes.clear();
        self.mark_nullified_run(view);
    }

    /// Records the `certify` answer for `payload` in `view`. A success marks the view in
    /// `eligible_parent_views` when a notarized candidate carries the payload. A failure updates
    /// the own value views.
    fn record_certify(&mut self, view: View, payload: D, success: bool) {
        let vs = self.views.entry(view).or_default();
        vs.certify
            .insert(payload, CertifyStatus::Certified(success));
        if !success {
            self.refresh_own_value_view(view);
        } else if vs
            .candidates
            .values()
            .any(|cs| cs.is_notarized && cs.candidate.payload == payload)
        {
            self.mark_eligible_parent(view);
        }
    }

    /// Returns whether the floor has passed the parent at `parent_view` with id `parent_id`. The
    /// parent lies below the floor view, or at the floor view with another id.
    fn floor_passed(&self, parent_view: View, parent_id: Id) -> bool {
        let floor_view = self.highest_finalized.view();
        parent_view < floor_view
            || (parent_view == floor_view && parent_id != self.highest_finalized.id())
    }

    /// Registers a replayed finalized candidate and moves the floor to it when it is higher.
    fn restore_finalized(&mut self, candidate: Candidate<D>) {
        let view = candidate.view();
        self.candidate_state(candidate.id(), &candidate)
            .0
            .is_finalized = true;
        if view > self.highest_finalized.view() {
            self.highest_finalized = candidate;
            self.prune_below(view);
        }
    }

    /// R5 NULLIFY: runs in `view == self.cv` on a local trigger such as a timer, a dropped
    /// proposal, a failed verification, or a failed R2 static check. It casts nothing in the
    /// terminal view `u64::MAX`, where a timeout still marks the view stuck and sends a summary.
    /// The other R5 trigger, `certify = false` in `cv`, cannot occur there because `certified`
    /// drops view `u64::MAX`.
    fn trigger_timeout_nullify(&mut self, view: View, outputs: &mut Vec<Output<P, D, F>>) {
        if view != self.cv || view.get() == u64::MAX || self.voter.is_none() {
            return;
        }
        let can_nullify = self
            .views
            .get(&view)
            .is_none_or(|vs| vs.own.nullify.is_none() && vs.own.finalize.is_none());
        if !can_nullify {
            return;
        }
        self.cast_own_vote(Vote::Nullify(Round::new(self.epoch, view)), outputs);
        self.after_view_updated(view, outputs);
    }

    /// Evaluates view-level rules, advances `cv` (settling any buffered future votes in the
    /// newly entered view), and re-checks R1/R2.
    fn after_view_updated(&mut self, view: View, outputs: &mut Vec<Output<P, D, F>>) {
        self.evaluate_view_fixpoint(view, outputs);
        let entered_new = self.advance_views_and_settle(outputs);
        if entered_new || view <= self.cv {
            self.evaluate_current_view(outputs);
        }
    }

    /// Advances `cv` via R0 and evaluates buffered current-view rules on each newly entered view.
    fn advance_views_and_settle(&mut self, outputs: &mut Vec<Output<P, D, F>>) -> bool {
        let mut entered_any = false;
        while self.maybe_advance_view(outputs) {
            entered_any = true;
            let new_cv = self.cv;
            self.evaluate_view_fixpoint(new_cv, outputs);
        }
        entered_any
    }

    /// Iterates R3, R4, R6, R7, quorum facts (notarized/nullified/finalized), and CERTIFY on
    /// `view` until no further local transition fires.
    fn evaluate_view_fixpoint(&mut self, view: View, outputs: &mut Vec<Output<P, D, F>>) {
        let round = Round::new(self.epoch, view);
        loop {
            if view <= self.highest_finalized.view() {
                break;
            }
            let Some(vs) = self.views.get(&view) else {
                break;
            };
            let is_cv = view == self.cv;

            // Step 1: collect own votes triggered by R3, R4, R6.
            let mut new_echoes: Vec<(Candidate<D>, Certificate)> = Vec::new();
            let mut new_votes: Vec<Vote<D, F::WireSignature>> = Vec::new();
            if self.voter.is_some() {
                // R3 ECHO [current view only]: |Notarize(c)| >= W.
                if is_cv {
                    for (id, cs) in &vs.candidates {
                        let lock_allows = vs
                            .own
                            .finalize
                            .as_ref()
                            .is_none_or(|(fid, _, _, _)| fid == id);
                        let not_own_notarize =
                            vs.own.notarize.as_ref().is_none_or(|(nid, _, _)| nid != id);
                        if cs.notarize.len() >= self.weak_quorum
                            && !vs.own.echo.contains_key(id)
                            && not_own_notarize
                            && lock_allows
                        {
                            let triggers =
                                Certificate::new(self.n as u32, cs.notarize.iter().copied())
                                    .expect("weak quorum of distinct in-range senders");
                            new_echoes.push((cs.candidate.clone(), triggers));
                        }
                    }
                }

                // R4 NOTARIZED: Q2(c) [current view only], or |N(c)| >= W [any tracked view].
                for (id, cs) in &vs.candidates {
                    if !vs.own.notarized.contains_key(id)
                        && ((is_cv && cs.q2(self.quorum)) || cs.n_count() >= self.weak_quorum)
                    {
                        new_votes.push(Vote::Notarized(cs.candidate.clone()));
                    }
                }

                // R5 NULLIFY [current view only]: certify=false known before or on entry is a
                // local timeout trigger when unlocked.
                if is_cv
                    && vs.has_certify_failed()
                    && vs.own.nullify.is_none()
                    && vs.own.finalize.is_none()
                {
                    new_votes.push(Vote::Nullify(round));
                }

                // R6 NULLIFIED: |Nullify(v)| >= Q [current view only], or |Nullified(v)| >= W
                // [any tracked view]. No lock check.
                if !vs.own.nullified
                    && ((is_cv && vs.nullify.len() >= self.quorum)
                        || vs.nullified_votes.len() >= self.weak_quorum)
                {
                    new_votes.push(Vote::Nullified(round));
                }
            }

            if !new_echoes.is_empty() || !new_votes.is_empty() {
                for (cand, triggers) in new_echoes {
                    self.cast_own_echo(cand, triggers, outputs);
                }
                for vote in new_votes {
                    self.cast_own_vote(vote, outputs);
                }
                continue;
            }

            // R7 FINALIZE [any tracked view at or below cv].
            // Trigger: (Q1(c) OR notarized(c)) AND certified(c), with my_notarize in {none, c}.
            if self.voter.is_some() && view <= self.cv {
                let vs = self.views.get(&view).expect("view exists");
                let finalize_candidate =
                    if vs.own.finalize.is_none() && vs.own.nullify.is_none() && !vs.own.nullified {
                        vs.candidates.iter().find_map(|(id, cs)| {
                            let triggered = (cs.q1(self.quorum) || cs.is_notarized)
                                && vs.certified(&cs.candidate.payload);
                            let notarize_allows =
                                vs.own.notarize.as_ref().is_none_or(|(nid, _, _)| nid == id);
                            let echo_clean = vs.own.echo.keys().all(|eid| eid == id);
                            let notarized_clean = vs.own.notarized.keys().all(|nid| nid == id);
                            (triggered && notarize_allows && echo_clean && notarized_clean)
                                .then(|| cs.candidate.clone())
                        })
                    } else {
                        None
                    };
                if let Some(c) = finalize_candidate {
                    let sig = self
                        .verifier
                        .finalizer()
                        .sign(&c.id())
                        .expect("a signer signs its own Finalize");
                    self.cast_own_vote(Vote::Finalize(c, sig), outputs);
                    continue;
                }
            }

            // Step 2: check monotone quorum facts (notarized, nullified, finalized).
            let mut progress = false;

            // notarized(c) := |N(c)| >= Q.
            let newly_notarized: Vec<(Id, Candidate<D>, Certificate)> = {
                let vs = self.views.get(&view).expect("view exists");
                vs.candidates
                    .iter()
                    .filter(|(_, cs)| !cs.is_notarized && cs.n_count() >= self.quorum)
                    .map(|(&id, cs)| {
                        let signers = self
                            .verifier
                            .receipt_never(cs.n_senders())
                            .expect("quorum of distinct in-range senders");
                        (id, cs.candidate.clone(), signers)
                    })
                    .collect()
            };
            for (id, candidate, signers) in newly_notarized {
                let certified = self.latch_notarized(id, &candidate, signers.clone());
                outputs.push(Output::Record(Record::Notarized {
                    candidate: candidate.clone(),
                    signers: signers.clone(),
                }));
                outputs.push(Output::Report(CertificateActivity::Notarization(
                    Notarization {
                        proposal: candidate.proposal(),
                        certificate: signers.clone().into_certificate(),
                    },
                )));
                let cs = self.candidate_state(id, &candidate).0;
                if certified && !cs.certification_reported {
                    cs.certification_reported = true;
                    outputs.push(Output::Report(CertificateActivity::Certification(
                        Notarization {
                            proposal: candidate.proposal(),
                            certificate: signers.into_certificate(),
                        },
                    )));
                }
                progress = true;
            }

            // nullified(v) := |Nullified(v)| >= Q.
            let newly_nullified = {
                let vs = self.views.get(&view).expect("view exists");
                if !vs.is_nullified && vs.nullified_votes.len() >= self.quorum {
                    Some(
                        self.verifier
                            .receipt_never(vs.nullified_votes.iter().copied())
                            .expect("quorum of distinct in-range senders"),
                    )
                } else {
                    None
                }
            };
            if let Some(signers) = newly_nullified {
                self.latch_nullified(view);
                outputs.push(Output::Record(Record::Nullified {
                    round,
                    signers: signers.clone(),
                }));
                outputs.push(Output::Report(CertificateActivity::Nullification(
                    Nullification {
                        round,
                        certificate: signers.into_certificate(),
                    },
                )));
                progress = true;
            }

            // R8 requires a certificate in signed mode. Only pure mode counts statements here.
            let decided = if F::TRANSFER.finalizations() {
                self.certificate_from_signatures(view, outputs)
            } else {
                self.vote_quorum(view)
            };
            if let Some((candidate, signers)) = decided {
                let vs = self.views.get_mut(&view).expect("view exists");
                vs.candidates
                    .get_mut(&candidate.id())
                    .expect("candidate exists")
                    .is_finalized = true;
                self.decide(candidate, signers, outputs);
                break;
            }

            // Step 3: CERTIFY once per (round, payload) when Q1 or notarized first holds.
            let quorum = self.quorum;
            let vs = self.views.get_mut(&view).expect("view exists");
            for cs in vs.candidates.values() {
                if (cs.q1(quorum) || cs.is_notarized)
                    && !cs.is_finalized
                    && let Entry::Vacant(e) = vs.certify.entry(cs.candidate.payload)
                {
                    e.insert(CertifyStatus::Pending);
                    outputs.push(Output::Certify {
                        round,
                        payload: cs.candidate.payload,
                    });
                }
            }

            if !progress {
                break;
            }
        }
    }

    /// R0 ENTER: advances `cv` to `u + 1` for the highest exit `u` when `u >= cv`.
    fn maybe_advance_view(&mut self, outputs: &mut Vec<Output<P, D, F>>) -> bool {
        let u = self.highest_exit();
        if u < self.cv {
            return false;
        }
        let Some(next_raw) = u.get().checked_add(1) else {
            return false;
        };
        let old_cv = self.cv;
        let new_cv = View::new(next_raw);
        self.cv = new_cv;
        self.cv_stuck = false;
        self.pending_propose = None;
        self.pending_verify = None;
        self.verified_rejected = None;

        // Drop views at or below new_cv from per-sender future-view sets.
        for views in self.future_views.values_mut() {
            views.retain(|v| *v > new_cv);
        }

        // Run the fixpoint (including R7) for every view in [old_cv, new_cv) before compacting.
        let jumped: Vec<View> = self.views.range(old_cv..new_cv).map(|(&v, _)| v).collect();
        for view in jumped {
            self.evaluate_view_fixpoint(view, outputs);
        }

        // Compact views strictly below new_cv.
        let floor_view = self.highest_finalized.view();
        let compact_views: Vec<View> = self
            .views
            .range(old_cv..new_cv)
            .map(|(&v, _)| v)
            .filter(|&v| v > floor_view)
            .collect();
        for view in compact_views {
            self.compact_view_below_cv(view);
        }

        let leader = self.leader(self.cv);
        outputs.push(Output::Entered {
            view: self.cv,
            leader,
        });
        true
    }

    /// Evaluates R1 (if leader of `cv`) or R2 (if follower with a leader proposal in `cv`). In
    /// the terminal view `u64::MAX`, it starts no proposal and no verification.
    fn evaluate_current_view(&mut self, outputs: &mut Vec<Output<P, D, F>>) {
        let Some(me) = self.voter else {
            return;
        };
        let view = self.cv;
        if view.get() == u64::MAX {
            return;
        }
        let leader = self.leader(view);
        if self
            .views
            .get(&view)
            .is_some_and(|vs| vs.own.notarize.is_some() || vs.own.nullify.is_some())
        {
            return;
        }

        if me == leader {
            self.evaluate_r1(view, leader, outputs);
        } else {
            self.evaluate_r2(view, leader, outputs);
        }
    }

    /// R1 PROPOSE: picks the highest eligible parent `p` in `w < cv` with `nullified(y)` for
    /// all `w < y < cv`, and requests a payload from the application.
    fn evaluate_r1(&mut self, view: View, leader: Participant, outputs: &mut Vec<Output<P, D, F>>) {
        if self
            .pending_propose
            .as_ref()
            .is_some_and(|(v, _)| *v == view)
        {
            return;
        }

        let Some(parent) = self.find_r1_parent(view) else {
            return;
        };

        let leader_key = self
            .verifier
            .participants()
            .key(leader)
            .expect("elected leader is in committee")
            .clone();
        let context = Context {
            round: Round::new(self.epoch, view),
            leader: leader_key,
            parent: (parent.view(), parent.payload),
        };
        self.pending_propose = Some((view, parent));
        outputs.push(Output::Propose(context));
    }

    fn find_r1_parent(&self, view: View) -> Option<Candidate<D>> {
        let floor_view = self.highest_finalized.view();
        if view <= floor_view {
            return None;
        }
        let target_w = self
            .eligible_parent_views
            .range(..view)
            .next_back()
            .copied()
            .filter(|&v| v > floor_view)
            .unwrap_or(floor_view);
        if !self.all_nullified_between_readonly(target_w, view) {
            return None;
        }
        if target_w == floor_view {
            Some(self.highest_finalized.clone())
        } else {
            self.views
                .get(&target_w)
                .and_then(ViewState::eligible_parent)
                .cloned()
        }
    }

    /// R2 NOTARIZE: validates the first `Notarize(c)` from `Leader(cv)` and requests `verify`.
    fn evaluate_r2(&mut self, view: View, leader: Participant, outputs: &mut Vec<Output<P, D, F>>) {
        let Some((cand_id, cand, static_failed)) = self.views.get(&view).and_then(|vs| {
            vs.leader_proposal
                .as_ref()
                .map(|(id, c)| (*id, c.clone(), vs.leader_static_failed))
        }) else {
            return;
        };

        if static_failed {
            return;
        }
        // R2 lock guard: my_finalize(v) must be none or c.
        if self
            .views
            .get(&view)
            .and_then(|vs| vs.own.finalize.as_ref())
            .is_some_and(|(fid, _, _, _)| *fid != cand_id)
        {
            return;
        }
        // Once certification was requested for any payload of this view in this process, or
        // restored from a journaled Certified record, do not request verify for the view. This
        // check runs before the static proposal checks, so an invalid proposal falls back to t_a.
        // The node takes part through Echo, Notarized, and Finalize instead.
        if self
            .views
            .get(&view)
            .is_some_and(|vs| !vs.certify.is_empty())
        {
            return;
        }
        if self
            .pending_verify
            .as_ref()
            .is_some_and(|(v, id, _)| *v == view && *id == cand_id)
            || self.verified_rejected == Some((view, cand_id))
        {
            return;
        }

        let w = cand.parent_view;
        if w >= view || self.floor_passed(w, cand.parent_id) {
            self.views
                .get_mut(&view)
                .expect("the leader proposal is in its view")
                .leader_static_failed = true;
            self.trigger_timeout_nullify(view, outputs);
            return;
        }

        let parent = if w == self.highest_finalized.view() {
            Some(self.highest_finalized.clone())
        } else {
            self.views
                .get(&w)
                .and_then(|vs| vs.parent_if_eligible(&cand.parent_id))
                .cloned()
        };
        let Some(parent) = parent else {
            return;
        };

        if !self.all_nullified_between_readonly(w, view) {
            return;
        }

        let leader_key = self
            .verifier
            .participants()
            .key(leader)
            .expect("elected leader is in committee")
            .clone();
        let context = Context {
            round: cand.round,
            leader: leader_key,
            parent: (w, parent.payload),
        };
        self.pending_verify = Some((view, cand_id, cand.clone()));
        outputs.push(Output::Verify {
            context,
            candidate_id: cand_id,
            payload: cand.payload,
        });
    }

    /// Returns the highest view `u` with `exit(u)`. This is the floor view, the last view with an
    /// eligible parent, or the end of the last nullified run. A finalized candidate above the
    /// floor moves the floor to it.
    fn highest_exit(&self) -> View {
        let mut exit = self.highest_finalized.view();
        if let Some(&view) = self.eligible_parent_views.last() {
            exit = exit.max(view);
        }
        if let Some((_, &end)) = self.nullified_runs.last_key_value() {
            exit = exit.max(end);
        }
        #[cfg(test)]
        assert_eq!(
            exit,
            self.highest_exit_by_scan(),
            "the exit indexes disagree with the view facts"
        );
        exit
    }

    /// Returns the highest view `u` with `exit(u)` from the view facts alone.
    /// This check of [`Self::highest_exit`] reads neither index.
    #[cfg(test)]
    pub(super) fn highest_exit_by_scan(&self) -> View {
        self.views
            .iter()
            .filter(|(_, vs)| vs.exit())
            .map(|(&view, _)| view)
            .fold(self.highest_finalized.view(), View::max)
    }

    /// Checks the exit indexes against the view facts.
    #[cfg(test)]
    pub(super) fn check_exit_index(&self) {
        let _ = self.highest_exit();
    }

    /// Marks `view` in `eligible_parent_views` when strictly above `highest_finalized`.
    fn mark_eligible_parent(&mut self, view: View) {
        if view > self.highest_finalized.view() {
            self.eligible_parent_views.insert(view);
        }
    }

    /// Inserts `view` into the maximal contiguous nullified-view run map.
    fn mark_nullified_run(&mut self, view: View) {
        if view <= self.highest_finalized.view() || view.get() == u64::MAX {
            return;
        }
        let mut start = view;
        let mut end = view;

        if let Some((&prev_start, &prev_end)) = self.nullified_runs.range(..=view).next_back() {
            if prev_end >= view {
                return;
            }
            if prev_end.get().checked_add(1) == Some(view.get()) {
                start = prev_start;
                self.nullified_runs.remove(&prev_start);
            }
        }
        if let Some(after) = view.get().checked_add(1).map(View::new)
            && let Some((&next_start, &next_end)) = self.nullified_runs.range(after..).next()
            && next_start == after
        {
            end = next_end;
            self.nullified_runs.remove(&next_start);
        }
        self.nullified_runs.insert(start, end);
    }

    /// Returns whether every view strictly between `w` and `view` is nullified in O(log R).
    fn all_nullified_between_readonly(&self, w: View, view: View) -> bool {
        let Some(lo_raw) = w.get().checked_add(1) else {
            return true;
        };
        if lo_raw >= view.get() {
            return true;
        }
        let lo = View::new(lo_raw);
        let hi = View::new(view.get() - 1);
        self.nullified_runs
            .range(..=lo)
            .next_back()
            .is_some_and(|(_, &end)| end >= hi)
    }

    /// Drops all tracked views strictly below `floor_view`, covered incremental indexes, and the
    /// replayed facts below it.
    fn prune_below(&mut self, floor_view: View) {
        while self
            .views
            .first_key_value()
            .is_some_and(|(&v, _)| v < floor_view)
        {
            self.views.pop_first();
        }
        self.replayed_nullifications.retain(|v, _| *v >= floor_view);
        self.replayed_finalizations.retain(|v, _| *v >= floor_view);
        let floor_bucket = floor_view.get().saturating_sub(1) / SUMMARY_BITMAP_VIEWS;
        self.own_nullified_buckets
            .retain(|&bucket, _| bucket >= floor_bucket);
        self.recent_own_nullified
            .retain(|v| *v >= floor_view && !v.is_zero());
        self.own_value_views
            .retain(|v| *v >= floor_view && !v.is_zero());
        self.eligible_parent_views.retain(|v| *v > floor_view);
        while let Some((&start, &end)) = self.nullified_runs.first_key_value() {
            if start > floor_view {
                break;
            }
            self.nullified_runs.remove(&start);
            if end > floor_view {
                if let Some(next_raw) = floor_view.get().checked_add(1) {
                    self.nullified_runs.insert(View::new(next_raw), end);
                }
                break;
            }
        }
        for views in self.future_views.values_mut() {
            views.retain(|v| *v >= floor_view);
        }
        for stmts in self.sender_finalized.values_mut() {
            stmts.retain(|(v, _), _| *v > floor_view);
        }
        self.sender_finalized.retain(|_, stmts| !stmts.is_empty());
        self.finalized_stmt_index
            .retain(|(v, _), _| *v > floor_view);
        // Every child is above its parent. Only the parent key can expire first.
        while self
            .held_children
            .first_key_value()
            .is_some_and(|(&(pv, _), _)| pv <= floor_view)
        {
            self.held_children.pop_first();
        }
    }

    /// Checks the finality indexes and per-sender vote counts against the held candidates.
    #[cfg(test)]
    pub(super) fn assert_statement_finality_bounds(&self) {
        let floor_view = self.highest_finalized.view();
        let mut sender_fin_entries = 0usize;
        for stmts in self.sender_finalized.values() {
            assert!(
                stmts.len() <= FINALIZED_STATEMENTS_PER_SENDER,
                "sender_finalized exceeded per-sender bound"
            );
            sender_fin_entries += stmts.len();
        }
        assert!(
            sender_fin_entries <= FINALIZED_STATEMENTS_PER_SENDER * self.n,
            "sender_finalized total exceeded 4 * n"
        );
        assert!(
            self.finalized_stmt_index.len() <= FINALIZED_STATEMENTS_PER_SENDER * self.n,
            "finalized_stmt_index exceeded 4 * n"
        );
        for (&(v, _), entry) in &self.finalized_stmt_index {
            assert!(
                v > floor_view,
                "stale finalized_stmt_index entry at or below floor"
            );
            assert!(
                !entry.direct_senders.is_empty(),
                "empty direct_senders in finalized_stmt_index"
            );
        }

        // Recompute expected held_children from currently held tuples strictly above floor.
        let mut expected: BTreeMap<(View, Id), BTreeSet<(View, Id)>> = BTreeMap::new();
        for (&v, vs) in &self.views {
            let mut counts = BTreeMap::<_, (usize, usize)>::new();
            for cs in vs.candidates.values() {
                for sender in &cs.echo {
                    counts.entry(*sender).or_default().0 += 1;
                }
                for sender in &cs.notarized_votes {
                    counts.entry(*sender).or_default().1 += 1;
                }
            }
            for (sender, sv) in &vs.senders {
                assert_eq!(
                    (sv.echo, sv.notarized),
                    counts.remove(sender).unwrap_or_default()
                );
            }
            assert!(counts.is_empty());

            if v > floor_view {
                for (&id, cs) in &vs.candidates {
                    let pv = cs.candidate.parent_view;
                    if pv > floor_view && pv < v {
                        expected
                            .entry((pv, cs.candidate.parent_id))
                            .or_default()
                            .insert((v, id));
                    }
                }
            }
        }
        for (&(v, id), entry) in &self.finalized_stmt_index {
            if v > floor_view {
                let pv = entry.candidate.parent_view;
                if pv > floor_view && pv < v {
                    expected
                        .entry((pv, entry.candidate.parent_id))
                        .or_default()
                        .insert((v, id));
                }
            }
        }
        assert_eq!(
            self.held_children, expected,
            "held_children drifted from currently held tuples"
        );
        for views in self.future_views.values() {
            assert!(
                views.len() <= FUTURE_VIEW_BUDGET,
                "future_views exceeded budget"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex::{
        elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
        unsigned::{
            actor::section,
            types::Floor,
            verifier::{Signature, fixture},
        },
    };
    use commonware_codec::{Decode, Encode};
    use commonware_cryptography::{ed25519::PublicKey, sha256::Digest as Sha256Digest};
    use commonware_utils::test_rng;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    type TestState = State<PublicKey, Sha256Digest, RoundRobinElector<Verifier<PublicKey>>>;
    type TestOutputs = Vec<Output<PublicKey, Sha256Digest>>;
    type AnyState<F> = State<PublicKey, Sha256Digest, RoundRobinElector<Verifier<PublicKey, F>>, F>;

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from([byte; 32])
    }

    fn make_cluster(n: u32, epoch: Epoch) -> (Vec<TestState>, Candidate<Sha256Digest>) {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, n);
        let genesis = Candidate::genesis(epoch, digest(0));
        let states = fx
            .schemes
            .into_iter()
            .map(|verifier| {
                let elector = RoundRobin::<commonware_cryptography::Sha256>::default()
                    .build(verifier.participants());
                State::new(epoch, verifier, elector, genesis.clone())
            })
            .collect();
        (states, genesis)
    }

    fn make_started_cluster(n: u32, epoch: Epoch) -> (Vec<TestState>, Candidate<Sha256Digest>) {
        let (mut states, genesis) = make_cluster(n, epoch);
        for s in &mut states {
            let _ = s.end_replay();
        }
        (states, genesis)
    }

    fn has_broadcast(
        outputs: &[Output<PublicKey, Sha256Digest>],
        vote: &Vote<Sha256Digest>,
    ) -> bool {
        outputs
            .iter()
            .any(|o| matches!(o, Output::Broadcast(v) if v == vote))
    }

    fn has_record(outputs: &[Output<PublicKey, Sha256Digest>], rec: &Record<Sha256Digest>) -> bool {
        outputs
            .iter()
            .any(|o| matches!(o, Output::Record(r) if r == rec))
    }

    fn record_precedes_broadcast(
        outputs: &[Output<PublicKey, Sha256Digest>],
        vote: &Vote<Sha256Digest>,
    ) -> bool {
        let rec_idx = outputs
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(v)) if v == vote));
        let bcast_idx = outputs
            .iter()
            .position(|o| matches!(o, Output::Broadcast(v) if v == vote));
        match (rec_idx, bcast_idx) {
            (Some(r), Some(b)) => r < b,
            _ => false,
        }
    }

    #[test]
    fn test_nothing_emitted_before_end_replay() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_cluster(4, epoch);
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));

        // All live inputs before end_replay emit nothing and do not mutate state.
        assert!(
            states[0]
                .vote(Participant::new(1), Vote::Notarize(c1.clone()))
                .is_empty()
        );
        assert!(
            states[0]
                .statement(Participant::new(1), Statement::Finalized(c1.clone()))
                .is_empty()
        );
        assert!(
            states[0]
                .timeout(View::new(1), TimeoutReason::Certification)
                .is_empty()
        );
        assert!(states[0].summary_tick().is_empty());
        assert!(states[0].build_summary().is_empty());
        assert!(states[0].proposed(View::new(1), Some(digest(1))).is_empty());
        assert!(states[0].verified(View::new(1), c1.id(), true).is_empty());
        assert!(states[0].certified(round1, digest(1), true).is_empty());
        assert_eq!(states[0].tracked_view_count(), 0);

        // After end_replay, Entered is emitted.
        let out = states[0].end_replay();
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(1)))
        );
    }

    #[test]
    fn test_r0_r1_r2_happy_path_and_durability_order() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_cluster(4, epoch);
        let leader1 = states[0].leader(View::new(1));
        let l_idx = leader1.get() as usize;

        for (i, s) in states.iter_mut().enumerate() {
            let out = s.end_replay();
            assert!(matches!(
                out.first(),
                Some(Output::Entered { view, leader }) if *view == View::new(1) && *leader == leader1
            ));
            assert_eq!(
                out.iter().any(|o| matches!(o, Output::Propose(_))),
                i == l_idx
            );
        }

        let payload = digest(11);
        let out = states[l_idx].proposed(View::new(1), Some(payload));
        let cand = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            payload,
        );
        let vote = Vote::Notarize(cand.clone());
        assert!(matches!(out.first(), Some(Output::Relay { payload: p, .. }) if *p == payload));
        assert!(record_precedes_broadcast(&out, &vote));

        let f_idx = (l_idx + 1) % 4;
        let out = states[f_idx].vote(leader1, vote.clone());
        assert!(out.iter().any(
            |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == cand.id())
        ));
        let out = states[f_idx].verified(View::new(1), cand.id(), true);
        assert!(record_precedes_broadcast(&out, &vote));

        let f2_idx = (l_idx + 2) % 4;
        let out_w = states[l_idx].vote(Participant::from_usize(f_idx), vote.clone());
        // A node never echoes a candidate it already notarized once |Notarize(c)| >= W.
        assert!(!has_broadcast(&out_w, &Vote::Echo(cand.clone())));
        let out = states[l_idx].vote(Participant::from_usize(f2_idx), vote);
        let notarized_vote = Vote::Notarized(cand.clone());
        assert!(record_precedes_broadcast(&out, &notarized_vote));
        assert!(!has_broadcast(&out, &Vote::Echo(cand.clone())));
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Certify { payload: p, .. } if *p == payload))
        );

        let out = states[l_idx].certified(Round::new(epoch, View::new(1)), payload, true);
        let finalize_vote = Vote::Finalize(cand.clone(), Signature);
        assert!(has_record(
            &out,
            &Record::Certified {
                round: Round::new(epoch, View::new(1)),
                payload,
                success: true,
            }
        ));
        assert!(record_precedes_broadcast(&out, &finalize_vote));

        let _ = states[l_idx].vote(Participant::from_usize(f_idx), finalize_vote.clone());
        let out = states[l_idx].vote(Participant::from_usize(f2_idx), finalize_vote);
        let rec_fin = out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Finalized { .. })))
            .unwrap();
        let rep_fin = out
            .iter()
            .position(|o| matches!(o, Output::Report(CertificateActivity::Finalization(_))))
            .unwrap();
        let pruned = out
            .iter()
            .position(|o| matches!(o, Output::Pruned(v) if *v == View::new(1)))
            .unwrap();
        let entered = out
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)))
            .unwrap();
        assert!(rec_fin < rep_fin && rec_fin < pruned && rec_fin < entered);
        assert_eq!(states[l_idx].current_view(), View::new(2));
        assert_eq!(states[l_idx].highest_finalized(), &cand);
    }

    #[test]
    fn test_no_nullify_from_peer_votes() {
        let epoch = Epoch::new(0);
        let (mut states, _) = make_started_cluster(4, epoch); // W = 2, Q = 3
        let round1 = Round::new(epoch, View::new(1));

        // W = 2 Nullify votes from peers do NOT cause node 0 to send Nullify.
        let out1 = states[0].vote(Participant::new(1), Vote::Nullify(round1));
        let out2 = states[0].vote(Participant::new(2), Vote::Nullify(round1));
        assert!(!has_broadcast(&out1, &Vote::Nullify(round1)));
        assert!(!has_broadcast(&out2, &Vote::Nullify(round1)));

        // Even Q = 3 Nullify votes from peers trigger R6 Nullified (in cv), never Nullify.
        let out3 = states[0].vote(Participant::new(3), Vote::Nullify(round1));
        assert!(!has_broadcast(&out3, &Vote::Nullify(round1)));
        assert!(has_broadcast(&out3, &Vote::Nullified(round1)));

        // Peer Nullified votes in a future view trigger R6 Nullified, never Nullify.
        let round2 = Round::new(epoch, View::new(2));
        let _ = states[0].vote(Participant::new(1), Vote::Nullified(round2));
        let out = states[0].vote(Participant::new(2), Vote::Nullified(round2));
        assert!(!has_broadcast(&out, &Vote::Nullify(round2)));
        assert!(has_broadcast(&out, &Vote::Nullified(round2)));
    }

    #[test]
    fn test_echo_only_from_notarize_in_current_view() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch); // W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));
        let c2 = Candidate::new(round2, View::zero(), genesis.id(), digest(2));

        // W = 2 Echo votes do NOT trigger R3 Echo.
        let _ = states[0].vote(Participant::new(1), Vote::Echo(c1.clone()));
        let out = states[0].vote(Participant::new(2), Vote::Echo(c1.clone()));
        assert!(!has_broadcast(&out, &Vote::Echo(c1.clone())));

        // W = 2 Notarized votes do NOT trigger R3 Echo (only R4 Notarized).
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let out = states[0].vote(Participant::new(2), Vote::Notarized(c1.clone()));
        assert!(!has_broadcast(&out, &Vote::Echo(c1.clone())));
        assert!(has_broadcast(&out, &Vote::Notarized(c1)));

        // W = 2 Notarize votes in future view 2 (> cv = 1) do NOT trigger R3 Echo yet.
        let _ = states[0].vote(Participant::new(1), Vote::Notarize(c2.clone()));
        let out = states[0].vote(Participant::new(2), Vote::Notarize(c2.clone()));
        assert!(!has_broadcast(&out, &Vote::Echo(c2.clone())));

        // W = 2 Notarize votes in current view 1 DO trigger R3 Echo.
        let c1b = Candidate::new(round1, View::zero(), genesis.id(), digest(3));
        let _ = states[0].vote(Participant::new(1), Vote::Notarize(c1b.clone()));
        let out = states[0].vote(Participant::new(2), Vote::Notarize(c1b.clone()));
        assert!(has_broadcast(&out, &Vote::Echo(c1b)));

        // Once view 1 exits and cv becomes 2, buffered W Notarize(c2) immediately fires R3 Echo.
        let _ = states[0].vote(Participant::new(1), Vote::Nullified(round1));
        let out = states[0].vote(Participant::new(2), Vote::Nullified(round1));
        assert_eq!(states[0].current_view(), View::new(2));
        assert!(has_broadcast(&out, &Vote::Echo(c2)));
    }

    #[test]
    fn test_r4_q2_and_r6_q_nullify_current_view_only() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3
        let round2 = Round::new(epoch, View::new(2));
        let c2 = Candidate::new(round2, View::zero(), genesis.id(), digest(2));

        // Q = 3 Echo votes in future view 2 (Q2 holds, but view > cv) do NOT fire R4 yet.
        let _ = states[0].vote(Participant::new(1), Vote::Echo(c2.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Echo(c2.clone()));
        let out = states[0].vote(Participant::new(3), Vote::Echo(c2.clone()));
        assert!(!has_broadcast(&out, &Vote::Notarized(c2.clone())));

        // Q = 3 Nullify votes in future view 2 (> cv) do NOT fire R6 yet.
        let _ = states[0].vote(Participant::new(1), Vote::Nullify(round2));
        let _ = states[0].vote(Participant::new(2), Vote::Nullify(round2));
        let out = states[0].vote(Participant::new(3), Vote::Nullify(round2));
        assert!(!has_broadcast(&out, &Vote::Nullified(round2)));

        // Entering view 2 immediately evaluates buffered Q2 and Q Nullify.
        let round1 = Round::new(epoch, View::new(1));
        let _ = states[0].vote(Participant::new(1), Vote::Nullified(round1));
        let out = states[0].vote(Participant::new(2), Vote::Nullified(round1));
        assert!(has_broadcast(&out, &Vote::Notarized(c2)));
        assert!(has_broadcast(&out, &Vote::Nullified(round2)));
    }

    #[test]
    fn test_finalize_counts_as_notarized_not_q1_or_q2() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let cand = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(22),
        );

        let out1 = states[0].vote(Participant::new(1), Vote::Finalize(cand.clone(), Signature));
        assert!(out1.is_empty());
        let out2 = states[0].vote(Participant::new(2), Vote::Finalize(cand.clone(), Signature));
        // W Finalize(c) votes count in N(c) to fire R4 Notarized without triggering R3 Echo, completing |N(c)| = Q.
        assert!(!has_broadcast(&out2, &Vote::Echo(cand.clone())));
        assert!(has_broadcast(&out2, &Vote::Notarized(cand.clone())));
        assert!(states[0].is_notarized(View::new(1), &cand.id()));
        assert!(!states[0].is_finalized(View::new(1), &cand.id()));

        let cs = &states[0].views[&View::new(1)].candidates[&cand.id()];
        assert!(!cs.q1(states[0].quorum()));
        assert!(!cs.q2(states[0].quorum()));
    }

    #[test]
    fn test_finalized_statements_direct_parent_junk_and_restart() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch); // W = 2
        let c5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::zero(),
            genesis.id(),
            digest(5),
        );
        let c6 = Candidate::new(
            Round::new(epoch, View::new(6)),
            View::new(5),
            c5.id(),
            digest(6),
        );
        let junk = Candidate::new(
            Round::new(epoch, View::new(9)),
            View::new(8),
            Id::ZERO,
            digest(99),
        );

        // W - 1 = 1 Byzantine statement for junk does nothing.
        let out = states[0].statement(Participant::new(3), Statement::Finalized(junk.clone()));
        assert!(out.is_empty());
        assert!(!states[0].is_finalized(View::new(9), &junk.id()));

        // W - 1 = 1 statement for c5 does not finalize c5.
        let out = states[0].statement(Participant::new(1), Statement::Finalized(c5.clone()));
        assert!(out.is_empty());
        assert!(!states[0].is_finalized(View::new(5), &c5.id()));

        // Second sender stating Finalized(c6) supports c6's parent c5 -> W = 2 finalizes c5!
        let out = states[0].statement(Participant::new(2), Statement::Finalized(c6));
        let rec_pos = out.iter().position(|o| matches!(o, Output::Record(Record::Finalized { candidate, .. }) if *candidate == c5)).unwrap();
        let rep_pos = out
            .iter()
            .position(|o| matches!(o, Output::Report(CertificateActivity::Finalization(_))))
            .unwrap();
        let pruned_pos = out
            .iter()
            .position(|o| matches!(o, Output::Pruned(v) if *v == View::new(5)))
            .unwrap();
        let entered_pos = out
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(6)))
            .unwrap();
        assert!(rec_pos < rep_pos && rec_pos < pruned_pos && rec_pos < entered_pos);
        assert_eq!(states[0].highest_finalized(), &c5);
        assert_eq!(states[0].current_view(), View::new(6));

        // Statement finality survives restart from the emitted Finalized record.
        let fin_record = out
            .into_iter()
            .find_map(|o| match o {
                Output::Record(r @ Record::Finalized { .. }) => Some(r),
                _ => None,
            })
            .unwrap();
        let mut restarted = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        restarted.replay(fin_record).unwrap();
        let _ = restarted.end_replay();
        assert_eq!(restarted.highest_finalized(), &c5);
        assert_eq!(restarted.current_view(), View::new(6));
    }

    #[test]
    fn test_r8_broadcasts_finalized_once_and_drops_floor_view_input() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(71));
        let announced = |out: &[Output<PublicKey, Sha256Digest>]| -> Vec<Candidate<Sha256Digest>> {
            out.iter()
                .filter_map(|o| match o {
                    Output::BroadcastFinalized(c) => Some(c.clone()),
                    _ => None,
                })
                .collect()
        };
        let finalized_record_pos = |out: &[Output<PublicKey, Sha256Digest>]| {
            out.iter()
                .position(|o| matches!(o, Output::Record(Record::Finalized { candidate, .. }) if *candidate == c1))
                .expect("decision must journal Finalized(c1)")
        };
        let announce_pos = |out: &[Output<PublicKey, Sha256Digest>]| {
            out.iter()
                .position(|o| matches!(o, Output::BroadcastFinalized(_)))
                .expect("decision must broadcast Finalized(c1)")
        };
        let no_summary = |out: &[Output<PublicKey, Sha256Digest>]| {
            !out.iter().any(|o| matches!(o, Output::BroadcastBatch(_)))
        };

        // 1. The third peer Finalize(c1) decides c1 under R8. The decision journals
        // Finalized(c1) and then broadcasts Finalized(c1) once, apart from any summary.
        let _ = states[0].vote(Participant::new(1), Vote::Finalize(c1.clone(), Signature));
        let _ = states[0].vote(Participant::new(2), Vote::Finalize(c1.clone(), Signature));
        let out = states[0].vote(Participant::new(3), Vote::Finalize(c1.clone(), Signature));
        assert_eq!(states[0].highest_finalized(), &c1);
        assert_eq!(announced(&out), vec![c1.clone()]);
        assert!(finalized_record_pos(&out) < announce_pos(&out));
        assert!(no_summary(&out));

        // At the floor, the summary still carries node 0's own Notarized(c1).
        assert!(
            states[0]
                .build_summary()
                .iter()
                .flat_map(|b| b.statements())
                .any(|s| *s == Statement::Notarized(c1.clone()))
        );

        // A certify answer for the floor candidate is dropped like any answer at or below the
        // floor. It journals no Certified record and casts no own Finalize(c1).
        assert!(states[0].certified(round1, c1.payload, true).is_empty());
        assert!(
            !states[0]
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Finalize(..)))
        );

        // 2. Node 1 adopts c1 under R8 from two Finalized statements and broadcasts
        // Finalized(c1) once.
        let _ = states[1].statement(Participant::new(2), Statement::Finalized(c1.clone()));
        let out = states[1].statement(Participant::new(3), Statement::Finalized(c1.clone()));
        assert_eq!(states[1].highest_finalized(), &c1);
        assert_eq!(announced(&out), vec![c1.clone()]);
        assert!(finalized_record_pos(&out) < announce_pos(&out));
        assert!(no_summary(&out));

        // Peer votes for the floor view are dropped. W votes for c1 cast no own Notarized(c1) and
        // create no state for view 1.
        assert!(
            states[1]
                .vote(Participant::new(2), Vote::Notarized(c1.clone()))
                .is_empty()
        );
        assert!(
            states[1]
                .vote(Participant::new(3), Vote::Finalize(c1.clone(), Signature))
                .is_empty()
        );
        assert!(states[1].own_votes(View::new(1)).is_empty());
        assert!(!states[1].views.contains_key(&View::new(1)));

        // 3. A verifier decides c1 from Q Finalize votes and broadcasts nothing.
        let mut verifier = State::new(
            epoch,
            Verifier::observer(states[0].verifier.participants().clone()),
            states[0].elector.clone(),
            genesis,
        );
        let _ = verifier.end_replay();
        let mut out = Vec::new();
        for peer in [1u32, 2, 3] {
            out.extend(verifier.vote(
                Participant::new(peer),
                Vote::Finalize(c1.clone(), Signature),
            ));
        }
        assert_eq!(verifier.highest_finalized(), &c1);
        assert!(announced(&out).is_empty());
        let cv = verifier.current_view();
        assert!(verifier.timeout(cv, TimeoutReason::Leader).is_empty());
        assert!(verifier.summary_tick().is_empty());
    }

    #[test]
    fn test_per_sender_bounds_and_wrong_epoch_drop_silently() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(7, epoch);
        let round1 = Round::new(epoch, View::new(1));

        // Wrong epoch is dropped silently, never blocked.
        let wrong_epoch_round = Round::new(Epoch::new(99), View::new(1));
        let out = states[0].vote(Participant::new(1), Vote::Nullify(wrong_epoch_round));
        assert!(out.is_empty());

        // Unknown participant IS a fault.
        let out = states[0].vote(Participant::new(99), Vote::Nullify(round1));
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Block { sender, reason: BlockReason::UnknownParticipant } if *sender == Participant::new(99)
        )));

        // Repeats consume no slot. A vote over the limit creates no candidate.
        for (peer, limit) in [(1, MAX_ECHO_PER_SENDER), (2, MAX_NOTARIZED_PER_SENDER)] {
            let sender = Participant::new(peer);
            for offset in 0..=limit {
                let c = Candidate::new(
                    round1,
                    View::zero(),
                    genesis.id(),
                    digest(10 * peer as u8 + offset as u8),
                );
                let vote = if peer == 1 {
                    Vote::Echo(c.clone())
                } else {
                    Vote::Notarized(c.clone())
                };
                let out = states[0].vote(sender, vote.clone());
                assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
                assert!(states[0].vote(sender, vote).is_empty());

                let vs = &states[0].views[&round1.view()];
                if offset == limit {
                    assert!(out.is_empty());
                    assert!(!vs.candidates.contains_key(&c.id()));
                } else {
                    let cs = &vs.candidates[&c.id()];
                    let voters = if peer == 1 {
                        &cs.echo
                    } else {
                        &cs.notarized_votes
                    };
                    assert!(voters.contains(&sender));
                }
            }
        }

        // Per-sender faults (conflicting Notarize, conflicting Finalize, Nullify+Finalize) DO block.
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(201));
        let c2 = Candidate::new(round1, View::zero(), genesis.id(), digest(202));
        let _ = states[0].vote(Participant::new(3), Vote::Notarize(c1.clone()));
        let out = states[0].vote(Participant::new(3), Vote::Notarize(c2.clone()));
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Block { sender, reason: BlockReason::ConflictingNotarize } if *sender == Participant::new(3)
        )));

        let _ = states[0].vote(Participant::new(4), Vote::Finalize(c1.clone(), Signature));
        let out = states[0].vote(Participant::new(4), Vote::Finalize(c2, Signature));
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Block { sender, reason: BlockReason::ConflictingFinalize } if *sender == Participant::new(4)
        )));

        let _ = states[0].vote(Participant::new(5), Vote::Nullify(round1));
        let out = states[0].vote(Participant::new(5), Vote::Finalize(c1, Signature));
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Block { sender, reason: BlockReason::NullifyFinalize } if *sender == Participant::new(5)
        )));
    }

    #[test]
    fn test_below_cv_drops_notarize_echo_and_nullify() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));
        let c_other = Candidate::new(round1, View::zero(), genesis.id(), digest(2));

        // Node 0 notarizes c1 in view 1.
        let leader1 = states[0].leader(View::new(1));
        if leader1 == Participant::new(0) {
            let _ = states[0].proposed(View::new(1), Some(digest(1)));
        } else {
            let _ = states[0].vote(leader1, Vote::Notarize(c1.clone()));
            let _ = states[0].verified(View::new(1), c1.id(), true);
        }

        // View 1 exits via nullified(1) -> cv advances to 2 (so c1 is NOT finalized or notarized).
        let _ = states[0].vote(Participant::new(1), Vote::Nullified(round1));
        let _ = states[0].vote(Participant::new(2), Vote::Nullified(round1));
        assert_eq!(states[0].current_view(), View::new(2));

        // Below cv, Notarize (even for own candidate), Echo, and Nullify are all dropped.
        assert!(
            states[0]
                .vote(Participant::new(1), Vote::Notarize(c1.clone()))
                .is_empty()
        );
        assert!(
            states[0]
                .vote(Participant::new(2), Vote::Notarize(c1.clone()))
                .is_empty()
        );
        assert!(
            states[0]
                .vote(Participant::new(3), Vote::Echo(c_other))
                .is_empty()
        );
        assert!(
            states[0]
                .vote(Participant::new(3), Vote::Nullify(round1))
                .is_empty()
        );
        assert!(
            !states[0].views[&View::new(1)]
                .candidates
                .contains_key(&c1.id())
        );

        // Notarized and Finalize below cv ARE still counted.
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let out = states[0].vote(Participant::new(2), Vote::Notarized(c1.clone()));
        assert!(has_broadcast(&out, &Vote::Notarized(c1.clone())));
        assert!(states[0].is_notarized(View::new(1), &c1.id()));
    }

    /// A latched nullified view below `cv` keeps no sender entries and no `Nullified` votes, and
    /// it ignores later `Nullified` votes. A `Finalize` from one of its `Nullify` senders is
    /// still a fault, and the summary still carries the own `Nullified` vote. Fails if
    /// compaction keeps empty sender entries, if the latch keeps the votes, or if compaction
    /// drops the `Nullify` senders.
    #[test]
    fn test_latched_nullified_view_frees_votes_and_keeps_nullify_conflicts() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let s = &mut states[0];
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));
        // Peer 3 sends Notarize(c1), and then the view is nullified.
        let _ = s.vote(Participant::new(3), Vote::Notarize(c1.clone()));
        let _ = s.timeout(View::new(1), TimeoutReason::Certification);
        for p in [1, 2] {
            let _ = s.vote(Participant::new(p), Vote::Nullify(round1));
        }
        for p in [1, 2] {
            let _ = s.vote(Participant::new(p), Vote::Nullified(round1));
        }
        assert_eq!(s.current_view(), View::new(2));
        assert!(s.views[&View::new(1)].senders.is_empty());
        assert!(s.views[&View::new(1)].nullified_votes.is_empty());
        let _ = s.vote(Participant::new(3), Vote::Nullified(round1));
        assert!(s.views[&View::new(1)].nullified_votes.is_empty());

        // Peer 3 sent no Nullify, so its Finalize counts. Peer 1 sent Nullify.
        let out = s.vote(Participant::new(3), Vote::Finalize(c1.clone(), Signature));
        assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
        let out = s.vote(Participant::new(1), Vote::Finalize(c1, Signature));
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Block { sender, reason: BlockReason::NullifyFinalize } if *sender == Participant::new(1)
        )));
        assert!(
            s.build_summary()
                .iter()
                .flat_map(Batch::statements)
                .any(|stmt| matches!(
                    stmt,
                    Statement::NullifiedBitmap(bm) if bm.views().any(|v| v == View::new(1))
                ))
        );
    }

    #[test]
    fn test_summary_priority_w_star_cap_rotation_and_recent_omission() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_cluster(4, epoch);
        let node = &mut states[0];

        // Finalize v1, make views 2..=320 own-Notarized with v320 notarized+certified (so w*=320
        // and cv=321), plus Nullified bits at [3, 5, 9]. Rest has 318 views > B*64 = 256.
        let c1 = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(1),
        );
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        node.replay(Record::Finalized {
            candidate: c1.clone(),
            signers: cert.clone(),
        })
        .unwrap();
        let mut c320 = c1.clone();
        for v in 2..=320u64 {
            let mut buf = [0u8; 32];
            buf[..8].copy_from_slice(&v.to_be_bytes());
            let cand = Candidate::new(
                Round::new(epoch, View::new(v)),
                View::new(1),
                c1.id(),
                Sha256Digest::from(buf),
            );
            node.replay(Record::Vote(Vote::Notarized(cand.clone())))
                .unwrap();
            if v == 320 {
                c320 = cand.clone();
                node.replay(Record::Notarized {
                    candidate: cand.clone(),
                    signers: cert.clone(),
                })
                .unwrap();
                node.replay(Record::Certified {
                    round: cand.round,
                    payload: cand.payload,
                    success: true,
                })
                .unwrap();
            }
        }
        for v in [3u64, 5, 9] {
            node.replay(Record::Vote(Vote::Nullified(Round::new(
                epoch,
                View::new(v),
            ))))
            .unwrap();
        }
        let _ = node.end_replay();
        assert_eq!(node.current_view(), View::new(321));
        assert_eq!(node.summary_priority_view(), View::new(320));

        // The first tick sends at most four batches. Batch 0 starts with Finalized(c1),
        // NullifiedBitmap and Notarized(c320).
        let out1 = node.summary_tick();
        let batches1: Vec<_> = out1
            .into_iter()
            .filter_map(|o| match o {
                Output::BroadcastBatch(b) => Some(b),
                _ => None,
            })
            .collect();
        assert_eq!(batches1.len(), MAX_SUMMARY_BATCHES_PER_TICK);
        assert_eq!(batches1[0].statements()[0], Statement::Finalized(c1));
        assert!(matches!(
            &batches1[0].statements()[1],
            Statement::NullifiedBitmap(bm) if bm.views().collect::<Vec<_>>() == vec![View::new(3), View::new(5), View::new(9)]
        ));
        assert_eq!(
            batches1[0].statements()[2],
            Statement::Notarized(c320.clone())
        );

        // A full rotation covers all 318 remaining views (2..=319) in two ticks.
        let mut seen_views = BTreeSet::new();
        for b in &batches1 {
            for s in b.statements() {
                if let Statement::Notarized(c) = s {
                    seen_views.insert(c.view());
                }
            }
        }
        let out2 = node.summary_tick();
        for o in out2 {
            if let Output::BroadcastBatch(b) = o {
                for s in b.into_statements() {
                    if let Statement::Notarized(c) = s {
                        seen_views.insert(c.view());
                    }
                }
            }
        }
        for v in 2..=320u64 {
            assert!(
                seen_views.contains(&View::new(v)),
                "rotation missed view {}",
                v
            );
        }

        // A vote cast after the previous tick is omitted on the next
        // summary_tick and appears on the following tick.
        let c321 = Candidate::new(
            Round::new(epoch, View::new(321)),
            View::new(320),
            c320.id(),
            digest(77),
        );
        let _ = node.vote(Participant::new(1), Vote::Notarized(c321.clone()));
        let _ = node.vote(Participant::new(2), Vote::Notarized(c321.clone()));
        assert!(
            node.own_votes(View::new(321))
                .contains(&Vote::Notarized(c321.clone()))
        );

        let tick_same = node.summary_tick();
        let has_c321_same = tick_same.iter().any(|o| match o {
            Output::BroadcastBatch(b) => {
                b.statements().contains(&Statement::Notarized(c321.clone()))
            }
            _ => false,
        });
        assert!(
            !has_c321_same,
            "vote cast since previous tick must be omitted"
        );

        let tick_next = node.summary_tick();
        let has_c321_next = tick_next.iter().any(|o| match o {
            Output::BroadcastBatch(b) => {
                b.statements().contains(&Statement::Notarized(c321.clone()))
            }
            _ => false,
        });
        assert!(
            has_c321_next,
            "vote must appear on the following summary tick"
        );
    }

    #[test]
    fn test_locked_node_skips_nullify_but_amplifies_notarized_and_nullified() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let round = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round, View::zero(), genesis.id(), digest(1));
        let c2 = Candidate::new(round, View::zero(), genesis.id(), digest(2));

        let leader1 = states[0].leader(View::new(1));
        if leader1 == Participant::new(0) {
            let _ = states[0].proposed(View::new(1), Some(digest(1)));
        } else {
            let _ = states[0].vote(leader1, Vote::Notarize(c1.clone()));
            let _ = states[0].verified(View::new(1), c1.id(), true);
        }
        for p in 1..3u32 {
            let _ = states[0].vote(Participant::new(p), Vote::Notarize(c1.clone()));
        }
        let out = states[0].certified(round, digest(1), true);
        assert!(has_broadcast(&out, &Vote::Finalize(c1, Signature)));

        // The locked node sends a summary at t_a and keeps its lock.
        let out = states[0].timeout(View::new(1), TimeoutReason::Certification);
        assert!(!has_broadcast(&out, &Vote::Nullify(round)));
        assert!(out.iter().any(|o| matches!(o, Output::BroadcastBatch(_))));

        // R4 and R6 have no lock check.
        let _ = states[0].vote(Participant::new(2), Vote::Notarized(c2.clone()));
        let out = states[0].vote(Participant::new(3), Vote::Notarized(c2.clone()));
        assert!(has_broadcast(&out, &Vote::Notarized(c2)));

        let _ = states[0].vote(Participant::new(2), Vote::Nullified(round));
        let out = states[0].vote(Participant::new(3), Vote::Nullified(round));
        assert!(has_broadcast(&out, &Vote::Nullified(round)));
    }

    #[test]
    fn test_no_notarize_after_nullify_and_no_second_proposal_after_restart() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let leader1 = states[0].leader(View::new(1));
        let l_idx = leader1.get() as usize;
        let f_idx = (l_idx + 1) % 4;
        let round = Round::new(epoch, View::new(1));
        let cand = Candidate::new(round, View::zero(), genesis.id(), digest(3));

        let _ = states[f_idx].vote(leader1, Vote::Notarize(cand.clone()));
        let out = states[f_idx].timeout(View::new(1), TimeoutReason::Certification);
        assert!(has_broadcast(&out, &Vote::Nullify(round)));
        assert!(
            states[f_idx]
                .verified(View::new(1), cand.id(), true)
                .is_empty()
        );

        // Follower that already cast Nullify before seeing the proposal does not emit Verify.
        let f2_idx = (l_idx + 2) % 4;
        let out = states[f2_idx].timeout(View::new(1), TimeoutReason::Leader);
        assert!(has_broadcast(&out, &Vote::Nullify(round)));
        let out = states[f2_idx].vote(leader1, Vote::Notarize(cand));
        assert!(!out.iter().any(|o| matches!(o, Output::Verify { .. })));

        // Leader proposes once, restarts from journal -> no second proposal.
        let out = states[l_idx].proposed(View::new(1), Some(digest(55)));
        let records: Vec<_> = out
            .into_iter()
            .filter_map(|o| match o {
                Output::Record(r) => Some(r),
                _ => None,
            })
            .collect();
        let mut restarted = State::new(
            epoch,
            states[l_idx].verifier.clone(),
            states[l_idx].elector.clone(),
            genesis,
        );
        for r in records {
            restarted.replay(r).unwrap();
        }
        let out = restarted.end_replay();
        assert!(!out.iter().any(|o| matches!(o, Output::Propose(_))));
        assert_eq!(restarted.own_votes(View::new(1)).len(), 1);
    }

    #[test]
    fn test_future_view_budget_and_non_faults() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));
        let c2 = Candidate::new(round1, View::zero(), genesis.id(), digest(2));

        // Non-fault combinations.
        let _ = states[0].vote(Participant::new(1), Vote::Notarize(c1.clone()));
        let out = states[0].vote(Participant::new(1), Vote::Nullify(round1));
        assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
        let _ = states[0].vote(Participant::new(2), Vote::Finalize(c1, Signature));
        assert!(
            !states[0]
                .vote(Participant::new(2), Vote::Notarized(c2))
                .iter()
                .any(|o| matches!(o, Output::Block { .. }))
        );
        assert!(
            !states[0]
                .vote(Participant::new(2), Vote::Nullified(round1))
                .iter()
                .any(|o| matches!(o, Output::Block { .. }))
        );

        // Future-view budget K = 16.
        let peer = Participant::new(3);
        for v in 2..=30u64 {
            let _ = states[0].vote(peer, Vote::Nullified(Round::new(epoch, View::new(v))));
        }
        assert_eq!(states[0].future_views[&peer].len(), FUTURE_VIEW_BUDGET);
        assert_eq!(
            *states[0].future_views[&peer].first().unwrap(),
            View::new(15)
        );
        assert_eq!(
            *states[0].future_views[&peer].last().unwrap(),
            View::new(30)
        );
    }

    #[test]
    fn test_future_view_budget_is_16_at_n19() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(19, epoch); // Q = 13, W = 7
        let expected: BTreeSet<View> = (15..=30u64).map(View::new).collect();

        // A peer's votes for views 2..=30 keep only its 16 highest views, 15..=30. At node 0, the
        // tuple of view 12, held only through that peer's vote, leaves with the view.
        let peer = Participant::new(1);
        let c12 = Candidate::new(
            Round::new(epoch, View::new(12)),
            View::zero(),
            genesis.id(),
            digest(12),
        );
        // A second peer also votes for c12, states Nullified(13) and sends Nullify(14). Evicting
        // the first peer's views keeps the second peer's votes.
        let other = Participant::new(3);
        let _ = states[5].vote(other, Vote::Notarized(c12.clone()));
        let _ = states[5].vote(other, Vote::Nullified(Round::new(epoch, View::new(13))));
        let _ = states[5].vote(other, Vote::Nullify(Round::new(epoch, View::new(14))));
        for v in 2..=30u64 {
            let vote = if v == 12 {
                Vote::Notarized(c12.clone())
            } else {
                Vote::Nullified(Round::new(epoch, View::new(v)))
            };
            for node in [0, 5] {
                let _ = states[node].vote(peer, vote.clone());
            }
        }
        assert_eq!(states[0].future_views[&peer], expected);
        assert!(!states[0].views.contains_key(&View::new(12)));
        assert_eq!(states[5].future_views[&peer], expected);
        let held = &states[5].views[&View::new(12)].candidates[&c12.id()];
        assert_eq!(held.notarized_votes, BTreeSet::from([other]));
        assert!(
            states[5].views[&View::new(13)]
                .nullified_votes
                .contains(&other)
        );
        assert!(states[5].views[&View::new(14)].nullify.contains(&other));

        // One bitmap for views 2..=30 from another peer is admitted for the same 16 views.
        let bitmap_peer = Participant::new(2);
        let bm = NullifiedBitmap::new(epoch, View::new(2), BitMap::ones(29)).unwrap();
        let _ = states[0].statement(bitmap_peer, Statement::NullifiedBitmap(bm));
        assert_eq!(states[0].future_views[&bitmap_peer], expected);
        states[0].assert_statement_finality_bounds();
    }

    /// A bitmap view counts against the current view that the lower views of the bitmap reach. A
    /// receiver in view 1 with peer 1's votes in views 1 to 17 nullifies all of them from peer 2's
    /// bitmap of views 1 to 33, as from 33 separate votes. Fails if the receiver tests every view
    /// against the current view at the start of the bitmap.
    #[test]
    fn test_nullified_bitmap_views_count_against_the_view_they_reach() {
        let epoch = Epoch::new(0);
        let (mut states, _) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let nullified = |v: u64| Vote::Nullified(Round::new(epoch, View::new(v)));
        let mut by_votes = states.remove(0);
        for v in 1..=17 {
            let _ = by_votes.vote(Participant::new(1), nullified(v));
        }
        let mut by_bitmap = by_votes.clone();
        for v in 1..=33 {
            let _ = by_votes.vote(Participant::new(2), nullified(v));
        }
        let bm = NullifiedBitmap::new(epoch, View::new(1), BitMap::ones(33)).unwrap();
        let _ = by_bitmap.statement(Participant::new(2), Statement::NullifiedBitmap(bm));
        assert_eq!(by_bitmap.current_view(), View::new(18));
        assert_eq!(by_bitmap.current_view(), by_votes.current_view());
        assert_eq!(by_bitmap.nullified_runs, by_votes.nullified_runs);
        assert_eq!(by_bitmap.future_views, by_votes.future_views);
    }

    #[test]
    fn test_r3_lock_guard_after_restart() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));
        let c2 = Candidate::new(round1, View::zero(), genesis.id(), digest(2));

        // Node 0 notarizes c1, reaches Q1(c1) + certified(c1), and locks with Finalize(c1).
        let mut journal = Vec::new();
        let leader1 = states[0].leader(View::new(1));
        if leader1 == Participant::new(0) {
            for o in states[0].proposed(View::new(1), Some(digest(1))) {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }
        } else {
            let _ = states[0].vote(leader1, Vote::Notarize(c1.clone()));
            for o in states[0].verified(View::new(1), c1.id(), true) {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }
        }
        for p in 1..3u32 {
            for o in states[0].vote(Participant::new(p), Vote::Notarize(c1.clone())) {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }
        }
        for o in states[0].certified(round1, digest(1), true) {
            if let Output::Record(r) = o {
                journal.push(r);
            }
        }
        assert!(
            states[0]
                .own_votes(View::new(1))
                .contains(&Vote::Finalize(c1, Signature))
        );

        // Restart restores the lock of node 0. The peer Notarize votes are gone.
        let mut restarted = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for rec in journal {
            restarted.replay(rec).unwrap();
        }
        let _ = restarted.end_replay();
        assert_eq!(restarted.current_view(), View::new(1));

        // W = 2 fresh peer Notarize(c2) votes arrive, and the lock guard prevents Echo(c2).
        let _ = restarted.vote(Participant::new(1), Vote::Notarize(c2.clone()));
        let out = restarted.vote(Participant::new(2), Vote::Notarize(c2.clone()));
        assert!(!has_broadcast(&out, &Vote::Echo(c2)));
    }

    #[test]
    fn test_echo_triggers_journaled_and_restored_across_restart() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(7, epoch); // W = 3, f = 2
        let round1 = Round::new(epoch, View::new(1));
        let c2 = Candidate::new(round1, View::zero(), genesis.id(), digest(2));
        let c3 = Candidate::new(round1, View::zero(), genesis.id(), digest(3));

        // Node 0 receives W = 3 Notarize(c2) from {1, 5, 6} -> emits Record::Echo with triggers.
        let _ = states[0].vote(Participant::new(1), Vote::Notarize(c2.clone()));
        let _ = states[0].vote(Participant::new(5), Vote::Notarize(c2.clone()));
        let out = states[0].vote(Participant::new(6), Vote::Notarize(c2.clone()));
        let rec_idx = out
            .iter()
            .position(
                |o| matches!(o, Output::Record(Record::Echo { candidate, .. }) if *candidate == c2),
            )
            .expect("Record::Echo must be emitted");
        let bcast_idx = out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Echo(c)) if *c == c2))
            .expect("Broadcast(Echo) must be emitted");
        assert!(rec_idx < bcast_idx);

        let records: Vec<_> = out
            .into_iter()
            .filter_map(|o| match o {
                Output::Record(r) => Some(r),
                _ => None,
            })
            .collect();

        // Restart restores the triggering Notarize senders {1, 5, 6} at node 0.
        let mut restarted = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for rec in records {
            restarted.replay(rec).unwrap();
        }
        let _ = restarted.end_replay();

        // Reusing Byzantine senders 5 and 6 for c3 triggers ConflictingNotarize and blocks them.
        let out5 = restarted.vote(Participant::new(5), Vote::Notarize(c3.clone()));
        let out6 = restarted.vote(Participant::new(6), Vote::Notarize(c3.clone()));
        assert!(out5.iter().any(|o| matches!(
            o,
            Output::Block {
                reason: BlockReason::ConflictingNotarize,
                ..
            }
        )));
        assert!(out6.iter().any(|o| matches!(
            o,
            Output::Block {
                reason: BlockReason::ConflictingNotarize,
                ..
            }
        )));
        let out2 = restarted.vote(Participant::new(2), Vote::Notarize(c3.clone()));
        assert!(!has_broadcast(&out2, &Vote::Echo(c3)));
    }

    #[test]
    fn test_finalized_statements_transitive_multi_hop_and_late_tuple_link() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(7, epoch); // W = 3
        let c1 = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(1),
        );
        let c2 = Candidate::new(
            Round::new(epoch, View::new(2)),
            View::new(1),
            c1.id(),
            digest(2),
        );
        let c3 = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(2),
            c2.id(),
            digest(3),
        );
        let c4 = Candidate::new(
            Round::new(epoch, View::new(4)),
            View::new(3),
            c3.id(),
            digest(4),
        );
        let c5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::new(4),
            c4.id(),
            digest(5),
        );

        // Node 0 holds tuples c1, c3, c4, c5 (missing c2!).
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c3.clone()));
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c4));
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c5.clone()));

        // Three senders state c1, c3, c5 (two hops apart). Without c2, link breaks at c2.
        assert!(
            states[0]
                .statement(Participant::new(1), Statement::Finalized(c1.clone()))
                .is_empty()
        );
        assert!(
            states[0]
                .statement(Participant::new(2), Statement::Finalized(c3.clone()))
                .is_empty()
        );
        // Peer 3's Finalized(c5) links c5 -> c4 -> c3, lifting |N(c3)| to |{1, 2, 3}| = W = 3
        // and firing R4 Notarized(c3), while c1 remains unfinalized because c2 is still missing.
        let out_c5 = states[0].statement(Participant::new(3), Statement::Finalized(c5));
        assert!(has_broadcast(&out_c5, &Vote::Notarized(c3)));
        assert!(
            !out_c5
                .iter()
                .any(|o| matches!(o, Output::Record(Record::Finalized { .. })))
        );
        assert_eq!(states[0].highest_finalized().view(), View::zero());

        // As soon as tuple c2 arrives via any vote, c5->c4->c3->c2->c1 links and finalizes c1!
        let out = states[0].vote(Participant::new(1), Vote::Notarized(c2));
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Record(Record::Finalized { candidate, .. }) if *candidate == c1
        )));
        assert_eq!(states[0].highest_finalized(), &c1);
    }

    #[test]
    fn test_r0_floor_max_and_replay_rereports_above_configured_floor() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let c2 = Candidate::new(
            Round::new(epoch, View::new(2)),
            View::zero(),
            genesis.id(),
            digest(2),
        );
        let c5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::new(2),
            c2.id(),
            digest(5),
        );
        let c8 = Candidate::new(
            Round::new(epoch, View::new(8)),
            View::new(5),
            c5.id(),
            digest(8),
        );
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();

        // Configured floor is c2 (view 2) while the journal holds Finalized(c2), Finalized(c5), and
        // Finalized(c8), as after a crash before the prune of the sections below view 8.
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            c2.clone(),
        );
        node.replay(Record::Finalized {
            candidate: c2.clone(),
            signers: cert.clone(),
        })
        .unwrap();
        node.replay(Record::Finalized {
            candidate: c5,
            signers: cert.clone(),
        })
        .unwrap();
        node.replay(Record::Finalized {
            candidate: c8.clone(),
            signers: cert.clone(),
        })
        .unwrap();
        let out = node.end_replay();

        let reported_views: Vec<View> = out
            .iter()
            .filter_map(|o| match o {
                Output::Report(CertificateActivity::Finalization(f)) => Some(f.view()),
                _ => None,
            })
            .collect();
        // Only c8 is above the configured floor (v2) and at or above the restored floor (v8).
        assert_eq!(reported_views, vec![View::new(8)]);
        assert_eq!(node.highest_finalized(), &c8);
        assert_eq!(node.current_view(), View::new(9));

        // Higher configured floor (c8) ignores older journal Finalized(c2) and never moves down.
        // A Finalized record at the configured floor itself is not re-reported.
        let mut higher = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            c8.clone(),
        );
        higher
            .replay(Record::Finalized {
                candidate: c2,
                signers: cert.clone(),
            })
            .unwrap();
        higher
            .replay(Record::Finalized {
                candidate: c8.clone(),
                signers: cert,
            })
            .unwrap();
        let out = higher.end_replay();
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Report(CertificateActivity::Finalization(_))))
        );
        assert_eq!(higher.highest_finalized(), &c8);
        assert_eq!(higher.current_view(), View::new(9));
    }

    #[test]
    fn test_r2_no_verify_after_certify_requested_in_view() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(81));
        let c1_alt = Candidate::new(round1, View::zero(), genesis.id(), digest(82));
        let leader1 = states[0].leader(View::new(1));
        let followers: Vec<usize> = (0..4)
            .filter(|&i| Participant::from_usize(i) != leader1)
            .collect();
        let other_followers = |me: usize| -> Vec<Participant> {
            followers
                .iter()
                .filter(|&&i| i != me)
                .map(|&i| Participant::from_usize(i))
                .collect()
        };
        let has_verify = |out: &[Output<PublicKey, Sha256Digest>]| {
            out.iter().any(|o| matches!(o, Output::Verify { .. }))
        };
        let has_certify = |out: &[Output<PublicKey, Sha256Digest>], c: &Candidate<Sha256Digest>| {
            out.iter().any(|o| {
                matches!(o, Output::Certify { round, payload } if *round == c.round && *payload == c.payload)
            })
        };

        // 1. Same payload: W Notarized(c1) from the other followers lift N(c1) to Q through own
        // Notarized(c1), which requests certify. The leader's Notarize(c1) arrives later and
        // requests no verify. Certifying c1 still lets R7 cast Finalize(c1).
        let f = followers[0];
        let mut out = Vec::new();
        for p in other_followers(f) {
            out.extend(states[f].vote(p, Vote::Notarized(c1.clone())));
        }
        assert!(has_certify(&out, &c1));
        let out = states[f].vote(leader1, Vote::Notarize(c1.clone()));
        assert!(
            !has_verify(&out),
            "R2 must not verify after certify: {out:?}"
        );
        let out = states[f].certified(round1, c1.payload, true);
        assert!(has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));
        assert!(
            !states[f]
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Notarize(_)))
        );

        // 2. Competing payload: certify was requested for c1_alt, so the leader's Notarize(c1)
        // requests no verify.
        let f = followers[1];
        let mut out = Vec::new();
        for p in other_followers(f) {
            out.extend(states[f].vote(p, Vote::Notarized(c1_alt.clone())));
        }
        assert!(has_certify(&out, &c1_alt));
        let out = states[f].vote(leader1, Vote::Notarize(c1.clone()));
        assert!(
            !has_verify(&out),
            "R2 must not verify after certify: {out:?}"
        );
        assert!(
            !states[f]
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Notarize(_)))
        );

        // 3. A verify request made before certify may still complete with own Notarize(c1).
        let f = followers[2];
        let out = states[f].vote(leader1, Vote::Notarize(c1.clone()));
        assert!(has_verify(&out));
        let mut out = Vec::new();
        for p in other_followers(f) {
            out.extend(states[f].vote(p, Vote::Notarized(c1.clone())));
        }
        assert!(has_certify(&out, &c1));
        let out = states[f].verified(View::new(1), c1.id(), true);
        assert!(record_precedes_broadcast(&out, &Vote::Notarize(c1.clone())));

        // 4. After a restart, a Certified record restored from the journal blocks verify with no
        // certify request in this process.
        let f = followers[0];
        let mut restored = State::new(
            epoch,
            states[f].verifier.clone(),
            states[f].elector.clone(),
            genesis,
        );
        restored
            .replay(Record::Certified {
                round: round1,
                payload: c1.payload,
                success: true,
            })
            .unwrap();
        let out = restored.end_replay();
        assert!(!out.iter().any(|o| matches!(o, Output::Certify { .. })));
        assert_eq!(restored.current_view(), View::new(1));
        let out = restored.vote(leader1, Vote::Notarize(c1));
        assert!(
            !has_verify(&out),
            "R2 must not verify after certify: {out:?}"
        );

        // 5. In view 1, a follower for view 2 notarizes c2 and requests certification.
        // It holds the leader's Notarize(c2) and then
        // enters view 2 through nullified(1). Entering requests no verify for c2.
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let round2 = Round::new(epoch, View::new(2));
        let c2 = Candidate::new(round2, View::zero(), genesis.id(), digest(83));
        let leader2 = states[0].leader(View::new(2));
        let g = (0..4)
            .find(|&i| {
                let p = Participant::from_usize(i);
                p != leader1 && p != leader2
            })
            .expect("a node leads neither view 1 nor view 2");
        let peers: Vec<Participant> = (0..4)
            .filter(|&i| i != g)
            .map(Participant::from_usize)
            .collect();
        let mut out = Vec::new();
        for &p in peers.iter().filter(|&&p| p != leader2).take(2) {
            out.extend(states[g].vote(p, Vote::Notarized(c2.clone())));
        }
        assert!(has_certify(&out, &c2));
        let _ = states[g].vote(leader2, Vote::Notarize(c2.clone()));
        let mut out = Vec::new();
        for &p in &peers {
            out.extend(states[g].vote(p, Vote::Nullified(round1)));
        }
        assert_eq!(states[g].current_view(), View::new(2));
        assert!(
            !has_verify(&out),
            "R2 must not verify after certify: {out:?}"
        );
        let out = states[g].certified(round2, c2.payload, true);
        assert!(has_broadcast(&out, &Vote::Finalize(c2, Signature)));
    }

    #[test]
    fn test_r2_all_guards_both_directions() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();

        // Pick a follower of view 3 (cv = 3) with finalized v1 = c1_fin and nullified v2.
        let c1_fin = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(1),
        );
        let c1_alt = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(11),
        );
        let c2_not = Candidate::new(
            Round::new(epoch, View::new(2)),
            View::new(1),
            c1_fin.id(),
            digest(2),
        );

        let leader3 = states[0].leader(View::new(3));
        let f_idx = ((leader3.get() + 1) % 4) as usize;

        let make_v3_node = |nullify_v2: bool, certify_v2: bool| {
            let mut s = State::new(
                epoch,
                states[f_idx].verifier.clone(),
                states[f_idx].elector.clone(),
                genesis.clone(),
            );
            s.replay(Record::Finalized {
                candidate: c1_fin.clone(),
                signers: cert.clone(),
            })
            .unwrap();
            s.replay(Record::Notarized {
                candidate: c2_not.clone(),
                signers: cert.clone(),
            })
            .unwrap();
            if certify_v2 {
                s.replay(Record::Certified {
                    round: c2_not.round,
                    payload: c2_not.payload,
                    success: true,
                })
                .unwrap();
            }
            if nullify_v2 {
                s.replay(Record::Nullified {
                    round: Round::new(epoch, View::new(2)),
                    signers: cert.clone(),
                })
                .unwrap();
            }
            let _ = s.end_replay();
            s
        };

        // 1. Static check w >= v triggers Nullify.
        let mut s = make_v3_node(true, false);
        assert_eq!(s.current_view(), View::new(3));
        let bad_w = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(3),
            c2_not.id(),
            digest(30),
        );
        let out = s.vote(leader3, Vote::Notarize(bad_w));
        assert!(has_broadcast(
            &out,
            &Vote::Nullify(Round::new(epoch, View::new(3)))
        ));

        // 2. Static check w < highest_finalized.view() triggers Nullify.
        let mut s = make_v3_node(true, false);
        let below_floor = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::zero(),
            genesis.id(),
            digest(31),
        );
        let out = s.vote(leader3, Vote::Notarize(below_floor));
        assert!(has_broadcast(
            &out,
            &Vote::Nullify(Round::new(epoch, View::new(3)))
        ));

        // 3. Static check w == highest_finalized.view() with non-finalized candidate triggers Nullify.
        let mut s = make_v3_node(true, false);
        let wrong_fin = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(1),
            c1_alt.id(),
            digest(32),
        );
        let out = s.vote(leader3, Vote::Notarize(wrong_fin));
        assert!(has_broadcast(
            &out,
            &Vote::Nullify(Round::new(epoch, View::new(3)))
        ));

        // 4. Parent notarized but NOT certified waits without Verify.
        let mut s = make_v3_node(true, false);
        let uncert_p = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(2),
            c2_not.id(),
            digest(33),
        );
        let out = s.vote(leader3, Vote::Notarize(uncert_p.clone()));
        assert!(!out.iter().any(|o| matches!(o, Output::Verify { .. })));
        // Once certified, Verify fires!
        let out = s.certified(c2_not.round, c2_not.payload, true);
        assert!(out.iter().any(
            |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == uncert_p.id())
        ));

        // 5. Missing intermediate nullification (v2 not nullified) for parent v1 waits without Verify.
        let mut s = make_v3_node(false, true);
        assert_eq!(s.current_view(), View::new(3));
        let skip_v2 = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(1),
            c1_fin.id(),
            digest(34),
        );
        let out = s.vote(leader3, Vote::Notarize(skip_v2.clone()));
        assert!(!out.iter().any(|o| matches!(o, Output::Verify { .. })));
        // Once v2 becomes nullified, Verify fires!
        let _ = s.vote(
            Participant::new(0),
            Vote::Nullified(Round::new(epoch, View::new(2))),
        );
        let _ = s.vote(
            Participant::new(1),
            Vote::Nullified(Round::new(epoch, View::new(2))),
        );
        let out = s.vote(
            Participant::new(2),
            Vote::Nullified(Round::new(epoch, View::new(2))),
        );
        assert!(out.iter().any(
            |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == skip_v2.id())
        ));

        // 6. verify = false does NOT Notarize and triggers Nullify.
        let mut s = make_v3_node(true, false);
        let good_p = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(1),
            c1_fin.id(),
            digest(35),
        );
        let out = s.vote(leader3, Vote::Notarize(good_p.clone()));
        assert!(out.iter().any(|o| matches!(o, Output::Verify { .. })));
        let out = s.verified(View::new(3), good_p.id(), false);
        assert!(!has_broadcast(&out, &Vote::Notarize(good_p)));
        assert!(has_broadcast(
            &out,
            &Vote::Nullify(Round::new(epoch, View::new(3)))
        ));

        // 7. R2 lock guard: a node locked with my_finalize(v) = c_a must not verify or notarize
        //    a different candidate c_b, but may notarize c_a itself.
        let c_a = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(1),
            c1_fin.id(),
            digest(36),
        );
        let c_b = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(1),
            c1_fin.id(),
            digest(37),
        );

        // Replay Record::Vote(Finalize(c_a)) without an exit quorum so the node starts locked in cv = 3.
        let mut s_locked_other = State::new(
            epoch,
            states[f_idx].verifier.clone(),
            states[f_idx].elector.clone(),
            genesis.clone(),
        );
        s_locked_other
            .replay(Record::Finalized {
                candidate: c1_fin.clone(),
                signers: cert.clone(),
            })
            .unwrap();
        s_locked_other
            .replay(Record::Nullified {
                round: Round::new(epoch, View::new(2)),
                signers: cert.clone(),
            })
            .unwrap();
        s_locked_other
            .replay(Record::Vote(Vote::Finalize(c_a.clone(), Signature)))
            .unwrap();
        let _ = s_locked_other.end_replay();
        assert_eq!(s_locked_other.current_view(), View::new(3));
        // Leader proposes c_b != c_a -> must NOT Verify or Notarize.
        let out = s_locked_other.vote(leader3, Vote::Notarize(c_b));
        assert!(!out.iter().any(|o| matches!(o, Output::Verify { .. })));
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Broadcast(Vote::Notarize(_))))
        );

        // Same setup, leader proposes c_a == lock -> R2 allows Verify and Notarize(c_a).
        let mut s_locked_same = State::new(
            epoch,
            states[f_idx].verifier.clone(),
            states[f_idx].elector.clone(),
            genesis,
        );
        s_locked_same
            .replay(Record::Finalized {
                candidate: c1_fin,
                signers: cert.clone(),
            })
            .unwrap();
        s_locked_same
            .replay(Record::Nullified {
                round: Round::new(epoch, View::new(2)),
                signers: cert,
            })
            .unwrap();
        s_locked_same
            .replay(Record::Vote(Vote::Finalize(c_a.clone(), Signature)))
            .unwrap();
        let _ = s_locked_same.end_replay();
        let out = s_locked_same.vote(leader3, Vote::Notarize(c_a.clone()));
        assert!(out.iter().any(
            |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == c_a.id())
        ));
        let out = s_locked_same.verified(View::new(3), c_a.id(), true);
        assert!(has_broadcast(&out, &Vote::Notarize(c_a)));
    }

    #[test]
    fn test_r5_all_guards_both_directions() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let round1 = Round::new(epoch, View::new(1));
        let leader1 = states[0].leader(View::new(1));
        let f_idx = ((leader1.get() + 1) % 4) as usize;
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));

        // Stale view timeout does nothing.
        assert!(
            states[f_idx]
                .timeout(View::new(2), TimeoutReason::Certification)
                .is_empty()
        );

        // t_l with leader proposal already held does NOT Nullify (still emits summary).
        let _ = states[f_idx].vote(leader1, Vote::Notarize(c1));
        let out = states[f_idx].timeout(View::new(1), TimeoutReason::Leader);
        assert!(!has_broadcast(&out, &Vote::Nullify(round1)));

        // t_a casts Nullify when unlocked, and a second t_a does not send a duplicate Nullify.
        let out1 = states[f_idx].timeout(View::new(1), TimeoutReason::Certification);
        assert!(has_broadcast(&out1, &Vote::Nullify(round1)));
        let out2 = states[f_idx].timeout(View::new(1), TimeoutReason::Certification);
        assert!(!has_broadcast(&out2, &Vote::Nullify(round1)));

        // t_l with NO leader proposal DOES Nullify.
        let f2_idx = ((leader1.get() + 2) % 4) as usize;
        let out = states[f2_idx].timeout(View::new(1), TimeoutReason::Leader);
        assert!(has_broadcast(&out, &Vote::Nullify(round1)));
    }

    #[test]
    fn test_r7_all_guards_both_directions() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));
        let c2 = Candidate::new(round1, View::zero(), genesis.id(), digest(2));
        let leader1 = states[0].leader(View::new(1));
        let f_idx = ((leader1.get() + 1) % 4) as usize;
        let other_peers: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|&p| p.get() as usize != f_idx)
            .collect();

        let make_follower = || {
            let mut s = State::new(
                epoch,
                states[f_idx].verifier.clone(),
                states[f_idx].elector.clone(),
                genesis.clone(),
            );
            let _ = s.end_replay();
            s
        };

        // 1. Positive case: notarized(c1) and certified(c1) without own Notarize(c1) casts Finalize(c1).
        let mut s = make_follower();
        let _ = s.vote(other_peers[0], Vote::Notarized(c1.clone()));
        let _ = s.vote(other_peers[1], Vote::Notarized(c1.clone()));
        assert!(s.is_notarized(View::new(1), &c1.id()));
        // Without certified(c1), Finalize has NOT fired yet.
        assert!(
            !s.own_votes(View::new(1))
                .contains(&Vote::Finalize(c1.clone(), Signature))
        );
        let out = s.certified(round1, c1.payload, true);
        assert!(has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));

        // 2. Positive case below cv: advance to view 3 via view 2 nullification while c1 is notarized, then certify c1.
        let mut s = make_follower();
        let round2 = Round::new(epoch, View::new(2));
        let _ = s.vote(other_peers[0], Vote::Nullified(round2));
        let _ = s.vote(other_peers[1], Vote::Nullified(round2));
        assert_eq!(s.current_view(), View::new(3)); // v1 is strictly below cv!
        let _ = s.vote(other_peers[0], Vote::Notarized(c1.clone()));
        let _ = s.vote(other_peers[1], Vote::Notarized(c1.clone()));
        let out = s.certified(round1, c1.payload, true);
        assert!(has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));

        // 3. Q2(c1) via Echo WITHOUT Q1 or notarized does NOT fire Finalize(c1).
        let mut s = make_follower();
        let _ = s.vote(leader1, Vote::Notarize(c1.clone()));
        let _ = s.verified(View::new(1), c1.id(), true);
        let _ = s.vote(other_peers[1], Vote::Echo(c1.clone()));
        let _ = s.vote(other_peers[2], Vote::Echo(c1.clone()));
        // Q2(c1) triggered own Notarized(c1), but |N(c1)| = 1 < Q and |Notarize(c1)| = 2 < Q.
        let out = s.certified(round1, c1.payload, true);
        assert!(!has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));

        // 4. Own Notarize(c2) blocks Finalize(c1) even when notarized(c1) && certified(c1).
        let mut s = make_follower();
        let _ = s.vote(leader1, Vote::Notarize(c2.clone()));
        let _ = s.verified(View::new(1), c2.id(), true);
        let _ = s.vote(other_peers[0], Vote::Notarized(c1.clone()));
        let _ = s.vote(other_peers[1], Vote::Notarized(c1.clone()));
        let out = s.certified(round1, c1.payload, true);
        assert!(!has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));

        // 5. Own Nullify blocks Finalize(c1).
        let mut s = make_follower();
        let _ = s.timeout(View::new(1), TimeoutReason::Certification);
        let _ = s.vote(other_peers[0], Vote::Notarized(c1.clone()));
        let _ = s.vote(other_peers[1], Vote::Notarized(c1.clone()));
        let out = s.certified(round1, c1.payload, true);
        assert!(!has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));

        // 6. Own Nullified (WITHOUT own Nullify!) blocks Finalize(c1).
        let mut s = make_follower();
        let _ = s.vote(other_peers[0], Vote::Nullified(round1));
        let _ = s.vote(other_peers[1], Vote::Nullified(round1));
        assert!(!s.own_votes(View::new(1)).contains(&Vote::Nullify(round1)));
        assert!(s.own_votes(View::new(1)).contains(&Vote::Nullified(round1)));
        let _ = s.vote(other_peers[0], Vote::Notarized(c1.clone()));
        let _ = s.vote(other_peers[1], Vote::Notarized(c1.clone()));
        let out = s.certified(round1, c1.payload, true);
        assert!(!has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));

        // 7. With seven participants, three Notarize votes trigger Echo without reaching the
        // quorum of five. Echo(c2) alone must prevent Finalize(c1).
        let (states7, _) = make_cluster(7, epoch);
        let leader7 = states7[0].leader(View::new(1));
        let f7 = ((leader7.get() + 1) % 7) as usize;
        let peers7: Vec<Participant> = (0..7u32)
            .map(Participant::new)
            .filter(|&p| p.get() as usize != f7)
            .collect();
        let mut s7 = State::new(
            epoch,
            states7[f7].verifier.clone(),
            states7[f7].elector.clone(),
            genesis.clone(),
        );
        let _ = s7.end_replay();
        for p in &peers7[0..3] {
            let _ = s7.vote(*p, Vote::Notarize(c2.clone()));
        }
        assert!(s7.own_votes(View::new(1)).contains(&Vote::Echo(c2.clone())));
        assert!(
            !s7.own_votes(View::new(1))
                .contains(&Vote::Notarized(c2.clone()))
        );
        for p in &peers7[0..5] {
            let _ = s7.vote(*p, Vote::Notarized(c1.clone()));
        }
        let out = s7.certified(round1, c1.payload, true);
        assert!(!has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));

        // 8. Own Notarized(c2) (WITHOUT own Echo(c2)!) blocks Finalize(c1).
        let mut s = make_follower();
        let _ = s.vote(other_peers[0], Vote::Notarized(c2.clone()));
        let _ = s.vote(other_peers[1], Vote::Notarized(c2.clone()));
        assert!(!s.own_votes(View::new(1)).contains(&Vote::Echo(c2.clone())));
        assert!(s.own_votes(View::new(1)).contains(&Vote::Notarized(c2)));
        let _ = s.vote(other_peers[0], Vote::Notarized(c1.clone()));
        let _ = s.vote(other_peers[1], Vote::Notarized(c1.clone()));
        let out = s.certified(round1, c1.payload, true);
        assert!(!has_broadcast(&out, &Vote::Finalize(c1, Signature)));
    }

    #[test]
    fn test_r0_enters_none_of_many_retained_own_only_future_views() {
        // n = 7 (W = 3, Q = 5). The same three peers send Nullified for k increasing future
        // views. The node casts its own Nullified in each (4 < Q), and the peers' future-view
        // budgets move on, so the older views keep only the node's own vote and no exit. R0 must
        // enter none of them, and a fourth peer's Nullified of the newest view must make the node
        // jump over all of them. Fails if R0 enters a view without an exit, or if the exit indexes
        // and the scan of the view facts disagree.
        let epoch = Epoch::new(0);
        let (mut states, _) = make_started_cluster(7, epoch);
        let me = Participant::new(0);
        let s = &mut states[0];
        let k = 8 * FUTURE_VIEW_BUDGET as u64;
        let views: Vec<View> = (2..2 + k).map(View::new).collect();
        for &view in &views {
            let round = Round::new(epoch, view);
            for p in 1..=3 {
                let out = s.vote(Participant::new(p), Vote::Nullified(round));
                assert!(
                    !out.iter().any(|o| matches!(o, Output::Entered { .. })),
                    "{out:?}"
                );
            }
            assert!(s.own_votes(view).contains(&Vote::Nullified(round)));
            assert_eq!(s.highest_exit(), s.highest_exit_by_scan());
        }
        assert_eq!(s.current_view(), View::new(1));
        assert_eq!(s.highest_exit(), View::zero());
        assert!(s.nullified_runs.is_empty());
        assert!(s.eligible_parent_views.is_empty());

        // Every view is retained. The peers' votes remain in the newest views of their budgets.
        let budget = views.len() - FUTURE_VIEW_BUDGET;
        for (i, view) in views.iter().enumerate() {
            let votes = &s.views[view].nullified_votes;
            if i < budget {
                assert_eq!(votes, &BTreeSet::from([me]), "view {view}");
            } else {
                assert_eq!(votes.len(), 4, "view {view}");
            }
        }

        // A fourth peer's Nullified of the newest view completes Q there.
        let newest = *views.last().unwrap();
        let out = s.vote(
            Participant::new(4),
            Vote::Nullified(Round::new(epoch, newest)),
        );
        let entered: Vec<View> = out
            .iter()
            .filter_map(|o| match o {
                Output::Entered { view, .. } => Some(*view),
                _ => None,
            })
            .collect();
        assert_eq!(entered, vec![View::new(newest.get() + 1)]);
        assert_eq!(s.highest_exit(), newest);
    }

    #[test]
    fn test_exit_from_a_certified_notarization_in_both_orders() {
        // The second fact lets the node enter view 2 in either order. Replay must restore the
        // same exit.
        let epoch = Epoch::new(0);
        let round1 = Round::new(epoch, View::new(1));
        let cert = Certificate::new(4, [1, 2, 3].map(Participant::new)).unwrap();
        for notarize_first in [true, false] {
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));
            let s = &mut states[0];
            for step in 0..2 {
                if (step == 0) == notarize_first {
                    for p in 1..=3 {
                        let _ = s.vote(Participant::new(p), Vote::Notarized(c1.clone()));
                    }
                    assert!(s.is_notarized(View::new(1), &c1.id()));
                } else {
                    let _ = s.certified(round1, c1.payload, true);
                }
                let expected = if step == 0 { 1 } else { 2 };
                assert_eq!(s.current_view(), View::new(expected));
                s.check_exit_index();
            }
            assert_eq!(s.highest_exit(), View::new(1));

            let notarized = Record::Notarized {
                candidate: c1.clone(),
                signers: cert.clone(),
            };
            let certified = Record::Certified {
                round: round1,
                payload: c1.payload,
                success: true,
            };
            let journal = if notarize_first {
                [notarized, certified]
            } else {
                [certified, notarized]
            };
            let mut node = State::new(
                epoch,
                states[0].verifier.clone(),
                states[0].elector.clone(),
                genesis,
            );
            for record in journal {
                node.replay(record).unwrap();
            }
            let _ = node.end_replay();
            assert_eq!(node.current_view(), View::new(2));
            assert_eq!(node.highest_exit(), View::new(1));
        }
    }

    #[test]
    fn test_floor_that_cuts_a_nullified_run_keeps_the_end_of_the_run() {
        // Replay restores nullified views 1 to 6. A floor record at view 3 cuts the run to 4..=6,
        // the restart enters view 7, and a live nullification of view 7 extends the cut run. A
        // floor record at view 8 removes the run, and the restart enters view 9. Fails if the
        // exit index loses the end of a cut run or keeps a run at or below the floor.
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [1, 2, 3].map(Participant::new)).unwrap();
        let run = |start: u64, end: u64| BTreeMap::from([(View::new(start), View::new(end))]);
        for (floor_view, cut, entered) in [(3u64, run(4, 6), 7u64), (8, BTreeMap::new(), 9)] {
            let mut node = State::new(
                epoch,
                states[0].verifier.clone(),
                states[0].elector.clone(),
                genesis.clone(),
            );
            for v in 1..=6 {
                node.replay(Record::Nullified {
                    round: Round::new(epoch, View::new(v)),
                    signers: cert.clone(),
                })
                .unwrap();
            }
            assert_eq!(node.nullified_runs, run(1, 6));
            let floor = Candidate::new(
                Round::new(epoch, View::new(floor_view)),
                View::zero(),
                genesis.id(),
                digest(floor_view as u8),
            );
            node.replay(Record::Floor(floor)).unwrap();
            assert_eq!(node.nullified_runs, cut);
            let _ = node.end_replay();
            assert_eq!(node.current_view(), View::new(entered));
            node.check_exit_index();

            if floor_view == 3 {
                let round7 = Round::new(epoch, View::new(7));
                for p in 1..=3 {
                    let _ = node.vote(Participant::new(p), Vote::Nullified(round7));
                }
                assert_eq!(node.current_view(), View::new(8));
                assert_eq!(node.nullified_runs, run(4, 7));
                node.check_exit_index();
            }
        }
    }

    #[test]
    fn test_future_view_eviction_clears_all_sets_keeps_own_votes() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(7, epoch); // W = 3, Q = 5
        let peer = Participant::new(3);
        let round2 = Round::new(epoch, View::new(2));

        // Peers 1, 2, 3 cast Nullified(2) = W = 3 -> node 0 casts OWN Nullified(2) (total 4 < Q = 5),
        // so view 2 remains a future view (> cv = 1) while node 0 holds an own vote in it.
        let _ = states[0].vote(Participant::new(1), Vote::Nullified(round2));
        let _ = states[0].vote(Participant::new(2), Vote::Nullified(round2));
        let _ = states[0].vote(peer, Vote::Nullified(round2));
        assert_eq!(states[0].current_view(), View::new(1));
        assert!(
            states[0]
                .own_votes(View::new(2))
                .contains(&Vote::Nullified(round2))
        );

        // Use a second future view 3 where peer 3 casts Notarize, Echo, Notarized, Finalize.
        let round3 = Round::new(epoch, View::new(3));
        let c3 = Candidate::new(round3, View::zero(), genesis.id(), digest(3));
        let _ = states[0].vote(peer, Vote::Notarize(c3.clone()));
        let _ = states[0].vote(peer, Vote::Echo(c3.clone()));
        let _ = states[0].vote(peer, Vote::Notarized(c3.clone()));
        let _ = states[0].vote(peer, Vote::Finalize(c3.clone(), Signature));
        assert!(
            states[0].views[&View::new(3)].candidates[&c3.id()]
                .notarize
                .contains(&peer)
        );

        // Push 16 higher views (4..=19) from peer 3 -> evicts views 2 and 3 for peer 3.
        for v in 4..4 + FUTURE_VIEW_BUDGET as u64 {
            let _ = states[0].vote(peer, Vote::Nullify(Round::new(epoch, View::new(v))));
        }

        // View 2 retains node 0's own Nullified(2), but peer 3 is removed from every set in v2.
        assert!(
            states[0]
                .own_votes(View::new(2))
                .contains(&Vote::Nullified(round2))
        );
        assert!(
            !states[0].views[&View::new(2)]
                .nullified_votes
                .contains(&peer)
        );
        assert!(!states[0].views[&View::new(2)].senders.contains_key(&peer));
        // View 3 had no own/durable state so it is removed completely.
        assert!(!states[0].views.contains_key(&View::new(3)));
        states[0].assert_statement_finality_bounds();
    }

    #[test]
    fn test_r7_runs_for_jumped_over_view() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let s = &mut states[0];
        let r2 = Round::new(epoch, View::new(2));
        let c2 = Candidate::new(r2, View::zero(), genesis.id(), digest(2));

        let _ = s.vote(Participant::new(1), Vote::Notarized(c2.clone()));
        let _ = s.vote(Participant::new(2), Vote::Notarized(c2.clone()));
        assert!(s.is_notarized(View::new(2), &c2.id()));
        let _ = s.vote(Participant::new(1), Vote::Finalize(c2.clone(), Signature));
        let _ = s.vote(Participant::new(2), Vote::Finalize(c2.clone(), Signature));
        assert_eq!(s.current_view(), View::new(1));

        let out = s.certified(r2, c2.payload, true);
        assert_eq!(s.current_view(), View::new(3));
        assert!(
            has_broadcast(&out, &Vote::Finalize(c2.clone(), Signature)),
            "jumping over view 2 must run R7 and broadcast Finalize(c2)"
        );
        assert!(
            s.own_votes(View::new(2))
                .contains(&Vote::Finalize(c2, Signature))
        );
    }

    #[test]
    fn test_r7_runs_at_end_replay_for_view_below_cv() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let r1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(r1, View::zero(), genesis.id(), digest(1));
        let mut journal = Vec::new();
        for p in [Participant::new(1), Participant::new(2)] {
            for o in states[0].vote(p, Vote::Notarized(c1.clone())) {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }
        }
        let out = states[0].certified(r1, c1.payload, true);
        let first_rec = out
            .into_iter()
            .find_map(|o| match o {
                Output::Record(r) => Some(r),
                _ => None,
            })
            .unwrap();
        assert!(matches!(first_rec, Record::Certified { .. }));
        journal.push(first_rec);

        let mut s2 = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for rec in journal {
            s2.replay(rec).unwrap();
        }
        let out = s2.end_replay();
        assert_eq!(s2.current_view(), View::new(2));
        assert!(
            has_broadcast(&out, &Vote::Finalize(c1, Signature)),
            "end_replay must run R7 for restored view 1 below cv"
        );
    }

    #[test]
    fn test_statement_floor_reevaluates_r1_and_r2_without_entering_view() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let leader3 = states[0].leader(View::new(3));
        let l3_idx = leader3.get() as usize;
        let f3_idx = (l3_idx + 1) % 4;
        let others_for = |me: usize| -> Vec<Participant> {
            (0..4u32)
                .map(Participant::new)
                .filter(|p| p.get() as usize != me && *p != leader3)
                .collect()
        };

        let c1 = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(1),
        );
        let c3 = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(1),
            c1.id(),
            digest(3),
        );
        let r2 = Round::new(epoch, View::new(2));

        // Follower R2 case: jump to cv=3 via nullified(2), receive proposal on c1, then adopt c1.
        let f_others = others_for(f3_idx);
        let _ = states[f3_idx].vote(f_others[0], Vote::Nullified(r2));
        let _ = states[f3_idx].vote(f_others[1], Vote::Nullified(r2));
        assert_eq!(states[f3_idx].current_view(), View::new(3));
        let out = states[f3_idx].vote(leader3, Vote::Notarize(c3.clone()));
        assert!(!out.iter().any(|o| matches!(o, Output::Verify { .. })));

        let mut out = states[f3_idx].statement(f_others[0], Statement::Finalized(c1.clone()));
        out.extend(states[f3_idx].statement(f_others[1], Statement::Finalized(c1.clone())));
        assert_eq!(states[f3_idx].highest_finalized(), &c1);
        assert_eq!(states[f3_idx].current_view(), View::new(3));
        assert!(
            out.iter().any(
                |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == c3.id())
            ),
            "adopting statement floor without entering a view must re-evaluate R2"
        );

        // Leader R1 case: jump to cv=3 without parent evidence, then adopt c1.
        let l_others: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|p| p.get() as usize != l3_idx)
            .collect();
        let _ = states[l3_idx].vote(l_others[0], Vote::Nullified(r2));
        let _ = states[l3_idx].vote(l_others[1], Vote::Nullified(r2));
        assert_eq!(states[l3_idx].current_view(), View::new(3));
        let mut out = states[l3_idx].statement(l_others[0], Statement::Finalized(c1.clone()));
        out.extend(states[l3_idx].statement(l_others[1], Statement::Finalized(c1.clone())));
        assert_eq!(states[l3_idx].highest_finalized(), &c1);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Propose(ctx) if ctx.round.view() == View::new(3))),
            "adopting statement floor without entering a view must re-evaluate R1"
        );
    }

    #[test]
    fn test_certify_false_before_entry_and_on_replay_triggers_nullify() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let r1 = Round::new(epoch, View::new(1));
        let r2 = Round::new(epoch, View::new(2));
        let c2 = Candidate::new(r2, View::zero(), genesis.id(), digest(2));

        // 1. certify = false answered while view 2 is still above cv = 1.
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c2.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Notarized(c2.clone()));
        let out = states[0].certified(r2, c2.payload, false);
        assert!(!has_broadcast(&out, &Vote::Nullify(r2)));
        let mut out = states[0].vote(Participant::new(1), Vote::Nullified(r1));
        out.extend(states[0].vote(Participant::new(2), Vote::Nullified(r1)));
        assert_eq!(states[0].current_view(), View::new(2));
        assert!(
            has_broadcast(&out, &Vote::Nullify(r2)),
            "entering a view with prior certify=false must trigger Nullify"
        );

        // 2. certify = false restored from journal on restart into cv = 2.
        let mut s2 = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        s2.replay(Record::Nullified {
            round: r1,
            signers: cert,
        })
        .unwrap();
        s2.replay(Record::Certified {
            round: r2,
            payload: c2.payload,
            success: false,
        })
        .unwrap();
        let out = s2.end_replay();
        assert_eq!(s2.current_view(), View::new(2));
        assert!(
            has_broadcast(&out, &Vote::Nullify(r2)),
            "end_replay into a view with journaled certify=false must trigger Nullify"
        );
    }

    #[test]
    fn test_configured_floor_journaled_on_first_start_survives_lower_restart() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let c5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::zero(),
            genesis.id(),
            digest(5),
        );

        // First start with configured floor c5 above empty journal.
        let mut first = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            c5.clone(),
        );
        let out = first.end_replay();
        assert!(
            matches!(out.first(), Some(Output::Record(Record::Floor(candidate))) if *candidate == c5),
            "first start above journal floor must emit Record::Floor(floor) first"
        );
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Report(CertificateActivity::Finalization(_)))),
            "configured floor must not be reported on initial boot"
        );
        let journal: Vec<Record<Sha256Digest>> = out
            .into_iter()
            .filter_map(|o| match o {
                Output::Record(r) => Some(r),
                _ => None,
            })
            .collect();

        // Restarting from genesis must not lower the journaled floor.
        let mut restarted = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for rec in journal {
            restarted.replay(rec).unwrap();
        }
        let out = restarted.end_replay();
        assert_eq!(restarted.highest_finalized(), &c5);
        assert_eq!(restarted.current_view(), View::new(6));
        assert!(
            !out.iter().any(|o| matches!(
                o,
                Output::Record(Record::Floor(_) | Record::Finalized { .. })
            )),
            "second start with journal already at floor must not re-journal floor"
        );
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Report(CertificateActivity::Finalization(_)))),
            "configured floor must never be re-reported as CertificateActivity::Finalization on lower-floor restart"
        );
    }

    #[test]
    fn test_summary_fixed_priority_256_uncertified_and_half_quota_receiver() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(7, epoch);
        let cert = Certificate::new(7, [0, 1, 2, 3, 4].map(Participant::new)).unwrap();
        let make_cand = |v: u64, parent: &Candidate<Sha256Digest>, tag: u8| {
            let mut buf = [0u8; 32];
            buf[..8].copy_from_slice(&v.to_be_bytes());
            buf[8] = tag;
            Candidate::new(
                Round::new(epoch, View::new(v)),
                parent.view(),
                parent.id(),
                Sha256Digest::from(buf),
            )
        };

        // Views 6 through 279 have own `Notarized` votes. Certification fails in view 275.
        let c2 = make_cand(2, &genesis, 1);
        let c3 = make_cand(3, &c2, 1);
        let c5 = make_cand(5, &c2, 1);
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        node.replay(Record::Finalized {
            candidate: c2.clone(),
            signers: cert.clone(),
        })
        .unwrap();
        node.replay(Record::Vote(Vote::Notarized(c3))).unwrap();
        node.replay(Record::Vote(Vote::Notarized(c5.clone())))
            .unwrap();
        node.replay(Record::Vote(Vote::Finalize(c5.clone(), Signature)))
            .unwrap();
        node.replay(Record::Notarized {
            candidate: c5.clone(),
            signers: cert.clone(),
        })
        .unwrap();
        node.replay(Record::Certified {
            round: c5.round,
            payload: c5.payload,
            success: true,
        })
        .unwrap();

        let mut between = Vec::new();
        let mut cert_false_cand = None;
        for v in 6..=279u64 {
            let cv_c = make_cand(v, &c5, 1);
            node.replay(Record::Vote(Vote::Notarized(cv_c.clone())))
                .unwrap();
            node.replay(Record::Vote(Vote::Nullified(Round::new(
                epoch,
                View::new(v),
            ))))
            .unwrap();
            node.replay(Record::Nullified {
                round: Round::new(epoch, View::new(v)),
                signers: cert.clone(),
            })
            .unwrap();
            if v == 275 {
                node.replay(Record::Certified {
                    round: cv_c.round,
                    payload: cv_c.payload,
                    success: false,
                })
                .unwrap();
                cert_false_cand = Some(cv_c);
            } else {
                between.push(cv_c);
            }
        }
        let c280 = make_cand(280, &c5, 1);
        node.replay(Record::Vote(Vote::Notarize(c280.clone())))
            .unwrap();
        let _ = node.end_replay();
        assert_eq!(node.current_view(), View::new(280));
        assert_eq!(node.summary_priority_view(), View::new(5));

        let cert_false_cand = cert_false_cand.unwrap();
        let c279 = between.last().unwrap().clone();

        let mut seen = BTreeSet::new();
        for tick in 0..40 {
            let batches: Vec<Batch<Sha256Digest>> = node
                .summary_tick()
                .into_iter()
                .filter_map(|o| match o {
                    Output::BroadcastBatch(b) => Some(b),
                    _ => None,
                })
                .collect();
            assert!(!batches.is_empty());
            assert!(batches.len() <= MAX_SUMMARY_BATCHES_PER_TICK);

            // Batch 0 starts with the same prefix on every tick.
            // [Finalized(c2), newest NullifiedBitmap, own(w*=5), own(cv=280), own(cv-1=279), ...]
            let b0 = batches[0].statements();
            assert_eq!(
                b0[0],
                Statement::Finalized(c2.clone()),
                "tick {tick}: Finalized(c*) must be first"
            );
            assert!(
                matches!(b0[1], Statement::NullifiedBitmap(_)),
                "tick {tick}: newest NullifiedBitmap must be second"
            );
            assert_eq!(
                b0[2],
                Statement::Notarized(c5.clone()),
                "tick {tick}: own Notarized of w* must be third"
            );
            assert_eq!(
                b0[3],
                Statement::Finalize(c5.clone(), Signature),
                "tick {tick}: own Finalize of w* must follow Notarized of w*"
            );
            assert_eq!(
                b0[4],
                Statement::Notarize(c280.clone()),
                "tick {tick}: own votes of stuck cv must follow w*"
            );
            assert_eq!(
                b0[5],
                Statement::Notarized(c279.clone()),
                "tick {tick}: own votes of cv-1 must follow cv"
            );

            // Half-quota receiver admits only the first half of emitted batches.
            let admit = (batches.len() / 2).max(1);
            for b in &batches {
                for s in b.statements() {
                    assert_ne!(
                        *s,
                        Statement::Notarized(cert_false_cand.clone()),
                        "own Notarized for certify=false candidate must be omitted"
                    );
                }
            }
            for b in batches.into_iter().take(admit) {
                for s in b.into_statements() {
                    if let Statement::Notarized(c) = s {
                        seen.insert(c.view());
                    }
                }
            }
        }
        assert!(
            seen.contains(&View::new(3)),
            "view < w* must rotate and reach half-quota receiver"
        );
        for c in &between {
            assert!(
                seen.contains(&c.view()),
                "view {} between w* and cv was truncated or starved under half-quota receiver",
                c.view()
            );
        }

        // 2. Half-quota receiver when total statements are in 65..=128 (2 batches -> admits only 1!).
        let mut node2 = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        node2
            .replay(Record::Finalized {
                candidate: c2.clone(),
                signers: cert.clone(),
            })
            .unwrap();
        let mut mid = Vec::new();
        for v in 3..=95u64 {
            let c = make_cand(v, &c2, 2);
            node2
                .replay(Record::Vote(Vote::Notarized(c.clone())))
                .unwrap();
            node2
                .replay(Record::Nullified {
                    round: Round::new(epoch, View::new(v)),
                    signers: cert.clone(),
                })
                .unwrap();
            mid.push(c);
        }
        let _ = node2.end_replay();
        let mut seen2 = BTreeSet::new();
        for _ in 0..20 {
            let batches: Vec<Batch<Sha256Digest>> = node2
                .summary_tick()
                .into_iter()
                .filter_map(|o| match o {
                    Output::BroadcastBatch(b) => Some(b),
                    _ => None,
                })
                .collect();
            let admit = (batches.len() / 2).max(1);
            for b in batches.into_iter().take(admit) {
                for s in b.into_statements() {
                    if let Statement::Notarized(c) = s {
                        seen2.insert(c.view());
                    }
                }
            }
        }
        for c in &mid {
            assert!(
                seen2.contains(&c.view()),
                "2-batch half-quota receiver missed view {}",
                c.view()
            );
        }
    }

    #[test]
    fn test_end_replay_rereports_notarization_certification_and_nullification() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let c1 = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(1),
        );
        let c2 = Candidate::new(
            Round::new(epoch, View::new(2)),
            View::new(1),
            c1.id(),
            digest(2),
        );
        let r3 = Round::new(epoch, View::new(3));

        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            c1.clone(),
        );
        // Replay excludes view 1 at the configured floor.
        node.replay(Record::Notarized {
            candidate: c1.clone(),
            signers: cert.clone(),
        })
        .unwrap();
        node.replay(Record::Certified {
            round: c1.round,
            payload: c1.payload,
            success: true,
        })
        .unwrap();
        // Replaying a second receipt for the same candidate keeps the first signer set.
        node.replay(Record::Notarized {
            candidate: c2.clone(),
            signers: cert.clone(),
        })
        .unwrap();
        node.replay(Record::Notarized {
            candidate: c2.clone(),
            signers: Certificate::new(4, [1, 2, 3].map(Participant::new)).unwrap(),
        })
        .unwrap();
        node.replay(Record::Certified {
            round: c2.round,
            payload: c2.payload,
            success: true,
        })
        .unwrap();
        node.replay(Record::Nullified {
            round: r3,
            signers: cert.clone(),
        })
        .unwrap();

        let reports: Vec<_> = node
            .end_replay()
            .into_iter()
            .filter_map(|o| match o {
                Output::Report(activity) => Some(activity),
                _ => None,
            })
            .collect();
        assert!(matches!(
            reports.as_slice(),
            [CertificateActivity::Notarization(n), CertificateActivity::Certification(c), CertificateActivity::Nullification(null)]
                if n.view() == c2.view() && n.certificate == cert
                    && c.view() == c2.view() && c.certificate == cert && null.round == r3
        ));
    }

    #[test]
    fn test_terminal_view_inputs_leave_state_unchanged() {
        // At n = 2 and 3, W = 1, so one accepted statement or vote at u64::MAX would take effect.
        let epoch = Epoch::new(0);
        let max = Round::new(epoch, View::new(u64::MAX));
        let assert_unchanged = |node: &TestState, genesis: &Candidate<Sha256Digest>| {
            assert_eq!(node.highest_finalized(), genesis);
            assert_eq!(node.current_view(), View::new(1));
            assert!(!node.views.contains_key(&max.view()));
            assert!(node.future_views.values().all(|views| views.is_empty()));
            assert!(node.sender_finalized.is_empty());
            assert!(node.finalized_stmt_index.is_empty());
        };
        for n in [2u32, 3] {
            let (mut states, genesis) = make_started_cluster(n, epoch);
            let c_max = Candidate::new(max, View::zero(), genesis.id(), digest(9));
            let out = states[0].statement(Participant::new(1), Statement::Finalized(c_max));
            assert!(out.is_empty(), "{out:?}");
            assert_unchanged(&states[0], &genesis);

            let (mut states, genesis) = make_started_cluster(n, epoch);
            for p in 1..n {
                let out = states[0].vote(Participant::new(p), Vote::Nullified(max));
                assert!(out.is_empty(), "{out:?}");
            }
            assert_unchanged(&states[0], &genesis);
        }
    }

    /// Starts four nodes at a configured floor at `floor_view` (a candidate on genesis) and
    /// returns them, the floor, and the outputs of each start.
    fn start_at_floor(
        floor_view: u64,
    ) -> (Vec<TestState>, Candidate<Sha256Digest>, Vec<TestOutputs>) {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let floor = Candidate::new(
            Round::new(epoch, View::new(floor_view)),
            View::zero(),
            genesis.id(),
            digest(7),
        );
        let mut nodes = Vec::new();
        let mut outs = Vec::new();
        for s in states {
            let mut node = State::new(epoch, s.verifier, s.elector, floor.clone());
            outs.push(node.end_replay());
            nodes.push(node);
        }
        (nodes, floor, outs)
    }

    /// Checks that view `u64::MAX` is terminal at `node`, which must be in it. `out` holds
    /// every output of the node since it started. The check fires both timers, stale
    /// application callbacks and a summary tick. It requires no request, vote or record for
    /// `u64::MAX`, a decodable form of every record, vote and batch, and a summary that starts
    /// with `Finalized` of the floor. It then restarts the node from the decoded records,
    /// checks the restarted node the same way, and returns it.
    fn assert_terminal<F: Finalizer>(
        node: &mut AnyState<F>,
        out: Vec<Output<PublicKey, Sha256Digest, F>>,
    ) -> AnyState<F> {
        fn check<F: Finalizer>(
            node: &mut AnyState<F>,
            mut out: Vec<Output<PublicKey, Sha256Digest, F>>,
        ) -> Vec<Record<Sha256Digest, F::WireSignature, F::Certificate>> {
            let last = View::new(u64::MAX);
            let round = Round::new(node.epoch, last);
            assert_eq!(node.current_view(), last);
            out.extend(node.timeout(last, TimeoutReason::Leader));
            out.extend(node.timeout(last, TimeoutReason::Certification));
            out.extend(node.proposed(last, Some(digest(0xEE))));
            out.extend(node.proposed(last, None));
            out.extend(node.verified(last, Id::ZERO, true));
            out.extend(node.verified(last, Id::ZERO, false));
            out.extend(node.certified(round, digest(0xEE), false));
            let summary = node.summary_tick();
            let Some(Output::BroadcastBatch(first)) = summary.first() else {
                panic!("summary must carry a batch: {summary:?}");
            };
            assert_eq!(
                first.statements()[0],
                Statement::Finalized(node.highest_finalized().clone())
            );
            out.extend(summary);

            let cfg = (
                node.verifier.participants().len(),
                node.verifier.finalizer().certificate_codec_config(),
            );
            let decode_batch = |batch: &Batch<Sha256Digest, F::WireSignature>| {
                let decoded = Batch::<Sha256Digest, F::WireSignature>::decode_cfg(
                    batch.encode(),
                    &MAX_BATCH_SIZE,
                )
                .expect("batch decodes");
                assert_eq!(&decoded, batch);
            };
            let mut records = Vec::new();
            for o in &out {
                match o {
                    Output::Propose(ctx) => assert!(ctx.round.view() < last, "{o:?}"),
                    Output::Verify { context, .. } => {
                        assert!(context.round.view() < last, "{o:?}");
                    }
                    Output::Certify { round, .. } => assert!(round.view() < last, "{o:?}"),
                    Output::Record(record) => {
                        let decoded =
                            Record::<Sha256Digest, F::WireSignature, F::Certificate>::decode_cfg(
                                record.encode(),
                                &cfg,
                            )
                            .unwrap_or_else(|e| panic!("{record:?} does not decode: {e:?}"));
                        assert_eq!(&decoded, record);
                        records.push(decoded);
                    }
                    Output::Broadcast(vote) => {
                        decode_batch(&Batch::new(vec![Statement::from(vote.clone())]).unwrap());
                    }
                    Output::BroadcastFinalized(c) => assert!(c.view() < last, "{o:?}"),
                    Output::BroadcastBatch(batch) => decode_batch(batch),
                    _ => {}
                }
            }
            assert!(node.own_votes(last).is_empty());
            // The last real view is the highest exit, below cv, so R0 enters nothing.
            assert_eq!(node.highest_exit(), View::new(u64::MAX - 1));
            records
        }

        let records = check(node, out);
        let genesis = Candidate::genesis(node.epoch, digest(0));
        let mut restarted = State::from_resolved_floor(
            node.epoch,
            node.verifier.clone(),
            node.elector.clone(),
            genesis,
            None,
            F::generator(&mut ChaCha8Rng::seed_from_u64(u64::MAX)),
        );
        for record in records {
            restarted.replay(record).unwrap();
        }
        let out = restarted.end_replay();
        check(&mut restarted, out);
        assert_eq!(restarted.highest_finalized(), node.highest_finalized());
        restarted
    }

    #[test]
    fn test_last_view_floor_at_max_minus_one_is_terminal() {
        let (mut nodes, floor, mut outs) = start_at_floor(u64::MAX - 1);
        let leader = nodes[0].leader(View::new(u64::MAX)).get() as usize;
        let follower = (leader + 1) % nodes.len();
        for idx in [leader, follower] {
            assert!(
                outs[idx]
                    .iter()
                    .any(|o| matches!(o, Output::Record(r) if *r == Record::Floor(floor.clone())))
            );
            let out = std::mem::take(&mut outs[idx]);
            assert_terminal(&mut nodes[idx], out);
        }
    }

    #[test]
    fn test_last_view_floor_at_max_minus_two_votes_in_last_real_view() {
        let last_real = View::new(u64::MAX - 1);
        let (mut nodes, floor, outs) = start_at_floor(u64::MAX - 2);
        let leader = nodes[0].leader(last_real).get() as usize;
        let (follower, other) = ((leader + 1) % 4, (leader + 2) % 4);

        // The leader proposes on the floor and casts Notarize.
        let ctx = outs[leader]
            .iter()
            .find_map(|o| match o {
                Output::Propose(ctx) => Some(ctx.clone()),
                _ => None,
            })
            .expect("leader proposes in the last real view");
        assert_eq!(ctx.round.view(), last_real);
        assert_eq!(ctx.parent, (floor.view(), floor.payload));
        let out = nodes[leader].proposed(last_real, Some(digest(0x51)));
        let c = out
            .iter()
            .find_map(|o| match o {
                Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                _ => None,
            })
            .expect("leader casts Notarize");

        // A follower verifies the proposal and votes for it. Another one nullifies on timeout.
        let out = nodes[follower].vote(Participant::new(leader as u32), Vote::Notarize(c.clone()));
        assert!(
            out.iter().any(
                |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == c.id())
            )
        );
        let out = nodes[follower].verified(last_real, c.id(), true);
        assert!(has_broadcast(&out, &Vote::Notarize(c)));
        let out = nodes[other].timeout(last_real, TimeoutReason::Certification);
        assert!(has_broadcast(
            &out,
            &Vote::Nullify(Round::new(Epoch::new(0), last_real))
        ));
    }

    #[test]
    fn test_last_view_entered_from_decision_nullification_and_certified_notarization() {
        let last_real = View::new(u64::MAX - 1);
        let round = Round::new(Epoch::new(0), last_real);
        for route in 0..3 {
            let (mut nodes, floor, mut outs) = start_at_floor(u64::MAX - 2);
            // The node leads view u64::MAX and follows the leader of the last real view.
            let me = nodes[0].leader(View::new(u64::MAX)).get() as usize;
            let leader = nodes[0].leader(last_real);
            let peers: Vec<Participant> = (0..4u32)
                .filter(|&p| p as usize != me)
                .map(Participant::new)
                .collect();
            let c = Candidate::new(round, floor.view(), floor.id(), digest(0x61));
            let mut out = std::mem::take(&mut outs[me]);
            let node = &mut nodes[me];
            match route {
                0 => {
                    for &p in &peers {
                        out.extend(node.vote(p, Vote::Finalize(c.clone(), Signature)));
                    }
                }
                1 => {
                    for &p in &peers {
                        out.extend(node.vote(p, Vote::Nullified(round)));
                    }
                }
                _ => {
                    out.extend(node.vote(leader, Vote::Notarize(c.clone())));
                    out.extend(node.verified(last_real, c.id(), true));
                    for &p in &peers {
                        out.extend(node.vote(p, Vote::Notarized(c.clone())));
                    }
                    assert!(out.iter().any(|o| matches!(
                        o,
                        Output::Certify { round: r, payload: p } if *r == round && *p == c.payload
                    )));
                    out.extend(node.certified(round, c.payload, true));
                    assert_eq!(node.current_view(), View::new(u64::MAX));
                    assert_eq!(node.highest_finalized(), &floor);

                    // The remaining Finalize votes still decide the last real view.
                    for &p in &peers[..2] {
                        out.extend(node.vote(p, Vote::Finalize(c.clone(), Signature)));
                    }
                }
            }
            let decided = if route == 1 { &floor } else { &c };
            assert_eq!(node.highest_finalized(), decided);
            assert_terminal(node, out);
        }
    }

    #[test]
    fn test_last_view_entered_by_finalized_statements() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_cluster(4, epoch);
        let me = states[0].leader(View::new(u64::MAX)).get() as usize;
        let node = &mut states[me];
        let mut out = node.end_replay();
        let c = Candidate::new(
            Round::new(epoch, View::new(u64::MAX - 1)),
            View::zero(),
            genesis.id(),
            digest(0x71),
        );
        for p in (0..4u32).filter(|&p| p as usize != me).take(2) {
            out.extend(node.statement(Participant::new(p), Statement::Finalized(c.clone())));
        }
        assert_eq!(node.highest_finalized(), &c);
        assert!(out.iter().any(
            |o| matches!(o, Output::Record(Record::Finalized { candidate, .. }) if *candidate == c)
        ));
        assert_terminal(node, out);
    }

    /// Returns the records among `outputs`, in order.
    fn records<F: Finalizer>(
        outputs: Vec<Output<PublicKey, Sha256Digest, F>>,
    ) -> Vec<Record<Sha256Digest, F::WireSignature, F::Certificate>> {
        outputs
            .into_iter()
            .filter_map(|o| match o {
                Output::Record(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// Restarts `node` at a genesis floor from `journal` and journals the outputs of the start.
    fn restart_from(node: &TestState, journal: &mut Vec<Record<Sha256Digest>>) -> TestState {
        let genesis = Candidate::genesis(node.epoch, digest(0));
        let mut fresh = State::new(
            node.epoch,
            node.verifier.clone(),
            node.elector.clone(),
            genesis,
        );
        for record in journal.iter() {
            fresh.replay(record.clone()).unwrap();
        }
        let out = fresh.end_replay();
        journal.extend(records(out));
        fresh
    }

    /// Returns the journals that a crash in a turn with `records` can leave. The actor appends
    /// the records in output order and syncs a section before it appends to another, so a crash
    /// keeps a prefix of them.
    fn crash_prefixes<R: Clone>(journal: &[R], records: &[R]) -> Vec<Vec<R>> {
        (0..=records.len())
            .map(|k| journal.iter().chain(&records[..k]).cloned().collect())
            .collect()
    }

    #[test]
    fn test_crash_prefix_that_keeps_an_echo_keeps_the_entry_of_its_view() {
        // n = 6: Q = 5, W = 2. Z leads view 2. One batch from Z exits view 1 and makes W
        // Notarize(c) in view 2, so the node echoes c in the same turn. Every crash prefix that
        // keeps Echo(c) keeps the exit of view 1, so the restart enters view 2, where future-view
        // eviction never removes the restored trigger of Z. The test fails if the state emits
        // the Echo record before the exit record.
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(6, epoch);
        let v1 = Round::new(epoch, View::new(1));
        let v2 = Round::new(epoch, View::new(2));
        let z = states[0].leader(v2.view());
        let h = (z.get() as usize + 1) % 6;
        let honest: Vec<Participant> = (0..6u32)
            .map(Participant::new)
            .filter(|p| *p != z && p.get() as usize != h)
            .collect();
        let c = Candidate::new(v2, View::zero(), genesis.id(), digest(0x80));
        let rival = Candidate::new(v2, View::zero(), genesis.id(), digest(0x81));

        let mut journal = Vec::new();
        let mut node = restart_from(&states[h], &mut journal);
        let mut out = node.vote(honest[0], Vote::Notarize(c.clone()));
        for &p in &honest[..3] {
            out.extend(node.vote(p, Vote::Nullified(v1)));
        }
        journal.extend(records(out));
        assert_eq!(node.current_view(), View::new(1));
        let batch = Batch::new(vec![
            Statement::Nullified(v1),
            Statement::Notarize(c.clone()),
        ])
        .unwrap();
        let turn = records(node.batch(z, batch));
        assert_eq!(node.current_view(), v2.view());
        assert!(
            turn.iter()
                .any(|r| matches!(r, Record::Echo { candidate, .. } if *candidate == c))
        );

        let mut echo_kept = 0;
        for mut crashed in crash_prefixes(&journal, &turn) {
            let echoes: Vec<View> = crashed
                .iter()
                .filter_map(|r| match r {
                    Record::Echo { candidate, .. } => Some(candidate.view()),
                    _ => None,
                })
                .collect();
            let mut restarted = restart_from(&states[h], &mut crashed);
            for view in &echoes {
                assert!(*view <= restarted.current_view(), "{crashed:?}");
            }
            if echoes.is_empty() {
                continue;
            }
            echo_kept += 1;

            // Z cannot evict view 2, and its rival first vote is a fault.
            for v in 3..3 + FUTURE_VIEW_BUDGET as u64 {
                let _ = restarted.vote(z, Vote::Nullify(Round::new(epoch, View::new(v))));
            }
            let out = restarted.vote(z, Vote::Notarize(rival.clone()));
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Block { sender, reason: BlockReason::ConflictingNotarize } if *sender == z
            )));
        }
        assert!(echo_kept > 0);
    }

    /// Returns the positions in `records` where the actor syncs one section before it appends the
    /// first record of another.
    fn section_switches(records: &[Record<Sha256Digest>]) -> Vec<usize> {
        (1..records.len())
            .filter(|&k| section(records[k - 1].view()) != section(records[k].view()))
            .collect()
    }

    /// Replays `journal` as the actor reads it, by section
    /// and in write order within a section.
    fn restart_in_section_order(node: &TestState, journal: &[Record<Sha256Digest>]) -> TestState {
        let mut ordered = journal.to_vec();
        ordered.sort_by_key(|r| section(r.view()));
        let genesis = Candidate::genesis(node.epoch, digest(0));
        let mut fresh = State::new(
            node.epoch,
            node.verifier.clone(),
            node.elector.clone(),
            genesis,
        );
        for record in ordered {
            fresh.replay(record).unwrap();
        }
        let _ = fresh.end_replay();
        fresh
    }

    #[test]
    fn test_ascending_bitmap_burst_crosses_sections_and_restarts_at_each_switch() {
        // n = 4: Q = 3, W = 2. The node sits in view 5,000 above a genesis floor. Two peers state
        // Nullified for views 1 to 4,096, so one turn journals an own Nullified vote and a
        // receipt for each view in ascending order across five sections. A crash at each section
        // switch keeps the records of the earlier sections, and the restart restores exactly
        // those. Fails if the turn writes a section twice or if replay in section order loses a
        // kept record.
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [1, 2, 3].map(Participant::new)).unwrap();
        let tip = Candidate::new(
            Round::new(epoch, View::new(4_999)),
            View::zero(),
            genesis.id(),
            digest(9),
        );
        let mut journal = vec![
            Record::Notarized {
                candidate: tip.clone(),
                signers: cert,
            },
            Record::Certified {
                round: tip.round,
                payload: tip.payload,
                success: true,
            },
        ];
        let mut node = restart_from(&states[0], &mut journal);
        assert_eq!(node.current_view(), View::new(5_000));
        let bitmap = NullifiedBitmap::new(epoch, View::new(1), BitMap::ones(4_096)).unwrap();
        let _ = node.statement(
            Participant::new(1),
            Statement::NullifiedBitmap(bitmap.clone()),
        );
        let turn = records(node.statement(Participant::new(2), Statement::NullifiedBitmap(bitmap)));
        assert_eq!(turn.len(), 2 * 4_096);
        assert!(turn.windows(2).all(|w| w[0].view() <= w[1].view()));
        let switches = section_switches(&turn);
        assert_eq!(switches.len(), 4);

        for k in switches.into_iter().chain([0, turn.len()]) {
            let crashed: Vec<_> = journal.iter().chain(&turn[..k]).cloned().collect();
            let restarted = restart_in_section_order(&states[0], &crashed);
            assert_eq!(restarted.current_view(), View::new(5_000));
            let kept: BTreeSet<View> = turn[..k]
                .iter()
                .filter_map(|r| match r {
                    Record::Vote(Vote::Nullified(round)) => Some(round.view()),
                    _ => None,
                })
                .collect();
            let restored: BTreeSet<View> = restarted
                .views
                .iter()
                .filter(|(_, vs)| vs.own.nullified)
                .map(|(&v, _)| v)
                .collect();
            assert_eq!(restored, kept, "crash after {k} records");
        }
    }

    #[test]
    fn test_descending_statement_walk_crosses_sections_and_restarts_at_each_switch() {
        // n = 4: Q = 3, W = 2. The node holds a chain c1..c2100 with one Notarized supporter each
        // and sits in view 2,101. One Finalized(c2100) statement adds a second supporter to every
        // ancestor, so one turn journals own Notarized votes and receipts highest view first
        // across three sections. A crash at each section switch keeps the records of the higher
        // sections, and the restart restores exactly those. Fails if the turn writes a section
        // twice or if replay in section order loses a kept record.
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let len = 2_100u64;
        let bitmap = NullifiedBitmap::new(epoch, View::new(1), BitMap::ones(len)).unwrap();
        let mut journal = Vec::new();
        for p in [1u32, 2] {
            journal.extend(records(states[0].statement(
                Participant::new(p),
                Statement::NullifiedBitmap(bitmap.clone()),
            )));
        }
        assert_eq!(states[0].current_view(), View::new(len + 1));
        let mut chain = Vec::new();
        let mut parent = genesis;
        for v in 1..=len {
            let c = Candidate::new(
                Round::new(epoch, View::new(v)),
                parent.view(),
                parent.id(),
                digest((v % 251) as u8),
            );
            journal.extend(records(
                states[0].vote(Participant::new(1), Vote::Notarized(c.clone())),
            ));
            chain.push(c.clone());
            parent = c;
        }
        let tip = chain.last().unwrap().clone();
        let turn = records(states[0].statement(Participant::new(2), Statement::Finalized(tip)));
        let own: Vec<View> = turn
            .iter()
            .filter_map(|r| match r {
                Record::Vote(Vote::Notarized(c)) => Some(c.view()),
                _ => None,
            })
            .collect();
        assert_eq!(own.len(), len as usize);
        assert!(own.windows(2).all(|w| w[0] > w[1]), "highest view first");
        let switches = section_switches(&turn);
        assert_eq!(switches.len(), 2);

        for k in switches.into_iter().chain([0, turn.len()]) {
            let crashed: Vec<_> = journal.iter().chain(&turn[..k]).cloned().collect();
            let restarted = restart_in_section_order(&states[0], &crashed);
            assert_eq!(restarted.current_view(), View::new(len + 1));
            for (i, c) in chain.iter().enumerate() {
                let kept = turn[..k]
                    .iter()
                    .any(|r| matches!(r, Record::Vote(Vote::Notarized(n)) if n == c));
                let restored = restarted
                    .own_votes(c.view())
                    .contains(&Vote::Notarized(c.clone()));
                assert_eq!(restored, kept, "crash after {k} records, view {}", i + 1);
            }
        }
    }

    #[test]
    fn test_replay_keeps_no_fact_below_its_floor() {
        // One journal section holds the Notarized, Certified and Nullified records of views 5 and
        // 6, then the floor c8, then the same records again and a Finalized record of view 5.
        // Replay keeps none of them. The floor record drops the earlier ones, and the later ones
        // stay out. Fails if replay holds the facts of the up to 1,023 lower views that share the
        // floor's section.
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [1, 2, 3].map(Participant::new)).unwrap();
        let c5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::zero(),
            genesis.id(),
            digest(5),
        );
        let c8 = Candidate::new(
            Round::new(epoch, View::new(8)),
            c5.view(),
            c5.id(),
            digest(8),
        );
        let stale = [
            Record::Notarized {
                candidate: c5.clone(),
                signers: cert.clone(),
            },
            Record::Certified {
                round: c5.round,
                payload: c5.payload,
                success: true,
            },
            Record::Nullified {
                round: Round::new(epoch, View::new(6)),
                signers: cert.clone(),
            },
        ];
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for record in stale.iter().cloned() {
            node.replay(record).unwrap();
        }
        assert!(node.is_notarized(c5.view(), &c5.id()));
        node.replay(Record::Finalized {
            candidate: c8.clone(),
            signers: cert.clone(),
        })
        .unwrap();
        for record in stale {
            node.replay(record).unwrap();
        }
        node.replay(Record::Finalized {
            candidate: c5,
            signers: cert,
        })
        .unwrap();
        assert_eq!(node.highest_finalized(), &c8);
        assert_eq!(node.views.keys().copied().collect::<Vec<_>>(), [c8.view()]);
        assert!(node.replayed_nullifications.is_empty());
        assert_eq!(
            node.replayed_finalizations.keys().collect::<Vec<_>>(),
            [&c8.view()]
        );
    }

    #[test]
    fn test_replay_in_write_order_restores_no_stale_vote_or_report_below_the_floor() {
        // One journal section holds the own votes and receipts of views 5
        // and 6 and an own vote of view 9, then the floor c8 decided by statements, then an own
        // vote of view 10. Records below the floor share the floor's section. Fails if a record
        // below the restored floor revives a vote or a report, or if the configured floor
        // decides which records count.
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [1, 2, 3].map(Participant::new)).unwrap();
        let chain = |view: u64, parent: &Candidate<Sha256Digest>| {
            Candidate::new(
                Round::new(epoch, View::new(view)),
                parent.view(),
                parent.id(),
                digest(view as u8),
            )
        };
        let c4 = chain(4, &genesis);
        let c5 = chain(5, &c4);
        let c8 = chain(8, &c5);
        let c9 = chain(9, &c8);
        let c12 = chain(12, &c9);
        let journal = vec![
            Record::Vote(Vote::Notarize(c5.clone())),
            Record::Notarized {
                candidate: c5.clone(),
                signers: cert.clone(),
            },
            Record::Certified {
                round: c5.round,
                payload: c5.payload,
                success: true,
            },
            Record::Vote(Vote::Nullified(Round::new(epoch, View::new(6)))),
            Record::Nullified {
                round: Round::new(epoch, View::new(6)),
                signers: cert.clone(),
            },
            Record::Vote(Vote::Notarize(c9.clone())),
            Record::Finalized {
                candidate: c8.clone(),
                signers: cert,
            },
            Record::Vote(Vote::Nullified(Round::new(epoch, View::new(10)))),
        ];
        let restart = |configured: &Candidate<Sha256Digest>, journal: &[Record<Sha256Digest>]| {
            let mut node = State::new(
                epoch,
                states[0].verifier.clone(),
                states[0].elector.clone(),
                configured.clone(),
            );
            for record in journal {
                node.replay(record.clone()).unwrap();
            }
            let out = node.end_replay();
            (node, out)
        };
        let report_views = |out: &[Output<PublicKey, Sha256Digest>]| -> Vec<View> {
            out.iter()
                .filter_map(|o| match o {
                    Output::Report(activity) => Some(activity.view()),
                    _ => None,
                })
                .collect()
        };

        // A configured floor below the journal floor, inside the same range, or equal to it.
        for configured in [genesis.clone(), c4, c8.clone()] {
            let (node, out) = restart(&configured, &journal);
            assert_eq!(node.highest_finalized(), &c8);
            assert!(node.own_votes(View::new(5)).is_empty());
            assert!(node.own_votes(View::new(6)).is_empty());
            assert!(
                node.own_votes(View::new(9))
                    .contains(&Vote::Notarize(c9.clone()))
            );
            assert!(
                report_views(&out).iter().all(|v| *v >= c8.view()),
                "{out:?}"
            );
            assert!(records(out.clone()).is_empty());
            assert!(
                out.iter()
                    .any(|o| matches!(o, Output::Pruned(v) if *v == c8.view()))
            );
            assert_eq!(node.current_view(), View::new(9));
        }

        // A configured floor above the journal floor is journaled first, before any other
        // effect, and a later restart with a lower configured floor keeps it.
        let (node, out) = restart(&c12, &journal);
        assert_eq!(node.highest_finalized(), &c12);
        assert!(
            matches!(out.first(), Some(Output::Record(r)) if *r == Record::Floor(c12.clone())),
            "{out:?}"
        );
        assert!(report_views(&out).is_empty(), "{out:?}");
        let mut after = journal;
        after.extend(records(out));
        let (node, out) = restart(&genesis, &after);
        assert_eq!(node.highest_finalized(), &c12);
        assert!(node.own_votes(View::new(9)).is_empty());
        assert!(node.own_votes(View::new(10)).is_empty());
        assert!(records(out.clone()).is_empty());
        assert!(report_views(&out).is_empty(), "{out:?}");
    }

    #[test]
    fn test_repeated_statement_walk_bound_and_r2_over_a_long_nullified_run() {
        let epoch = Epoch::new(0);
        let len = 2000u64;
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let s = &mut states[0];

        // Build a 2000-view nullified window with a chained candidate per view.
        let mut parent = genesis;
        for v in 1..=len {
            let r = Round::new(epoch, View::new(v));
            let c = Candidate::new(r, parent.view(), parent.id(), digest((v % 251) as u8));
            let _ = s.vote(Participant::new(1), Vote::Nullified(r));
            let _ = s.vote(Participant::new(2), Vote::Nullified(r));
            let _ = s.vote(Participant::new(3), Vote::Notarized(c.clone()));
            parent = c;
        }
        assert_eq!(s.current_view(), View::new(len + 1));

        // One sender holds a disconnected Finalized statement so W = 2 senders exist.
        let h = Candidate::new(
            Round::new(epoch, View::new(len + 5)),
            View::new(len + 4),
            Id::ZERO,
            digest(8),
        );
        let _ = s.statement(Participant::new(1), Statement::Finalized(h));

        // First statement from sender 3 initializes support along the chain once.
        let d0 = Candidate::new(
            Round::new(epoch, View::new(len + 10)),
            parent.view(),
            parent.id(),
            digest(7),
        );
        let _ = s.statement(Participant::new(3), Statement::Finalized(d0));

        // Next 64 Finalized statements from sender 3 must take O(1) work each, NOT O(window).
        s.statement_walk_steps = 0;
        for i in 1..=64u64 {
            let d = Candidate::new(
                Round::new(epoch, View::new(len + 10 + i)),
                parent.view(),
                parent.id(),
                digest(7),
            );
            let _ = s.statement(Participant::new(3), Statement::Finalized(d));
        }
        assert!(
            s.statement_walk_steps <= 512,
            "64 Finalized statements did {} walk steps (must be bounded independent of window={})",
            s.statement_walk_steps,
            len
        );

        // To check ancestry under R2, the leader proposes on genesis across 2000 nullified views.
        let cv = s.current_view();
        let leader = s.leader(cv);
        let follower_idx = ((leader.get() + 1) % 4) as usize;
        let (mut states2, genesis2) = make_started_cluster(4, epoch);
        let sf = &mut states2[follower_idx];
        let peers_f: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|p| p.get() as usize != follower_idx)
            .collect();
        for v in 1..=len {
            let r = Round::new(epoch, View::new(v));
            let _ = sf.vote(peers_f[0], Vote::Nullified(r));
            let _ = sf.vote(peers_f[1], Vote::Nullified(r));
        }
        assert_eq!(sf.current_view(), cv);
        let prop = Candidate::new(
            Round::new(epoch, cv),
            View::zero(),
            genesis2.id(),
            digest(99),
        );
        let out = sf.vote(leader, Vote::Notarize(prop));
        assert!(out.iter().any(|o| matches!(o, Output::Verify { .. })));
        // One run covers all intervening views.
        assert_eq!(
            sf.nullified_runs,
            BTreeMap::from([(View::new(1), View::new(len))])
        );
    }

    fn statement_finality_aux_size(s: &TestState) -> usize {
        let sender_fin: usize = s.sender_finalized.values().map(BTreeMap::len).sum();
        let stmt_idx = s.finalized_stmt_index.len();
        let held_edges: usize = s.held_children.values().map(BTreeSet::len).sum();
        sender_fin + stmt_idx + held_edges
    }

    /// Recomputes transitive Finalized support F(c) from scratch using only currently retained
    /// Finalized statements and currently held candidate tuples above the floor.
    fn naive_statement_supporters(s: &TestState) -> BTreeMap<(View, Id), BTreeSet<Participant>> {
        let floor_view = s.highest_finalized.view();
        let mut held: BTreeMap<(View, Id), Candidate<Sha256Digest>> = BTreeMap::new();
        for (&v, vs) in &s.views {
            if v > floor_view {
                for (&id, cs) in &vs.candidates {
                    held.insert((v, id), cs.candidate.clone());
                }
            }
        }
        for (&k, entry) in &s.finalized_stmt_index {
            if k.0 > floor_view {
                held.entry(k).or_insert_with(|| entry.candidate.clone());
            }
        }
        let mut out: BTreeMap<(View, Id), BTreeSet<Participant>> = BTreeMap::new();
        for (&sender, stmts) in &s.sender_finalized {
            for &start_key in stmts.keys() {
                let mut cur = start_key;
                while cur.0 > floor_view {
                    let Some(cand) = held.get(&cur) else {
                        break;
                    };
                    out.entry(cur).or_default().insert(sender);
                    if cand.parent_view <= floor_view || cand.parent_view >= cur.0 {
                        break;
                    }
                    cur = (cand.parent_view, cand.parent_id);
                }
            }
        }
        out
    }

    #[test]
    fn test_statement_finality_survives_compaction_and_rearrival() {
        // n = 4 (W = 2), node X (index 0) at cv = 3, floor genesis, chain c3 <- d4 <- e5.
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let x = &mut states[0];
        let a = Participant::new(1);
        let b = Participant::new(2);
        let z = Participant::new(3);

        // Advance X to cv = 3 by nullifying views 1 and 2.
        for v in 1..=2u64 {
            let r = Round::new(epoch, View::new(v));
            let _ = x.vote(a, Vote::Nullified(r));
            let _ = x.vote(b, Vote::Nullified(r));
        }
        assert_eq!(x.current_view(), View::new(3));

        let c3 = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::zero(),
            genesis.id(),
            digest(3),
        );
        let d4 = Candidate::new(
            Round::new(epoch, View::new(4)),
            View::new(3),
            c3.id(),
            digest(4),
        );
        let e5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::new(4),
            d4.id(),
            digest(5),
        );

        // 1. A -> X: Notarize(c3) (only vote X holds for c3).
        let _ = x.vote(a, Vote::Notarize(c3.clone()));
        // 2. A, B, Z -> X: Notarized(d4). d4 is held in views.
        let _ = x.vote(a, Vote::Notarized(d4.clone()));
        let _ = x.vote(b, Vote::Notarized(d4.clone()));
        let _ = x.vote(z, Vote::Notarized(d4.clone()));
        // 3. A -> X: Finalized(e5). A supports e5, d4, c3 (1 < W).
        let _ = x.statement(a, Statement::Finalized(e5));
        assert_eq!(x.highest_finalized().view(), View::zero());
        // 4. certify(d4) = true: exit(4), cv = 5. View 3 is compacted and c3 is dropped.
        let _ = x.certified(d4.round, d4.payload, true);
        assert_eq!(x.current_view(), View::new(5));
        assert!(
            !x.views
                .get(&View::new(3))
                .is_some_and(|vs| vs.candidates.contains_key(&c3.id())),
            "view 3 compaction should drop c3 that only held Notarize"
        );
        // 5. B -> X: Finalize(c3) re-creates c3 in views.
        let _ = x.vote(b, Vote::Finalize(c3.clone(), Signature));
        // 6. B -> X: Finalized(c3). F(c3) = {A, B} = W and X holds c3, d4, e5.
        let _ = x.statement(b, Statement::Finalized(c3.clone()));
        assert_eq!(
            x.highest_finalized(),
            &c3,
            "c3 must be finalized when F(c3) = {{A, B}} = W after compaction and re-arrival"
        );
    }

    #[test]
    fn test_statement_finality_maps_bounded_under_eviction() {
        let epoch = Epoch::new(0);
        let (mut states, _) = make_started_cluster(4, epoch);
        let x = &mut states[0];
        let z = Participant::new(3);

        // For 10,000 iterations, Z sends Notarized(X_i) in increasing future views u_i > cv
        // with distinct unheld parent (p_i, id_i) where p_i > 2^62, then Finalized(X_i).
        let base_p = 1u64 << 62;
        for i in 1..=10_000u64 {
            let p_view = View::new(base_p + i);
            let u_view = View::new(base_p + 100_000 + i);
            let mut pid_bytes = [0u8; 32];
            pid_bytes[..8].copy_from_slice(&i.to_be_bytes());
            let parent_id = Id::new(Sha256Digest::from(pid_bytes));
            let cand = Candidate::new(
                Round::new(epoch, u_view),
                p_view,
                parent_id,
                digest((i % 251) as u8),
            );
            let _ = x.vote(z, Vote::Notarized(cand.clone()));
            let _ = x.statement(z, Statement::Finalized(cand));
        }

        x.assert_statement_finality_bounds();
        let aux = statement_finality_aux_size(x);
        assert!(
            aux <= 4 * 4 + 2 * FUTURE_VIEW_BUDGET + 16,
            "statement-finality auxiliary maps grew unboundedly to {aux} entries after 10,000 iterations"
        );
    }

    #[test]
    fn test_statement_finality_randomized_matches_spec_recomputation() {
        let epoch = Epoch::new(0);
        for &(n, seed) in &[(4u32, 11u64), (4, 22), (7, 33), (7, 44)] {
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let (mut states, genesis) = make_started_cluster(n, epoch);
            let x = &mut states[0];
            let w = x.weak_quorum();

            // Build a deeper chain/DAG across views 1..=60 so compaction, future-view
            // eviction (K = 16), statement eviction (4/sender), and re-arrival all overlap.
            let mut by_view: BTreeMap<View, Vec<Candidate<Sha256Digest>>> = BTreeMap::new();
            by_view.insert(View::zero(), vec![genesis]);
            let mut all_cands: Vec<Candidate<Sha256Digest>> = Vec::new();
            for v in 1..=60u64 {
                let mut list = Vec::new();
                for branch in 0..2u8 {
                    let parent_v = if branch == 0 {
                        View::new(v - 1)
                    } else {
                        View::new(rng.random_range(v.saturating_sub(4)..v))
                    };
                    let parents = &by_view[&parent_v];
                    let parent = &parents[rng.random_range(0..parents.len())];
                    let mut p = [0u8; 32];
                    p[..8].copy_from_slice(&v.to_be_bytes());
                    p[8] = branch;
                    p[9] = seed as u8;
                    let c = Candidate::new(
                        Round::new(epoch, View::new(v)),
                        parent.view(),
                        parent.id(),
                        Sha256Digest::from(p),
                    );
                    all_cands.push(c.clone());
                    list.push(c);
                }
                by_view.insert(View::new(v), list);
            }

            let mut next_future = 70u64;
            for step in 0..500usize {
                let sender = Participant::new(rng.random_range(1..n));
                let cv_raw = x.current_view().get();
                let floor_raw = x.highest_finalized().view().get();
                let roll = rng.random_range(0..100u8);
                if roll < 35 {
                    // Vote on a DAG candidate near the active window (encourages compaction
                    // of Notarize-only tuples and later re-arrival via Notarized/Finalize).
                    let lo = (floor_raw + 1).min(60);
                    let hi = (cv_raw + 24).min(60).max(lo);
                    let v = View::new(rng.random_range(lo..=hi));
                    let list = &by_view[&v];
                    let c = list[rng.random_range(0..list.len())].clone();
                    let vote = if v < x.current_view() {
                        if rng.random_bool(0.5) {
                            Vote::Notarized(c)
                        } else {
                            Vote::Finalize(c, Signature)
                        }
                    } else {
                        match rng.random_range(0..3u8) {
                            0 => Vote::Notarize(c),
                            1 => Vote::Echo(c),
                            _ => Vote::Notarized(c),
                        }
                    };
                    let _ = x.vote(sender, vote);
                } else if roll < 68 {
                    // Send a Finalized statement for a DAG candidate (or higher view to force
                    // statement eviction).
                    if rng.random_bool(0.75) {
                        let lo = (floor_raw + 1).min(60);
                        let hi = (cv_raw + 24).min(60).max(lo);
                        let v = View::new(rng.random_range(lo..=hi));
                        let list = &by_view[&v];
                        let c = list[rng.random_range(0..list.len())].clone();
                        let _ = x.statement(sender, Statement::Finalized(c));
                    } else {
                        next_future += 1;
                        let parent = all_cands[rng.random_range(0..all_cands.len())].clone();
                        let c = Candidate::new(
                            Round::new(epoch, View::new(next_future)),
                            parent.view(),
                            parent.id(),
                            digest((next_future % 251) as u8),
                        );
                        let _ = x.statement(sender, Statement::Finalized(c));
                    }
                } else if roll < 88 {
                    // Trigger future-view eviction for sender by pushing a higher future view.
                    next_future += 1;
                    let parent = all_cands[rng.random_range(0..all_cands.len())].clone();
                    let c = Candidate::new(
                        Round::new(epoch, View::new(next_future)),
                        parent.view(),
                        parent.id(),
                        digest((next_future % 251) as u8),
                    );
                    let _ = x.vote(sender, Vote::Notarized(c));
                } else {
                    // Trigger compaction by nullifying cv (advancing cv by 1).
                    let r = Round::new(epoch, x.current_view());
                    for p in 1..n {
                        let _ = x.vote(Participant::new(p), Vote::Nullified(r));
                    }
                }

                // Verify exact map bounds and compare against naive recomputation from scratch.
                x.assert_statement_finality_bounds();
                let naive = naive_statement_supporters(x);
                let floor_v = x.highest_finalized().view();
                for ((v, id), expected_senders) in &naive {
                    assert!(*v > floor_v);
                    // No held candidate above floor may have |F(c)| >= W unfinalized.
                    assert!(
                        expected_senders.len() < w,
                        "seed={seed} n={n} step={step}: unfinalized candidate v{v} has |F(c)|={} >= W={w}",
                        expected_senders.len()
                    );
                    // Every supporter in naive F(c) must be recorded on the held tuple.
                    if let Some(cs) = x.views.get(v).and_then(|vs| vs.candidates.get(id)) {
                        for s in expected_senders {
                            assert!(
                                cs.statement_supporters.contains(s),
                                "seed={seed} n={n} step={step}: views candidate v{v} missing supporter {s}"
                            );
                        }
                    }
                    if let Some(entry) = x.finalized_stmt_index.get(&(*v, *id)) {
                        for s in expected_senders {
                            assert!(
                                entry.supporters.contains(s),
                                "seed={seed} n={n} step={step}: stmt_index candidate v{v} missing supporter {s}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_end_replay_emits_pruned_for_restored_floor() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let c5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::zero(),
            genesis.id(),
            digest(5),
        );
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        node.replay(Record::Finalized {
            candidate: c5,
            signers: cert,
        })
        .unwrap();
        let out = node.end_replay();
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Pruned(v) if *v == View::new(5))),
            "end_replay must emit Output::Pruned for restored highest finalized view above 0"
        );
    }

    #[test]
    fn test_replay_rejects_own_echo_without_triggers() {
        // The engine journals an own Echo only as Record::Echo with its triggering voters.
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let c1 = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(1),
        );
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        assert_eq!(
            node.replay(Record::Vote(Vote::Echo(c1))),
            Err(ReplayError::EchoWithoutTriggers(View::new(1)))
        );
    }

    /// Replay rejects records from another epoch. In tracked nonzero views it also rejects own
    /// votes on a non-voter and conflicting own votes.
    #[test]
    fn test_replay_rejects_epoch_role_and_vote_conflicts() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(1));
        let c1_alt = Candidate::new(round1, View::zero(), genesis.id(), digest(2));
        let other_epoch = Candidate::new(
            Round::new(Epoch::new(1), View::new(1)),
            View::zero(),
            genesis.id(),
            digest(3),
        );
        let triggers = Certificate::new(4, [1, 2].map(Participant::new)).unwrap();
        let signer = || {
            State::new(
                epoch,
                states[0].verifier.clone(),
                states[0].elector.clone(),
                genesis.clone(),
            )
        };
        let verifier = || {
            State::new(
                epoch,
                Verifier::observer(states[0].verifier.participants().clone()),
                states[0].elector.clone(),
                genesis.clone(),
            )
        };
        let cases = [
            (
                signer(),
                None,
                Record::Vote(Vote::Notarized(other_epoch)),
                ReplayError::WrongEpoch {
                    expected: epoch,
                    got: Epoch::new(1),
                },
            ),
            (
                verifier(),
                None,
                Record::Vote(Vote::Notarize(c1.clone())),
                ReplayError::NotAVoter,
            ),
            (
                verifier(),
                None,
                Record::Echo {
                    candidate: c1.clone(),
                    triggers,
                },
                ReplayError::NotAVoter,
            ),
            (
                signer(),
                Some(Record::Vote(Vote::Notarize(c1.clone()))),
                Record::Vote(Vote::Notarize(c1_alt.clone())),
                ReplayError::ConflictingNotarize(View::new(1)),
            ),
            (
                signer(),
                Some(Record::Vote(Vote::Finalize(c1.clone(), Signature))),
                Record::Vote(Vote::Nullify(round1)),
                ReplayError::NullifyFinalizeConflict(View::new(1)),
            ),
            (
                signer(),
                Some(Record::Vote(Vote::Nullify(round1))),
                Record::Vote(Vote::Finalize(c1.clone(), Signature)),
                ReplayError::NullifyFinalizeConflict(View::new(1)),
            ),
            (
                signer(),
                Some(Record::Vote(Vote::Finalize(c1, Signature))),
                Record::Vote(Vote::Finalize(c1_alt, Signature)),
                ReplayError::ConflictingFinalize(View::new(1)),
            ),
        ];
        for (mut node, prefix, rejected, error) in cases {
            if let Some(record) = prefix {
                node.replay(record).expect("first own vote replays");
            }
            assert_eq!(node.replay(rejected), Err(error));
        }
    }

    /// A restart asks once to certify a round and payload that two notarized candidates share.
    #[test]
    fn test_restart_certifies_a_shared_round_and_payload_once() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let round2 = Round::new(epoch, View::new(2));
        let c1 = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(1),
        );
        let on_genesis = Candidate::new(round2, View::zero(), genesis.id(), digest(2));
        let on_c1 = Candidate::new(round2, View::new(1), c1.id(), digest(2));
        assert_ne!(on_genesis.id(), on_c1.id());
        let signers = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for candidate in [on_genesis, on_c1] {
            node.replay(Record::Notarized {
                candidate,
                signers: signers.clone(),
            })
            .unwrap();
        }
        let requests: Vec<_> = node
            .end_replay()
            .into_iter()
            .filter_map(|o| match o {
                Output::Certify { round, payload } => Some((round, payload)),
                _ => None,
            })
            .collect();
        assert_eq!(requests, vec![(round2, digest(2))]);
    }

    #[test]
    fn test_end_replay_reports_nothing_below_a_restored_floor() {
        // Views 2 through 5 share journal section 0. A restart from genesis must suppress reports
        // below the restored floor at view 5.
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let c2 = Candidate::new(
            Round::new(epoch, View::new(2)),
            View::zero(),
            genesis.id(),
            digest(2),
        );
        let c3 = Candidate::new(
            Round::new(epoch, View::new(3)),
            c2.view(),
            c2.id(),
            digest(3),
        );
        let c5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            c3.view(),
            c3.id(),
            digest(5),
        );
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for record in [
            Record::Finalized {
                candidate: c2,
                signers: cert.clone(),
            },
            Record::Notarized {
                candidate: c3,
                signers: cert.clone(),
            },
            Record::Certified {
                round: Round::new(epoch, View::new(3)),
                payload: digest(3),
                success: true,
            },
            Record::Nullified {
                round: Round::new(epoch, View::new(4)),
                signers: cert,
            },
            Record::Floor(c5.clone()),
        ] {
            node.replay(record).unwrap();
        }
        let out = node.end_replay();
        assert_eq!(node.highest_finalized(), &c5);
        let reports: Vec<_> = out
            .iter()
            .filter(|o| matches!(o, Output::Report(_)))
            .collect();
        assert!(reports.is_empty(), "{reports:?}");
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Pruned(v) if *v == View::new(5)))
        );
    }

    #[test]
    fn test_summary_tick_work_bounded_on_long_window() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        // Build a 4000-view stalled window with own Nullified votes across every view and
        // own Notarized on a few views.
        for v in 1..=4000u64 {
            let r = Round::new(epoch, View::new(v));
            node.replay(Record::Vote(Vote::Nullified(r))).unwrap();
            node.replay(Record::Nullified {
                round: r,
                signers: cert.clone(),
            })
            .unwrap();
            if v % 400 == 0 {
                let c = Candidate::new(r, View::zero(), genesis.id(), digest((v / 400) as u8));
                node.replay(Record::Vote(Vote::Notarized(c))).unwrap();
            }
        }
        let _ = node.end_replay();

        node.summary_scan_steps = 0;
        for _ in 0..20 {
            let batches = node.summary_tick();
            assert!(!batches.is_empty());
        }
        let avg_steps = node.summary_scan_steps / 20;
        assert!(
            avg_steps <= 128,
            "summary_tick walked {avg_steps} views per tick on a 4000-view window (must be O(what is sent))"
        );
    }

    #[test]
    fn test_summary_rotation_max_gap_bounded() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let make_cand = |v: u64, parent: &Candidate<Sha256Digest>| {
            let mut buf = [0u8; 32];
            buf[..8].copy_from_slice(&v.to_be_bytes());
            buf[8] = 0x5A;
            Candidate::new(
                Round::new(epoch, View::new(v)),
                parent.view(),
                parent.id(),
                Sha256Digest::from(buf),
            )
        };

        // Test both a non-multiple rest length (650 items across segments 0 and 2) and an exact
        // multiple of the per-tick rotating budget.
        for &(below_count, above_count) in &[(200u64, 450u64), (200u64, 550u64)] {
            let mut node = State::new(
                epoch,
                states[0].verifier.clone(),
                states[0].elector.clone(),
                genesis.clone(),
            );
            let c1 = make_cand(1, &genesis);
            node.replay(Record::Finalized {
                candidate: c1.clone(),
                signers: cert.clone(),
            })
            .unwrap();

            // Views in [2, 2 + below_count) sit below w* (segment 2).
            let w_star_v = 2 + below_count;
            let mut expected_rest = BTreeSet::new();
            for v in 2..w_star_v {
                let c = make_cand(v, &c1);
                node.replay(Record::Vote(Vote::Notarized(c))).unwrap();
                node.replay(Record::Vote(Vote::Nullified(Round::new(
                    epoch,
                    View::new(v),
                ))))
                .unwrap();
                node.replay(Record::Nullified {
                    round: Round::new(epoch, View::new(v)),
                    signers: cert.clone(),
                })
                .unwrap();
                expected_rest.insert(View::new(v));
            }

            // w* is certified so it becomes the highest eligible parent view (fixed priority).
            let c_w = make_cand(w_star_v, &c1);
            node.replay(Record::Vote(Vote::Notarized(c_w.clone())))
                .unwrap();
            node.replay(Record::Vote(Vote::Finalize(c_w.clone(), Signature)))
                .unwrap();
            node.replay(Record::Notarized {
                candidate: c_w.clone(),
                signers: cert.clone(),
            })
            .unwrap();
            node.replay(Record::Certified {
                round: c_w.round,
                payload: c_w.payload,
                success: true,
            })
            .unwrap();

            // Views in (w*, w* + above_count] sit above w* (segment 0), plus cv - 1 in fixed priority.
            let prev_cv_v = w_star_v + above_count + 1;
            for v in (w_star_v + 1)..=prev_cv_v {
                let c = make_cand(v, &c_w);
                node.replay(Record::Vote(Vote::Notarized(c))).unwrap();
                node.replay(Record::Vote(Vote::Nullified(Round::new(
                    epoch,
                    View::new(v),
                ))))
                .unwrap();
                node.replay(Record::Nullified {
                    round: Round::new(epoch, View::new(v)),
                    signers: cert.clone(),
                })
                .unwrap();
                if v < prev_cv_v {
                    expected_rest.insert(View::new(v));
                }
            }
            let cv_v = prev_cv_v + 1;
            let c_cv = make_cand(cv_v, &c_w);
            node.replay(Record::Vote(Vote::Notarize(c_cv))).unwrap();
            let _ = node.end_replay();
            assert_eq!(node.summary_priority_view(), View::new(w_star_v));
            assert_eq!(node.current_view(), View::new(cv_v));

            // The six priority statements are Finalized(c1), the newest NullifiedBitmap,
            // Notarized(w*), Finalize(w*), Notarize(cv), Notarized(cv - 1).
            let fixed_len = 6usize;
            let budget = MAX_SUMMARY_BATCHES_PER_TICK * MAX_BATCH_SIZE - fixed_len;
            let rest_len = expected_rest.len();
            let max_allowed_gap = rest_len.div_ceil(budget);

            let mut last_seen: BTreeMap<View, usize> = BTreeMap::new();
            let mut max_gap: BTreeMap<View, usize> = BTreeMap::new();

            // Run enough ticks to cover the rotating statements in batch 0, twice. The second span
            // is a batch-0-only receiver that joins after the first sweep.
            let ticks = max_allowed_gap * 25;
            for span in 0..2 {
                let mut seen_b0: BTreeSet<View> = BTreeSet::new();
                for tick in span * ticks..(span + 1) * ticks {
                    let batches: Vec<Batch<Sha256Digest>> = node
                        .summary_tick()
                        .into_iter()
                        .filter_map(|o| match o {
                            Output::BroadcastBatch(b) => Some(b),
                            _ => None,
                        })
                        .collect();
                    assert_eq!(batches.len(), MAX_SUMMARY_BATCHES_PER_TICK);
                    for (bi, batch) in batches.iter().enumerate() {
                        for stmt in batch.statements() {
                            if let Statement::Notarized(c) = stmt {
                                let v = c.view();
                                if expected_rest.contains(&v) {
                                    if let Some(prev) = last_seen.insert(v, tick) {
                                        let gap = tick - prev;
                                        let entry = max_gap.entry(v).or_insert(0);
                                        if gap > *entry {
                                            *entry = gap;
                                        }
                                    }
                                    if bi == 0 {
                                        seen_b0.insert(v);
                                    }
                                }
                            }
                        }
                    }
                }
                assert_eq!(
                    seen_b0.len(),
                    rest_len,
                    "a batch-0-only receiver joining at tick {} must observe every rotating rest item",
                    span * ticks
                );
            }

            assert_eq!(
                last_seen.len(),
                rest_len,
                "every rotating rest item must be sent"
            );
            for &v in &expected_rest {
                let gap = max_gap.get(&v).copied().unwrap_or(usize::MAX);
                assert!(
                    gap <= max_allowed_gap,
                    "rest item view {v} had gap {gap} > ceil({rest_len} / {budget}) = {max_allowed_gap}"
                );
                let tail_gap = 2 * ticks - last_seen[&v];
                assert!(
                    tail_gap <= max_allowed_gap,
                    "rest item view {v} was not re-sent within {max_allowed_gap} ticks at end (tail_gap={tail_gap})"
                );
            }
        }
    }

    #[test]
    fn test_summary_rotation_serves_batch_zero_and_packs_bitmap_chunks() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let make_cand = |v: u64| {
            let mut buf = [0u8; 32];
            buf[..8].copy_from_slice(&v.to_be_bytes());
            buf[8] = 0xA5;
            Candidate::new(
                Round::new(epoch, View::new(v)),
                View::zero(),
                genesis.id(),
                Sha256Digest::from(buf),
            )
        };
        // R9: own chunks span at most 2048 views. Packing these dense nullified views into
        // longer chunks would put more than MAX_NULLIFIED_BITMAP_VIEWS set views in batch 0.
        let chunk_span = 2048u64;
        let nullified: BTreeSet<View> = (2..=4097u64).chain(4400..=4500).map(View::new).collect();
        // A contiguous ring, and a ring whose missing view 252 falls on a window boundary.
        let contiguous: Vec<u64> = (3..=403).collect();
        let gapped: Vec<u64> = (3..=251).chain(253..=404).collect();
        for lower in [contiguous, gapped] {
            let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
            let mut node = State::new(
                epoch,
                states[0].verifier.clone(),
                states[0].elector.clone(),
                genesis.clone(),
            );

            // Floor c1, and w* = 600 notarized and certified with own Notarized and Finalize.
            node.replay(Record::Finalized {
                candidate: make_cand(1),
                signers: cert.clone(),
            })
            .unwrap();
            let c_w = make_cand(600);
            node.replay(Record::Vote(Vote::Notarized(c_w.clone())))
                .unwrap();
            node.replay(Record::Vote(Vote::Finalize(c_w.clone(), Signature)))
                .unwrap();
            node.replay(Record::Notarized {
                candidate: c_w.clone(),
                signers: cert.clone(),
            })
            .unwrap();
            node.replay(Record::Certified {
                round: c_w.round,
                payload: c_w.payload,
                success: true,
            })
            .unwrap();

            // Uncertified own Notarized votes in 99 views above w* and 401 views below it.
            let mut rest: BTreeSet<(bool, View)> = BTreeSet::new();
            for v in (601..=699u64).chain(lower.iter().copied()) {
                node.replay(Record::Vote(Vote::Notarized(make_cand(v))))
                    .unwrap();
                rest.insert((false, View::new(v)));
            }
            // Own Nullified votes fill the older buckets at 2..=2048 and 2049..=4096, which
            // rotate, and the newest bucket at 4097..=4500.
            rest.insert((true, View::new(2)));
            rest.insert((true, View::new(2049)));
            for &v in &nullified {
                node.replay(Record::Vote(Vote::Nullified(Round::new(epoch, v))))
                    .unwrap();
            }
            node.replay(Record::Nullified {
                round: Round::new(epoch, View::new(4500)),
                signers: cert,
            })
            .unwrap();
            node.replay(Record::Vote(Vote::Nullify(Round::new(
                epoch,
                View::new(4501),
            ))))
            .unwrap();
            let _ = node.end_replay();
            assert_eq!(node.current_view(), View::new(4501));
            assert_eq!(node.summary_priority_view(), View::new(600));

            // The fixed prefix holds Finalized(c1), the newest chunk, Notarized(w*), Finalize(w*),
            // and Nullify(cv). The 502 rotating statements are exactly two emissions of 251.
            let fixed_len = 5usize;
            let budget = MAX_SUMMARY_BATCHES_PER_TICK * MAX_BATCH_SIZE - fixed_len;
            assert_eq!(rest.len(), 2 * budget);
            let max_allowed_gap = rest.len().div_ceil(budget);

            let mut last_seen: BTreeMap<(bool, View), usize> = BTreeMap::new();
            let mut max_gap: BTreeMap<(bool, View), usize> = BTreeMap::new();
            let mut chunks: BTreeMap<View, Vec<View>> = BTreeMap::new();
            let ticks = 40;
            // The second span is a batch-0-only receiver that joins after the first sweep.
            for span in 0..2 {
                let mut seen_b0: BTreeSet<(bool, View)> = BTreeSet::new();
                for tick in span * ticks..(span + 1) * ticks {
                    let batches: Vec<Batch<Sha256Digest>> = node
                        .summary_tick()
                        .into_iter()
                        .filter_map(|o| match o {
                            Output::BroadcastBatch(b) => Some(b),
                            _ => None,
                        })
                        .collect();
                    assert_eq!(batches.len(), MAX_SUMMARY_BATCHES_PER_TICK);
                    assert!(
                        matches!(
                            &batches[0].statements()[1],
                            Statement::NullifiedBitmap(bm) if bm.end_view() == View::new(4500)
                        ),
                        "tick {tick}: the newest chunk must stay second in batch 0"
                    );
                    for (bi, batch) in batches.iter().enumerate() {
                        // The wire codec decodes every batch, which checks its bitmap budget.
                        let decoded =
                            Batch::<Sha256Digest>::decode_cfg(batch.encode(), &MAX_BATCH_SIZE)
                                .expect("summary batch must decode");
                        assert_eq!(&decoded, batch);
                        for stmt in batch.statements() {
                            let key = match stmt {
                                Statement::Notarized(c) => (false, c.view()),
                                Statement::NullifiedBitmap(bm) => {
                                    assert!(
                                        bm.end_view().get() - bm.base().get() < chunk_span,
                                        "tick {tick}: chunk at {} spans more than {chunk_span} views",
                                        bm.base()
                                    );
                                    chunks.insert(bm.base(), bm.views().collect());
                                    (true, bm.base())
                                }
                                _ => continue,
                            };
                            if !rest.contains(&key) {
                                continue;
                            }
                            if let Some(prev) = last_seen.insert(key, tick) {
                                let gap = max_gap.entry(key).or_insert(0);
                                *gap = (*gap).max(tick - prev);
                            }
                            if bi == 0 {
                                seen_b0.insert(key);
                            }
                        }
                    }
                }
                assert_eq!(
                    seen_b0,
                    rest,
                    "a batch-0-only receiver joining at tick {} must observe every rotating statement",
                    span * ticks
                );
            }

            // A receiver of every batch sees each rotating statement within the gap bound.
            assert_eq!(last_seen.len(), rest.len());
            for key in &rest {
                let gap = max_gap.get(key).copied().unwrap_or(usize::MAX);
                assert!(
                    gap <= max_allowed_gap,
                    "rotating statement {key:?} had gap {gap} > {max_allowed_gap}"
                );
                assert!(2 * ticks - last_seen[key] <= max_allowed_gap);
            }
            // The emitted chunks hold each own nullified view exactly once.
            let mut covered = BTreeSet::new();
            for views in chunks.values() {
                for &v in views {
                    assert!(covered.insert(v), "view {v} sits in two chunks");
                }
            }
            assert_eq!(covered, nullified);
        }
    }

    /// Own nullified views 1,990 to 2,049 cross the bucket boundary at 2,048, and the floor is at
    /// view 1,999. A receiver of batch 0 alone gets views 1,999 to 2,049 in the first emission,
    /// also when more value votes than batch 0 has value slots rotate ahead of the older bucket.
    /// The newest bitmap sits in the prefix, and the older bucket takes the bitmap slot that batch
    /// 0 keeps free. Fails if a bitmap holds a view below the floor, or if batch 0 gets no
    /// rotating bitmap.
    #[test]
    fn test_summary_batch_zero_receives_a_run_across_a_bucket_boundary() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let round = |v: u64| Round::new(epoch, View::new(v));
        for tags in [0..0, 0..2] {
            let mut node = State::new(
                epoch,
                states[0].verifier.clone(),
                states[0].elector.clone(),
                genesis.clone(),
            );
            for v in 1_990..=2_049 {
                node.replay(Record::Vote(Vote::Nullified(round(v))))
                    .unwrap();
            }
            let floor = Candidate::new(round(1_999), View::zero(), genesis.id(), digest(1));
            node.replay(Record::Finalized {
                candidate: floor,
                signers: cert.clone(),
            })
            .unwrap();
            for v in 2_000..=2_049 {
                for tag in tags.clone() {
                    let c = Candidate::new(round(v), View::new(1_999), genesis.id(), digest(tag));
                    node.replay(Record::Vote(Vote::Notarized(c))).unwrap();
                }
                node.replay(Record::Nullified {
                    round: round(v),
                    signers: cert.clone(),
                })
                .unwrap();
            }
            let _ = node.end_replay();
            assert_eq!(node.current_view(), View::new(2_050));
            let Some(Output::BroadcastBatch(b0)) = node.summary_tick().into_iter().next() else {
                panic!("an emission holds batch 0");
            };
            let mut seen = Vec::new();
            for stmt in b0.statements() {
                if let Statement::NullifiedBitmap(bm) = stmt {
                    seen.extend(bm.views().map(View::get));
                }
            }
            seen.sort();
            assert_eq!(seen, (1_999..=2_049).collect::<Vec<_>>(), "{tags:?}");
        }
    }

    #[test]
    fn test_summary_rotation_resolves_cursors_after_view_and_w_star_changes() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let make_cand = |v: u64, tag: u8, parent: &Candidate<Sha256Digest>| {
            let mut buf = [0u8; 32];
            buf[..8].copy_from_slice(&v.to_be_bytes());
            buf[8] = tag;
            Candidate::new(
                Round::new(epoch, View::new(v)),
                parent.view(),
                parent.id(),
                Sha256Digest::from(buf),
            )
        };
        let batches_of = |out: Vec<Output<_, Sha256Digest>>| -> Vec<Batch<Sha256Digest>> {
            out.into_iter()
                .filter_map(|o| match o {
                    Output::BroadcastBatch(b) => Some(b),
                    _ => None,
                })
                .collect()
        };
        let notarized_in = |batches: &[Batch<Sha256Digest>]| -> BTreeSet<Candidate<Sha256Digest>> {
            batches
                .iter()
                .flat_map(|batch| batch.statements())
                .filter_map(|stmt| match stmt {
                    Statement::Notarized(c) => Some(c.clone()),
                    _ => None,
                })
                .collect()
        };
        let mut node = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        let c1 = make_cand(1, 0, &genesis);
        node.replay(Record::Finalized {
            candidate: c1.clone(),
            signers: cert.clone(),
        })
        .unwrap();

        // Two own Notarized votes in each of views 2..=91. A view sends its votes in id order.
        let mut pairs: BTreeMap<View, [Candidate<Sha256Digest>; 2]> = BTreeMap::new();
        for v in 2..=91u64 {
            let mut pair = [make_cand(v, 0xA1, &c1), make_cand(v, 0xB2, &c1)];
            pair.sort_by_key(|c| c.id());
            for c in &pair {
                node.replay(Record::Vote(Vote::Notarized(c.clone())))
                    .unwrap();
            }
            pairs.insert(View::new(v), pair);
        }
        // One candidate in view 50 and both in view 61 await certification, so w* is the floor.
        let c50 = pairs[&View::new(50)][0].clone();
        let notarized: Vec<_> = pairs[&View::new(61)]
            .iter()
            .cloned()
            .chain([c50.clone()])
            .collect();
        for c in &notarized {
            node.replay(Record::Notarized {
                candidate: c.clone(),
                signers: cert.clone(),
            })
            .unwrap();
        }
        node.replay(Record::Nullified {
            round: Round::new(epoch, View::new(92)),
            signers: cert,
        })
        .unwrap();
        let out = node.end_replay();
        for c in &notarized {
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Certify { round, payload } if *round == c.round && *payload == c.payload
            )));
        }
        assert_eq!(node.current_view(), View::new(93));
        assert_eq!(node.summary_priority_view(), View::new(1));

        // The fixed prefix holds Finalized(c1) only. All 180 rotating votes fit in one emission.
        // Batch 0 takes a run of 61 of them, from view 91 down to the first vote of view 61.
        let mut rest: BTreeSet<Candidate<Sha256Digest>> = pairs
            .values()
            .flat_map(|pair| pair.iter().cloned())
            .collect();
        let value_slots = MAX_BATCH_SIZE - 1 - SUMMARY_BITMAPS_PER_BATCH;
        let batches = batches_of(node.summary_tick());
        assert_eq!(notarized_in(&batches), rest);
        let b0 = batches[0].statements();
        assert_eq!(b0.len(), MAX_BATCH_SIZE);
        assert_eq!(b0[0], Statement::Finalized(c1.clone()));
        assert_eq!(
            b0[value_slots],
            Statement::Notarized(pairs[&View::new(61)][0].clone())
        );
        assert_eq!(
            node.summary_b0_cursor,
            Some(RotationKey::Value(
                Reverse(View::new(61)),
                false,
                pairs[&View::new(61)][0].id()
            ))
        );

        // Certify returns false for the first candidate of view 61, so its vote leaves the
        // rotation. The batch-0 cursor then resolves to the second vote of view 61. A position
        // in the view would skip it.
        let c61 = pairs[&View::new(61)][0].clone();
        let _ = node.certified(c61.round, c61.payload, false);
        rest.remove(&c61);
        let sweep = rest.len().div_ceil(value_slots);
        let mut seen_b0 = BTreeSet::new();
        for emission in 0..sweep {
            let batches = batches_of(node.summary_tick());
            assert_eq!(notarized_in(&batches), rest);
            let b0 = batches[0].statements();
            if emission == 0 {
                assert_eq!(
                    b0[1],
                    Statement::Notarized(pairs[&View::new(61)][1].clone())
                );
            }
            seen_b0.extend(notarized_in(&batches[..1]));
        }
        assert_eq!(
            seen_b0, rest,
            "batch 0 must sweep the rotation in {sweep} emissions"
        );

        // Certifying view 50 moves w* to it. Its two votes join the fixed prefix and leave the
        // rotation, which keeps the order of the other votes. Own Notarized for the other
        // candidate of view 50 blocks R7.
        let _ = node.certified(c50.round, c50.payload, true);
        assert_eq!(node.summary_priority_view(), View::new(50));
        let fixed = [
            Statement::Finalized(c1),
            Statement::Notarized(pairs[&View::new(50)][0].clone()),
            Statement::Notarized(pairs[&View::new(50)][1].clone()),
        ];
        for c in &pairs[&View::new(50)] {
            rest.remove(c);
        }
        let value_slots = MAX_BATCH_SIZE - fixed.len() - SUMMARY_BITMAPS_PER_BATCH;
        let sweep = rest.len().div_ceil(value_slots);
        let mut seen_b0 = BTreeSet::new();
        for _ in 0..sweep {
            let batches = batches_of(node.summary_tick());
            let b0 = batches[0].statements();
            assert_eq!(b0[..fixed.len()], fixed);
            let mut sent = notarized_in(&batches);
            for c in &pairs[&View::new(50)] {
                assert!(sent.remove(c));
            }
            assert_eq!(sent, rest);
            seen_b0.extend(b0[fixed.len()..].iter().filter_map(|stmt| match stmt {
                Statement::Notarized(c) => Some(c.clone()),
                _ => None,
            }));
        }
        assert_eq!(
            seen_b0, rest,
            "batch 0 must sweep the new order in {sweep} emissions"
        );
    }

    #[test]
    fn test_statement_fv_quorum_with_one_statement_and_q_minus_1_votes() {
        let epoch = Epoch::new(0);
        // n = 4: Q = 3, W = 2. One Finalized statement (< W) plus Q - 1 = 2 Finalize votes (< Q)
        // must form |FV(c1)| = 3 = Q and decide c1 in either arrival order.
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));

        // Order A: Q - 1 = 2 Finalize(c1) votes arrive first, then 1 Finalized(c2) statement.
        let (mut states_a, genesis) = make_started_cluster(4, epoch);
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(201));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(202));
        let _ = states_a[0].vote(Participant::new(1), Vote::Finalize(c1.clone(), Signature));
        let _ = states_a[0].vote(Participant::new(2), Vote::Finalize(c1.clone(), Signature));
        assert_eq!(states_a[0].highest_finalized(), &genesis);

        let out_a = states_a[0].statement(Participant::new(3), Statement::Finalized(c2.clone()));
        assert_eq!(
            states_a[0].highest_finalized(),
            &c1,
            "1 Finalized(c2) statement plus 2 Finalize(c1) votes must decide c1 via FV quorum"
        );
        let signers_a: Vec<u32> = out_a
            .iter()
            .find_map(|o| match o {
                Output::Record(Record::Finalized { candidate, signers }) if *candidate == c1 => {
                    Some(signers.signers().iter().map(|p| p.get()).collect())
                }
                _ => None,
            })
            .expect("deciding c1 via FV quorum must emit Record::Finalized");
        assert_eq!(signers_a, vec![1, 2, 3]);
        assert!(out_a.iter().any(|o| matches!(
            o,
            Output::Report(CertificateActivity::Finalization(f)) if f.proposal == c1.proposal()
        )));
        assert!(
            out_a
                .iter()
                .any(|o| matches!(o, Output::Pruned(v) if *v == View::new(1)))
        );
        assert_eq!(states_a[0].current_view(), View::new(2));
        states_a[0].assert_statement_finality_bounds();

        // Order B: 1 Finalized(c2) statement arrives first, then Q - 1 = 2 Finalize(c1) votes.
        let (mut states_b, _) = make_started_cluster(4, epoch);
        let _ = states_b[0].vote(Participant::new(1), Vote::Notarize(c1.clone()));
        let _ = states_b[0].statement(Participant::new(3), Statement::Finalized(c2));
        assert_eq!(states_b[0].highest_finalized(), &genesis);

        let _ = states_b[0].vote(Participant::new(1), Vote::Finalize(c1.clone(), Signature));
        assert_eq!(states_b[0].highest_finalized(), &genesis);
        let out_b = states_b[0].vote(Participant::new(2), Vote::Finalize(c1.clone(), Signature));
        assert_eq!(
            states_b[0].highest_finalized(),
            &c1,
            "2nd Finalize(c1) vote plus held Finalized(c2) statement must decide c1 via FV quorum"
        );
        let signers_b: Vec<u32> = out_b
            .iter()
            .find_map(|o| match o {
                Output::Record(Record::Finalized { candidate, signers }) if *candidate == c1 => {
                    Some(signers.signers().iter().map(|p| p.get()).collect())
                }
                _ => None,
            })
            .expect("deciding c1 via vote+statement FV quorum must emit Record::Finalized");
        assert_eq!(signers_b, vec![1, 2, 3]);
        states_b[0].assert_statement_finality_bounds();
    }

    #[test]
    fn test_statement_late_tuple_links_by_vote_and_by_statement() {
        let epoch = Epoch::new(0);
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let round3 = Round::new(epoch, View::new(3));

        // Subcase A1: bridging tuple c2 arrives by a peer vote, completing |FV(c1)| = Q.
        let (mut s_a1, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(211));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(212));
        let c3 = Candidate::new(round3, View::new(2), c2.id(), digest(213));
        let _ = s_a1[0].vote(Participant::new(1), Vote::Finalize(c1.clone(), Signature));
        let _ = s_a1[0].vote(Participant::new(2), Vote::Finalize(c1.clone(), Signature));
        let _ = s_a1[0].statement(Participant::new(3), Statement::Finalized(c3.clone()));
        assert_eq!(s_a1[0].highest_finalized(), &genesis);

        let out_a1 = s_a1[0].vote(Participant::new(1), Vote::Notarized(c2.clone()));
        assert_eq!(
            s_a1[0].highest_finalized(),
            &c1,
            "bridging vote tuple c2 must link peer 3 statement down to c1 and decide c1"
        );
        assert!(out_a1.iter().any(|o| matches!(
            o,
            Output::Record(Record::Finalized { candidate, signers })
                if *candidate == c1 && signers.signers().iter().map(|p| p.get()).collect::<Vec<_>>() == vec![1, 2, 3]
        )));
        s_a1[0].assert_statement_finality_bounds();

        // Subcase A2: bridging tuple c2 arrives by a peer vote, completing |N(c1)| = Q (no Finalize).
        let (mut s_a2, _) = make_started_cluster(4, epoch);
        let _ = s_a2[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let _ = s_a2[0].statement(Participant::new(3), Statement::Finalized(c3));
        assert!(!s_a2[0].is_notarized(View::new(1), &c1.id()));

        let out_a2 = s_a2[0].vote(Participant::new(1), Vote::Notarized(c2));
        assert!(
            s_a2[0].is_notarized(View::new(1), &c1.id()),
            "bridging vote tuple c2 must link peer 3 statement into N(c1), triggering R4 and notarized(c1)"
        );
        assert!(has_broadcast(&out_a2, &Vote::Notarized(c1.clone())));
        assert!(out_a2.iter().any(|o| matches!(
            o,
            Output::Record(Record::Notarized { candidate, signers })
                if *candidate == c1 && signers.signers().iter().any(|p| p == Participant::new(3))
        )));
        s_a2[0].assert_statement_finality_bounds();

        // Subcase B1: bridging tuple c2 arrives as a statement's own tuple, completing |FV(c1)| = Q.
        let (mut s_b1, g7) = make_started_cluster(7, epoch); // Q = 5, W = 3
        let d1 = Candidate::new(round1, View::zero(), g7.id(), digest(214));
        let d2 = Candidate::new(round2, View::new(1), d1.id(), digest(215));
        let d3 = Candidate::new(round3, View::new(2), d2.id(), digest(216));
        for p in [1u32, 2, 3] {
            let _ = s_b1[0].vote(Participant::new(p), Vote::Finalize(d1.clone(), Signature));
        }
        // Peer 4 states Finalized(d3) while d2 is missing.
        let _ = s_b1[0].statement(Participant::new(4), Statement::Finalized(d3.clone()));
        assert_eq!(s_b1[0].highest_finalized(), &g7);

        // Peer 5 states Finalized(d2). Candidate d2 is the missing link. |F(d1)| = 2 < W = 3,
        // while |FV(d1)| = |{1, 2, 3, 4, 5}| = 5 = Q.
        let out_b1 = s_b1[0].statement(Participant::new(5), Statement::Finalized(d2.clone()));
        assert_eq!(
            s_b1[0].highest_finalized(),
            &d1,
            "statement carrying bridging tuple d2 must propagate peers 4 and 5 to decide d1 via FV quorum"
        );
        assert!(out_b1.iter().any(|o| matches!(
            o,
            Output::Record(Record::Finalized { candidate, signers })
                if *candidate == d1 && signers.signers().iter().map(|p| p.get()).collect::<Vec<_>>() == vec![1, 2, 3, 4, 5]
        )));
        s_b1[0].assert_statement_finality_bounds();

        // Subcase B2: bridging statement tuple d2 completes |N(d1)| = Q with 1 stater (peer 4).
        let (mut s_b2, _) = make_started_cluster(7, epoch);
        for p in [1u32, 2, 3] {
            let _ = s_b2[0].vote(Participant::new(p), Vote::Notarized(d1.clone()));
        }
        // Node 0 already cast own Notarized(d1) on W = 3, so |N(d1)| = 4 < Q = 5.
        assert!(!s_b2[0].is_notarized(View::new(1), &d1.id()));
        let _ = s_b2[0].statement(Participant::new(4), Statement::Finalized(d3));
        assert!(!s_b2[0].is_notarized(View::new(1), &d1.id()));

        let out_b2 = s_b2[0].statement(Participant::new(4), Statement::Finalized(d2));
        assert!(
            s_b2[0].is_notarized(View::new(1), &d1.id()),
            "statement carrying bridging tuple d2 must lift N(d1) to Q = 5 and latch Record::Notarized"
        );
        assert!(out_b2.iter().any(|o| matches!(
            o,
            Output::Record(Record::Notarized { candidate, signers })
                if *candidate == d1 && signers.signers().iter().any(|p| p == Participant::new(4))
        )));
        s_b2[0].assert_statement_finality_bounds();
    }

    #[test]
    fn test_statement_completes_n_for_own_notarized_and_finalize() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(221));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(222));

        // Peer 1 sends Notarized(c1) (|N(c1)| = 1 < W = 2).
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        assert!(states[0].own_votes(View::new(1)).is_empty());
        assert!(!states[0].is_notarized(View::new(1), &c1.id()));

        // Peer 2 sends Finalized(c2) (1 < W, links c2 -> c1). N(c1) reaches W = 2, firing R4
        // (own Notarized(c1)), which brings N(c1) to Q = 3 and requests Certify(1, c1).
        let out_stmt = states[0].statement(Participant::new(2), Statement::Finalized(c2));
        assert!(
            has_broadcast(&out_stmt, &Vote::Notarized(c1.clone())),
            "statement lifting N(c1) to W must trigger own Notarized(c1)"
        );
        assert!(
            states[0].is_notarized(View::new(1), &c1.id()),
            "own Notarized(c1) plus peer 1 and stater 2 must latch notarized(c1)"
        );
        let not_signers: Vec<u32> = out_stmt
            .iter()
            .find_map(|o| match o {
                Output::Record(Record::Notarized { candidate, signers }) if *candidate == c1 => {
                    Some(signers.signers().iter().map(|p| p.get()).collect())
                }
                _ => None,
            })
            .expect("notarized(c1) must journal Record::Notarized listing stater 2");
        assert_eq!(not_signers, vec![0, 1, 2]);
        assert!(out_stmt.iter().any(|o| matches!(
            o,
            Output::Certify { round, payload } if *round == round1 && *payload == c1.payload
        )));

        // Certifying c1 lets R7 cast own Finalize(c1) and advance cv to 2.
        let out_cert = states[0].certified(round1, c1.payload, true);
        assert!(
            record_precedes_broadcast(&out_cert, &Vote::Finalize(c1, Signature)),
            "certifying statement-notarized c1 must trigger R7 Finalize(c1)"
        );
        assert_eq!(states[0].current_view(), View::new(2));
        states[0].assert_statement_finality_bounds();
    }

    #[test]
    fn test_statement_counts_with_conflicting_finalize_or_nullify_no_fault() {
        let epoch = Epoch::new(0);
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));

        // Subcase A: peer 3 holds a conflicting Finalize(c1_alt) in view 1, then states
        // Finalized(c2) descending from c1. No fault, sv.finalize stays c1_alt, and peer 3 counts
        // in both N(c1) and FV(c1).
        let (mut s_fin, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(231));
        let c1_alt = Candidate::new(round1, View::zero(), genesis.id(), digest(232));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(233));

        let _ = s_fin[0].vote(
            Participant::new(3),
            Vote::Finalize(c1_alt.clone(), Signature),
        );
        let _ = s_fin[0].vote(Participant::new(1), Vote::Finalize(c1.clone(), Signature));
        let _ = s_fin[0].vote(Participant::new(2), Vote::Finalize(c1.clone(), Signature));
        let out_a = s_fin[0].statement(Participant::new(3), Statement::Finalized(c2.clone()));
        assert!(
            !out_a.iter().any(|o| matches!(o, Output::Block { .. })),
            "Finalized statement with conflicting Finalize must never be a fault"
        );
        assert_eq!(
            s_fin[0].highest_finalized(),
            &c1,
            "statement from sender with conflicting Finalize must count in FV(c1)"
        );

        // A conflicting Finalize must leave sv.finalize at c1_alt.
        let (mut s_fin_n, _) = make_started_cluster(4, epoch);
        let _ = s_fin_n[0].vote(Participant::new(3), Vote::Finalize(c1_alt, Signature));
        let _ = s_fin_n[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let out_an = s_fin_n[0].statement(Participant::new(3), Statement::Finalized(c2.clone()));
        assert!(!out_an.iter().any(|o| matches!(o, Output::Block { .. })));
        assert!(
            s_fin_n[0].is_notarized(View::new(1), &c1.id()),
            "statement from sender with conflicting Finalize must count in N(c1)"
        );
        // Sending an actual Finalize(c1) vote from peer 3 still triggers ConflictingFinalize.
        let out_conflict =
            s_fin_n[0].vote(Participant::new(3), Vote::Finalize(c1.clone(), Signature));
        assert!(out_conflict.iter().any(|o| matches!(
            o,
            Output::Block { sender, reason: BlockReason::ConflictingFinalize }
                if *sender == Participant::new(3)
        )));

        // Subcase B: peer 3 holds Nullify(1) in view 1, then states Finalized(c2). No fault, and
        // peer 3 counts in both N(c1) and FV(c1).
        let (mut s_null, _) = make_started_cluster(4, epoch);
        let _ = s_null[0].vote(Participant::new(3), Vote::Nullify(round1));
        let _ = s_null[0].vote(Participant::new(1), Vote::Finalize(c1.clone(), Signature));
        let _ = s_null[0].vote(Participant::new(2), Vote::Finalize(c1.clone(), Signature));
        let out_b = s_null[0].statement(Participant::new(3), Statement::Finalized(c2.clone()));
        assert!(
            !out_b.iter().any(|o| matches!(o, Output::Block { .. })),
            "Finalized statement from sender holding Nullify(1) must never be a fault"
        );
        assert_eq!(
            s_null[0].highest_finalized(),
            &c1,
            "statement from sender holding Nullify(1) must count in FV(c1)"
        );

        let (mut s_null_n, _) = make_started_cluster(4, epoch);
        let _ = s_null_n[0].vote(Participant::new(3), Vote::Nullify(round1));
        let _ = s_null_n[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let out_bn = s_null_n[0].statement(Participant::new(3), Statement::Finalized(c2));
        assert!(!out_bn.iter().any(|o| matches!(o, Output::Block { .. })));
        assert!(
            s_null_n[0].is_notarized(View::new(1), &c1.id()),
            "statement from sender holding Nullify(1) must count in N(c1)"
        );
    }

    #[test]
    fn test_statement_finality_first_casts_no_votes_below_new_floor() {
        let epoch = Epoch::new(0);
        // n = 7: Q = 5, W = 3. Peers 1 and 2 sent Notarized for c1 and c2 (|N| = 2 = W - 1) and
        // Finalized(c3) (|F(c3)| = 2 = W - 1, already in N(c1) and N(c2)).
        let (mut states, genesis) = make_started_cluster(7, epoch);
        let c1 = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::zero(),
            genesis.id(),
            digest(241),
        );
        let c2 = Candidate::new(
            Round::new(epoch, View::new(2)),
            View::new(1),
            c1.id(),
            digest(242),
        );
        let c3 = Candidate::new(
            Round::new(epoch, View::new(3)),
            View::new(2),
            c2.id(),
            digest(243),
        );

        for p in [1u32, 2] {
            let _ = states[0].vote(Participant::new(p), Vote::Notarized(c1.clone()));
            let _ = states[0].vote(Participant::new(p), Vote::Notarized(c2.clone()));
            let _ = states[0].statement(Participant::new(p), Statement::Finalized(c3.clone()));
        }
        assert!(states[0].own_votes(View::new(1)).is_empty());
        assert!(states[0].own_votes(View::new(2)).is_empty());
        assert_eq!(states[0].highest_finalized(), &genesis);

        // Peer 3's Finalized(c3) makes |F(c3)| = 3 = W (new floor = c3) and would lift N(c1) and
        // N(c2) to W = 3. Finality must be adopted first so no votes are cast below c3.
        let out = states[0].statement(Participant::new(3), Statement::Finalized(c3.clone()));
        assert_eq!(states[0].highest_finalized(), &c3);
        assert!(
            !out.iter().any(|o| matches!(
                o,
                Output::Broadcast(v) | Output::Record(Record::Vote(v)) if v.view() < View::new(3)
            )),
            "must cast no own vote strictly below the newly adopted floor c3: {out:?}"
        );
        assert!(states[0].own_votes(View::new(1)).is_empty());
        assert!(states[0].own_votes(View::new(2)).is_empty());
        states[0].assert_statement_finality_bounds();
    }

    #[test]
    fn test_statement_restart_drops_volatile_support_and_recovers() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let round3 = Round::new(epoch, View::new(3));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(251));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(252));
        let c3 = Candidate::new(round3, View::new(2), c2.id(), digest(253));

        // Latch Record::Notarized(c1) and hold volatile c2 (peer vote only) + 1 statement (< W).
        let mut journal = Vec::new();
        for p in [1u32, 2, 3] {
            for o in states[0].vote(Participant::new(p), Vote::Notarized(c1.clone())) {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }
        }
        for o in states[0].vote(Participant::new(1), Vote::Notarize(c2.clone())) {
            if let Output::Record(r) = o {
                journal.push(r);
            }
        }
        for o in states[0].statement(Participant::new(2), Statement::Finalized(c2.clone())) {
            if let Output::Record(r) = o {
                journal.push(r);
            }
        }
        assert!(states[0].is_notarized(View::new(1), &c1.id()));
        assert_eq!(states[0].highest_finalized(), &genesis);

        // After restart, Notarized(c1) survives, while volatile statement support and
        // c2 tuple are gone. Restating equal W = 2 Finalized(c2) floors decides c2.
        let mut restarted = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        for rec in &journal {
            restarted.replay(rec.clone()).unwrap();
        }
        let _ = restarted.end_replay();
        assert!(restarted.is_notarized(View::new(1), &c1.id()));
        assert!(!restarted.is_tuple_held((View::new(2), c2.id())));
        restarted.assert_statement_finality_bounds();

        let _ = restarted.statement(Participant::new(1), Statement::Finalized(c2.clone()));
        assert_eq!(restarted.highest_finalized(), &genesis);
        let _ = restarted.statement(Participant::new(2), Statement::Finalized(c2.clone()));
        assert_eq!(restarted.highest_finalized(), &c2);
        restarted.assert_statement_finality_bounds();

        // Also test restart with linkable W = 2 floors (Finalized(c2) and Finalized(c3) linked
        // via c3's own parent_id pointing to c2).
        let mut restarted2 = State::new(
            epoch,
            states[0].verifier.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for rec in journal {
            restarted2.replay(rec).unwrap();
        }
        let _ = restarted2.end_replay();
        let _ = restarted2.statement(Participant::new(1), Statement::Finalized(c2.clone()));
        let _ = restarted2.statement(Participant::new(2), Statement::Finalized(c3));
        assert_eq!(restarted2.highest_finalized(), &c2);
        restarted2.assert_statement_finality_bounds();
    }

    #[test]
    fn test_statement_notarized_latch_in_cv_advances_view_without_adoption() {
        let epoch = Epoch::new(0);
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));

        // Part A: n = 7 (Q = 5, W = 3). Node 0 holds Q1(c1), certified(c1), own Notarized(c1) and
        // Finalize(c1), and Notarized(c1) from peers 1 and 2 (N = 3, FV = 1, still in cv = 1).
        // Two Finalized(c2) statements from peers 3 and 4 keep F = 2 < W and FV = 3 < Q (no floor
        // adoption) while completing N(c1) = 5 = Q. The second statement must latch
        // Record::Notarized(c1) and advance cv to 2 in the same call.
        let (mut states, genesis) = make_started_cluster(7, epoch);
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(161));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(162));

        for p in [1u32, 2, 3, 4, 5] {
            let _ = states[0].vote(Participant::new(p), Vote::Notarize(c1.clone()));
        }
        let _ = states[0].certified(round1, c1.payload, true);
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Notarized(c1.clone()));
        assert_eq!(states[0].current_view(), View::new(1));
        assert_eq!(states[0].highest_finalized(), &genesis);
        assert!(!states[0].is_notarized(View::new(1), &c1.id()));
        assert!(
            states[0]
                .own_votes(View::new(1))
                .contains(&Vote::Finalize(c1.clone(), Signature))
        );

        let out3 = states[0].statement(Participant::new(3), Statement::Finalized(c2.clone()));
        assert_eq!(states[0].current_view(), View::new(1));
        assert!(!out3.iter().any(|o| matches!(o, Output::Entered { .. })));

        let out4 = states[0].statement(Participant::new(4), Statement::Finalized(c2));
        assert_eq!(
            states[0].highest_finalized(),
            &genesis,
            "F = 2 < W and FV = 3 < Q must not adopt a new floor"
        );
        assert!(
            out4.iter().any(|o| matches!(
                o,
                Output::Record(Record::Notarized { candidate, signers })
                    if *candidate == c1
                        && signers.signers().iter().map(|p| p.get()).collect::<Vec<_>>()
                            == vec![0, 1, 2, 3, 4]
            )),
            "second statement must latch Record::Notarized(c1) with staters 3 and 4: {out4:?}"
        );
        assert!(
            out4.iter()
                .any(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2))),
            "completing N(c1) = Q for an already certified candidate in cv must emit Entered(2) in the same call: {out4:?}"
        );
        assert_eq!(states[0].current_view(), View::new(2));
        states[0].assert_statement_finality_bounds();

        // Part B: statement latches notarized(c1) for an already certified parent strictly below
        // cv without advancing cv or adopting a floor. evaluate_current_view must re-run R2 in
        // cv = 2 and emit Output::Verify for the held leader proposal on c1 in the same call.
        let (mut s2, g2) = make_started_cluster(7, epoch);
        let p1 = Candidate::new(round1, View::zero(), g2.id(), digest(163));
        let p1_alt = Candidate::new(round1, View::zero(), g2.id(), digest(164));
        // Advance node 0 to cv = 2 via p1_alt (notarized and certified), while p1 is also
        // certified with N(p1) = {0, 1, 2, 3} = 4 < Q = 5 (no Finalize, no adoption).
        for p in [1u32, 2, 3, 4, 5] {
            let _ = s2[0].vote(Participant::new(p), Vote::Notarized(p1_alt.clone()));
        }
        let _ = s2[0].certified(round1, p1_alt.payload, true);
        assert_eq!(s2[0].current_view(), View::new(2));
        for p in [1u32, 2, 3] {
            let _ = s2[0].vote(Participant::new(p), Vote::Notarized(p1.clone()));
        }
        let _ = s2[0].certified(round1, p1.payload, true);
        assert!(!s2[0].is_notarized(View::new(1), &p1.id()));

        // Pick a follower node in view 2 if node 0 is leader of view 2.
        let l2 = s2[0].leader(View::new(2));
        let follower = if l2 == Participant::new(0) {
            1usize
        } else {
            0usize
        };
        if follower == 1 {
            for p in [0u32, 2, 3, 4, 5] {
                let _ = s2[1].vote(Participant::new(p), Vote::Notarized(p1_alt.clone()));
            }
            let _ = s2[1].certified(round1, p1_alt.payload, true);
            for p in [0u32, 2, 3] {
                let _ = s2[1].vote(Participant::new(p), Vote::Notarized(p1.clone()));
            }
            let _ = s2[1].certified(round1, p1.payload, true);
        }
        assert_eq!(s2[follower].current_view(), View::new(2));
        assert!(!s2[follower].is_notarized(View::new(1), &p1.id()));

        // Leader of view 2 proposes child p2 on p1, and R2 waits because p1 is not yet notarized.
        let p2 = Candidate::new(round2, View::new(1), p1.id(), digest(165));
        let out_prop = s2[follower].vote(l2, Vote::Notarize(p2.clone()));
        assert!(!out_prop.iter().any(|o| matches!(o, Output::Verify { .. })));

        // Peer 4 states Finalized(p1). F = 1 < W, FV = 1 < Q (no adoption), N(p1) = 5 = Q.
        // Latching notarized(p1) must re-evaluate R2 in cv = 2 and emit Output::Verify(p2).
        let out_stmt = s2[follower].statement(Participant::new(4), Statement::Finalized(p1));
        assert_eq!(s2[follower].highest_finalized(), &g2);
        assert_eq!(s2[follower].current_view(), View::new(2));
        assert!(
            out_stmt.iter().any(
                |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == p2.id())
            ),
            "statement latching an already certified parent must re-run R2 and emit Verify(p2): {out_stmt:?}"
        );
        s2[follower].assert_statement_finality_bounds();
    }

    /// R1 asks once for a view. Statements move the floor past the parent of a pending request,
    /// and the answer then counts as a decline (n = 4: L leads view 3, H is honest, Z is faulty).
    #[test]
    fn test_answer_on_a_passed_parent_counts_as_a_decline() {
        let epoch = Epoch::new(0);
        let round = |v: u64| Round::new(epoch, View::new(v));
        for (variant, answer) in [
            (false, Some(digest(33))),
            (false, None),
            (true, Some(digest(33))),
        ] {
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let l = states[0].leader(View::new(3)).get() as usize;
            let peers: Vec<Participant> = (0..4u32)
                .map(Participant::new)
                .filter(|p| p.get() as usize != l)
                .collect();
            let (h, z) = (peers[0], peers[1]);
            let c1 = Candidate::new(round(1), View::zero(), genesis.id(), digest(31));
            let c2 = Candidate::new(round(2), View::new(1), c1.id(), digest(32));
            let zz = Candidate::new(round(4), View::new(2), c2.id(), digest(34));
            let s = &mut states[l];

            // L holds the tuples of c1 and c2, and views 1 and 2 are nullified.
            let mut asks = Vec::new();
            for (view, c) in [(1u64, &c1), (2, &c2)] {
                let _ = s.vote(h, Vote::Notarized(c.clone()));
                for &p in &peers {
                    asks.extend(s.vote(p, Vote::Nullified(round(view))));
                }
            }
            assert_eq!(s.current_view(), View::new(3));
            let asks: Vec<_> = asks
                .into_iter()
                .filter_map(|o| match o {
                    Output::Propose(ctx) => Some(ctx),
                    _ => None,
                })
                .collect();
            assert_eq!(asks.len(), 1);
            assert_eq!(asks[0].parent, (View::zero(), genesis.payload));

            // The statements of H (on z, a child of c2) and Z move the floor past genesis.
            let mut out = s.statement(h, Statement::Finalized(zz));
            out.extend(s.statement(z, Statement::Finalized(c1.clone())));
            assert_eq!(s.highest_finalized(), &c1);
            if variant {
                out.extend(s.statement(z, Statement::Finalized(c2.clone())));
                assert_eq!(s.highest_finalized(), &c2);
            }
            assert_eq!(s.current_view(), View::new(3));
            assert!(!out.iter().any(|o| matches!(o, Output::Propose(_))));

            // The node must send Nullify(3) without voting for a proposal or asking again.
            let out = s.proposed(View::new(3), answer);
            assert!(has_broadcast(&out, &Vote::Nullify(round(3))));
            assert!(
                !out.iter().any(|o| matches!(
                    o,
                    Output::Propose(_) | Output::Broadcast(Vote::Notarize(_))
                ))
            );
        }
    }

    /// A follower treats a positive verification answer as a failure if its floor has passed the
    /// proposal's parent (n = 4: F follows in view 2, H and Z are two other members).
    #[test]
    fn test_verify_answer_on_a_passed_parent_counts_as_a_failure() {
        let epoch = Epoch::new(0);
        let round = |v: u64| Round::new(epoch, View::new(v));
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let leader = states[0].leader(View::new(2));
        let f = (0..4usize)
            .find(|&i| Participant::from_usize(i) != leader)
            .unwrap();
        let peers: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|p| p.get() as usize != f)
            .collect();
        let (h, z) = (peers[0], peers[1]);
        let c1 = Candidate::new(round(1), View::zero(), genesis.id(), digest(31));
        let s = &mut states[f];

        // View 1 is nullified, and the leader of view 2 proposes on genesis.
        for &p in &peers {
            let _ = s.vote(p, Vote::Nullified(round(1)));
        }
        assert_eq!(s.current_view(), View::new(2));
        let proposal = Candidate::new(round(2), View::zero(), genesis.id(), digest(32));
        let out = s.vote(leader, Vote::Notarize(proposal.clone()));
        assert!(out.iter().any(
            |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == proposal.id())
        ));

        // H and Z state that c1 is final, and the floor passes genesis.
        let mut out = s.statement(h, Statement::Finalized(c1.clone()));
        out.extend(s.statement(z, Statement::Finalized(c1.clone())));
        assert_eq!(s.highest_finalized(), &c1);
        assert_eq!(s.current_view(), View::new(2));
        assert!(!has_broadcast(&out, &Vote::Nullify(round(2))));

        // The node must send Nullify(2) and withhold Notarize after the failed verification.
        let out = s.verified(View::new(2), proposal.id(), true);
        assert!(has_broadcast(&out, &Vote::Nullify(round(2))));
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Broadcast(Vote::Notarize(_))))
        );
    }

    #[test]
    fn test_statements_at_weak_quorum_move_floor() {
        for statements_first in [false, true] {
            let (mut states, genesis) = make_started_cluster(4, Epoch::new(1));
            let c = Candidate::new(
                Round::new(Epoch::new(1), View::new(1)),
                View::zero(),
                genesis.id(),
                digest(7),
            );
            if !statements_first {
                let _ = states[0].vote(Participant::new(1), Vote::Notarized(c.clone()));
            }
            let _ = states[0].statement(Participant::new(1), Statement::Finalized(c.clone()));
            assert_eq!(states[0].highest_finalized().view(), View::zero());
            let out = states[0].statement(Participant::new(2), Statement::Finalized(c.clone()));
            assert_eq!(states[0].highest_finalized(), &c);
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Report(CertificateActivity::Finalization(f)) if f.proposal == c.proposal()
            )));
        }
    }

    mod signed;
}
