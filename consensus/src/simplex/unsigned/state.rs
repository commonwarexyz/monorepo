//! Pure state machine for signature-free Simplex consensus.
//!
//! All protocol rules (R0-R9, FAST, CERTIFY, transitive statement finality, durability
//! ordering, per-sender validity, future view bounds, and periodic summaries) live here with no
//! I/O, clocks, async tasks, or randomness. An actor feeds inputs and executes returned
//! [`Output`] values in order, syncing every [`Output::Record`] before any subsequent effect that
//! depends on it.

use crate::{
    Epochable, Viewable,
    simplex::{
        elector::{Elector, Scheduled},
        types::{Activity, Context, Finalization, Notarization, Nullification},
        unsigned::{
            scheme::{Certificate, FinalizeSignature, Finalizer, Never, Scheme, Unsigned},
            types::{
                Batch, Candidate, FINALIZED_STATEMENTS_PER_SENDER, FUTURE_VIEW_BUDGET, Id,
                MAX_BATCH_SIZE, MAX_ECHO_PER_SENDER, MAX_NOTARIZED_PER_SENDER,
                MAX_NULLIFIED_BITMAP_VIEWS, MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap, Record,
                Statement, Vote,
            },
        },
    },
    types::{Epoch, Participant, Round, TermLength, View},
};
use commonware_cryptography::{Digest, PublicKey, certificate::Scheme as CertificateScheme};
use commonware_utils::{Faults, N3f1, bitmap::BitMap, ordered::Quorum};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use thiserror::Error;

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
    /// An own-vote record was replayed on an observer or non-signer instance.
    #[error("own-vote record replayed on non-signer state")]
    NotASigner,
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
    /// Journal contained a finality record that the signed-finalize variant never writes: a
    /// `Floor` record, or a `Finalized` record with a local receipt, at view 0, with a parent
    /// view at or above its view, or with a certificate that names another parent id.
    #[error("invalid finality record in view {0}")]
    InvalidFinalized(View),
    /// Journal contained two different finalized candidates for one view, or a finalized
    /// candidate at the configured floor view that differs from the configured floor.
    #[error("conflicting finalized candidate in view {0}")]
    ConflictingFinalized(View),
}

/// Ordered side effects emitted by [`State`].
///
/// Every [`Output::Record`] precedes the effects (`Broadcast`, `BroadcastFinalized`,
/// `BroadcastBatch`, `SendFinalization`, `Report`, `Entered`, `Pruned`) that depend on it.
/// Callers must persist and sync each record first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output<P: PublicKey, D: Digest, F: Finalizer = Unsigned> {
    /// Append and sync this record to the journal before executing dependent effects.
    Record(Record<D, F::WireSignature, F::Certificate>),
    /// Broadcast a newly cast live vote to all participants.
    Broadcast(Vote<D, F::WireSignature>),
    /// Broadcast `Finalized(c)` for a newly decided candidate to all participants with the live
    /// votes, after its `Record::Finalized`.
    BroadcastFinalized(Candidate<D>),
    /// Broadcast a pre-built summary batch of already-durable statements to all participants.
    BroadcastBatch(Batch<D, F::WireSignature>),
    /// Broadcast `Have(round)` to all participants: the view of `round` is this node's floor
    /// view at this periodic tick (signed-finalize variant only).
    BroadcastHave(Round),
    /// Send this node's floor certificate to one participant (signed-finalize variant only).
    SendFinalization {
        /// Destination participant.
        to: Participant,
        /// Floor candidate and its certificate.
        finalization: Finalization<Scheme<P, F>, D>,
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
    /// Report a local quorum or certification [`Activity`] to the reporter.
    Report(Activity<Scheme<P, F>, D>),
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
/// A peer's signature enters as `Pending` under [`crate::simplex::unsigned::Signed`]. A quorum
/// attempt gives each pending signature a verdict. The own signature, and every unsigned
/// `Finalize` vote, is `Verified`.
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
    /// `fast(c)`: `Q1(c)` held while `view(c)` was the current view. Journaled as
    /// `Record::Fast`.
    is_fast: bool,
    is_notarized: bool,
    notarized_signers: Option<Certificate<Never>>,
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
            is_fast: false,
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

    /// `|N(c)| = |Notarized(c) UNION Finalize(c) UNION F(c)|`. Every stored `Finalize`
    /// sender counts, whatever the state of its signature.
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

    /// Returns the stored `Finalize` signatures in `state`, ordered by sender.
    fn signatures(&self, state: SignatureState) -> Vec<(Participant, &F::WireSignature)> {
        self.finalize
            .iter()
            .filter(|(_, (_, s))| *s == state)
            .map(|(&p, (sig, _))| (p, sig))
            .collect()
    }

    fn remove_sender(&mut self, sender: Participant, keep_notarize: bool) {
        if !keep_notarize {
            self.notarize.remove(&sender);
        }
        self.echo.remove(&sender);
        self.notarized_votes.remove(&sender);
        self.finalize.remove(&sender);
    }

    fn is_empty_volatile(&self) -> bool {
        !self.is_fast
            && !self.is_notarized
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
    /// Set when replay restored `notarize` from the triggers of an own `Record::Echo` or from
    /// the senders of a `Record::Fast`. Eviction from a future view keeps such a vote.
    /// Compaction below `cv` clears it.
    notarize_durable: bool,
    finalize: Option<Id>,
    nullify: bool,
    nullified: bool,
    echo: BTreeSet<Id>,
    notarized: BTreeSet<Id>,
}

/// All own votes cast by this participant in a single view.
///
/// Each vote stores the `tick_seq` at which it was cast (`0` for replayed votes) so periodic
/// summaries omit votes cast since the previous summary tick.
#[derive(Clone, Debug)]
struct OwnVotes<D: Digest, S> {
    notarize: Option<(Id, Candidate<D>, u64)>,
    echo: BTreeMap<Id, (Candidate<D>, u64)>,
    notarized: BTreeMap<Id, (Candidate<D>, u64)>,
    nullify: Option<u64>,
    nullified: Option<u64>,
    /// Lock that is never cleared once set, with the exact journaled signature.
    finalize: Option<(Id, Candidate<D>, S, u64)>,
}

impl<D: Digest, S> Default for OwnVotes<D, S> {
    fn default() -> Self {
        Self {
            notarize: None,
            echo: BTreeMap::new(),
            notarized: BTreeMap::new(),
            nullify: None,
            nullified: None,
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
            && self.nullified.is_none()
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
        if self.nullified.is_some() {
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
    nullified_signers: Option<Certificate<Never>>,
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
            nullified_signers: None,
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

    /// Returns whether `cs` is a public parent: finalized, or notarized and certified.
    fn is_public(&self, cs: &CandidateState<D, F>) -> bool {
        cs.is_finalized || (cs.is_notarized && self.certified(&cs.candidate.payload))
    }

    /// Returns whether `cs` is private on `floor`: fast, certified, and directly on the floor.
    fn is_private(&self, cs: &CandidateState<D, F>, floor: &Candidate<D>) -> bool {
        cs.is_fast && self.certified(&cs.candidate.payload) && on_floor(&cs.candidate, floor)
    }

    /// Returns whether this view holds a public exit: `nullified(v)` or a public parent.
    fn has_public_exit(&self) -> bool {
        self.is_nullified || self.public_parent().is_some()
    }

    /// Returns whether `exit(v)` holds on `floor`: a public exit, or a private candidate.
    fn exit(&self, floor: &Candidate<D>) -> bool {
        self.has_public_exit()
            || self
                .candidates
                .values()
                .any(|cs| self.is_private(cs, floor))
    }

    /// Returns the candidate that keeps this view open on `floor`: private, with no public exit in
    /// the view.
    fn open_candidate(&self, floor: &Candidate<D>) -> Option<&Candidate<D>> {
        if self.has_public_exit() {
            return None;
        }
        self.candidates
            .values()
            .find(|cs| self.is_private(cs, floor))
            .map(|cs| &cs.candidate)
    }

    /// Returns the first public parent candidate in this view, if any.
    fn public_parent(&self) -> Option<&Candidate<D>> {
        self.candidates
            .values()
            .find(|cs| self.is_public(cs))
            .map(|cs| &cs.candidate)
    }

    /// Checks whether `id` names an eligible parent in this view for a child in view `child`:
    /// a public parent, or a candidate private on `floor` when `child` is the next view.
    fn parent_if_eligible(
        &self,
        id: &Id,
        floor: &Candidate<D>,
        child: View,
    ) -> Option<&Candidate<D>> {
        let cs = self.candidates.get(id)?;
        let private = self.is_private(cs, floor)
            && cs.candidate.view().get().checked_add(1) == Some(child.get());
        (self.is_public(cs) || private).then_some(&cs.candidate)
    }

    fn has_durable_or_own(&self) -> bool {
        self.is_nullified
            || !self.own.is_empty()
            || !self.certify.is_empty()
            || self
                .candidates
                .values()
                .any(|cs| cs.is_fast || cs.is_notarized || cs.is_finalized)
    }

    /// Compacts a view strictly below `cv`: drops `Notarize`, `Echo`, and `Nullify` sets,
    /// returning `(child_key, parent_key)` for every dropped candidate tuple.
    fn compact_below_cv(&mut self) -> Vec<((View, Id), (View, Id))> {
        self.nullify.clear();
        self.leader_proposal = None;
        for sv in self.senders.values_mut() {
            sv.notarize = None;
            sv.notarize_durable = false;
            sv.echo.clear();
        }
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

/// Returns whether `c` sits directly on `floor`: in the view after the floor view, with the floor
/// as its parent by view and id.
fn on_floor<D: Digest>(c: &Candidate<D>, floor: &Candidate<D>) -> bool {
    floor.view().get().checked_add(1) == Some(c.view().get())
        && c.parent_view == floor.view()
        && c.parent_id == floor.id()
}

/// Position in the rotating tail of bounded periodic summaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SummaryCursor {
    /// Own value views `>= max(w*, floor)` in descending order: `(next_upper_bound, sub_idx)`.
    AboveWStar(Option<View>, usize),
    /// Older `NullifiedBitmap` chunks in descending index order: remaining count (`None` = start).
    OlderBitmaps(Option<usize>),
    /// Own value views in `[floor, w*)` in ascending order: `(next_lower_bound, sub_idx)`.
    BelowWStar(Option<View>, usize),
}

/// A rotating summary statement with its position and the cursors before and after it.
type RotatingStatement<D, S> = (
    Statement<D, S>,
    (u8, u64, usize),
    SummaryCursor,
    SummaryCursor,
);

/// Rotation order of the summary statements that follow the fixed prefix in one emission.
struct Rotation<'a> {
    /// Older `NullifiedBitmap` chunks (Seg 1), oldest first.
    older_bms: &'a [NullifiedBitmap],
    floor_view: View,
    w_star: View,
    prio_start: View,
    cv: View,
    prev_cv: Option<View>,
    include_cv_all: bool,
    skip_recent: bool,
    tick_seq: u64,
}

/// Maximum number of bitmap chunks in one summary batch.
const SUMMARY_BITMAPS_PER_BATCH: usize = 2;

/// Maximum number of views that one own `NullifiedBitmap` chunk spans. A batch with
/// `SUMMARY_BITMAPS_PER_BATCH` chunks then holds at most `MAX_NULLIFIED_BITMAP_VIEWS` set views.
const SUMMARY_BITMAP_VIEWS: u64 = (MAX_NULLIFIED_BITMAP_VIEWS / SUMMARY_BITMAPS_PER_BATCH) as u64;

/// Appends own nullified `view` to the last chunk of `bms`, or starts a new chunk when `view`
/// lies `SUMMARY_BITMAP_VIEWS` or more above the last chunk's base. Returns `false` if `view` is
/// below that base.
fn append_nullified_to_bms(epoch: Epoch, bms: &mut Vec<NullifiedBitmap>, view: View) -> bool {
    if let Some(last) = bms.last_mut() {
        if view < last.base() {
            return false;
        }
        if view.get() - last.base().get() < SUMMARY_BITMAP_VIEWS && last.try_set_view(view) {
            return true;
        }
    }
    if let Some(bm) = NullifiedBitmap::new(epoch, view, BitMap::ones(1)) {
        bms.push(bm);
    }
    true
}

/// Pure state machine for signature-free Simplex.
///
/// ```text
///   replay(Record)* -> end_replay() -> statement / batch / proposed / verified / certified
///                                      / timeout / summary_tick / have / finalization
///                                                  |
///                                                  v
///                                            +-----------+
///                                            |   State   | ---> Output::Record (sync first)
///                                            +-----------+ ---> Relay / Broadcast
///                                                  |       ---> BroadcastFinalized
///                                                  |       ---> BroadcastBatch / BroadcastHave
///                                                  |       ---> SendFinalization
///                                                  |       ---> Propose / Verify / Certify
///                                                  |       ---> Entered / Report / Block / Pruned
///                                                  v
///                               tracked views [highest_finalized, cv]
///                               + per-sender volatile votes in K future views
///                               + first Notarize votes restored from own Echo and Fast records
///                               + 4 recent Finalized statements per sender
/// ```
#[derive(Clone, Debug)]
pub struct State<P, D, E, F = Unsigned>
where
    P: PublicKey,
    D: Digest,
    F: Finalizer,
    E: Elector<Scheme<P, F>, Mode = Scheduled>,
{
    epoch: Epoch,
    scheme: Scheme<P, F>,
    elector: E,
    me: Option<Participant>,
    n: usize,
    quorum: usize,
    weak_quorum: usize,
    started: bool,
    replayed_any: bool,
    configured_floor_view: View,
    /// Configured non-genesis floor with its certificate (signed-finalize variant only).
    configured_certificate: Option<(Candidate<D>, Certificate<F::Certificate>)>,
    journal_floor_view: View,
    replayed_notarizations: BTreeMap<(View, Id), (Candidate<D>, Certificate<Never>)>,
    replayed_certifications: BTreeSet<(View, D)>,
    replayed_nullifications: BTreeMap<View, (Round, Certificate<Never>)>,
    replayed_finalizations: BTreeMap<View, (Candidate<D>, Certificate<F::Certificate>)>,
    cv: View,
    /// True after a timer deadline passed in `cv` or after restarting into `cv`.
    cv_stuck: bool,
    /// Monotone counter incremented at the end of every summary emission to omit recent votes.
    tick_seq: u64,
    highest_finalized: Candidate<D>,
    /// Certificate of `highest_finalized` (signed-finalize variant only, `None` at genesis).
    floor_cert: Option<Certificate<F::Certificate>>,
    /// Committee members blocked in this run (signed-finalize variant only). Their later input is
    /// dropped and none of their pending `Finalize` signatures counts.
    blocked: BTreeSet<Participant>,
    /// Floor view at the last periodic tick (signed-finalize variant only, zero before the first).
    held: View,
    /// Peers that this node sent its floor certificate since the last periodic tick.
    answered: BTreeSet<Participant>,
    views: BTreeMap<View, ViewState<D, F>>,
    /// Disjoint maximal contiguous runs `start -> end` of nullified views above `highest_finalized`.
    nullified_runs: BTreeMap<View, View>,
    /// Tracked views strictly above `highest_finalized` that hold at least one public parent.
    public_parent_views: BTreeSet<View>,
    /// Each peer's up to `FUTURE_VIEW_BUDGET` highest views strictly above `cv` admitted for its
    /// volatile votes.
    future_views: BTreeMap<Participant, BTreeSet<View>>,
    /// Each peer's up to `FINALIZED_STATEMENTS_PER_SENDER` highest `Finalized` statements.
    sender_finalized: BTreeMap<Participant, BTreeMap<(View, Id), Candidate<D>>>,
    /// Retained `Finalized` statements indexed by `(view, id)` (at most `4 * n` entries).
    finalized_stmt_index: BTreeMap<(View, Id), FinalizedStmtEntry<D>>,
    /// Maps a parent `(view, id)` strictly above `highest_finalized` to every currently held
    /// child `(view, id)` (in `views` or `finalized_stmt_index`) pointing to it.
    held_children: BTreeMap<(View, Id), BTreeSet<(View, Id)>>,
    /// Own `Nullified` votes at or above `highest_finalized` (`view -> cast_tick`).
    own_nullified_views: BTreeMap<View, u64>,
    /// Own `Nullified` views cast at the current `tick_seq` not yet folded into the cache.
    recent_own_nullified: Vec<View>,
    /// Cached `NullifiedBitmap` chunks for `own_nullified_views` with `cast_tick < cutoff_tick`.
    cached_nullified_bms: Option<(u64, Vec<NullifiedBitmap>)>,
    /// Highest `cast_tick` among entries in `own_nullified_views`.
    max_own_nullified_tick: u64,
    /// Tracked non-zero views with at least one eligible own `Notarized` or own `Finalize` vote.
    own_value_views: BTreeSet<View>,
    /// Start of the next summary window in the rotating tail of bounded periodic summaries.
    summary_cursor: SummaryCursor,
    /// Position of the rotating statement owed to batch 0. It names the first rotating statement
    /// at or after it, and only the run that batch 0 takes from that statement moves it.
    summary_b0_cursor: SummaryCursor,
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
    E: Elector<Scheme<P>, Mode = Scheduled>,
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
    pub fn new(epoch: Epoch, scheme: Scheme<P>, elector: E, floor: Candidate<D>) -> Self {
        Self::from_resolved_floor(epoch, scheme, elector, floor, None)
    }
}

impl<P, D, E, F> State<P, D, E, F>
where
    P: PublicKey,
    D: Digest,
    F: Finalizer,
    E: Elector<Scheme<P, F>, Mode = Scheduled>,
{
    /// Creates a new state machine rooted at a validated [`Floor`].
    ///
    /// Under [`crate::simplex::unsigned::Signed`], a non-genesis floor carries a finalization
    /// certificate that is verified here, and the floor candidate is built from it.
    ///
    /// # Panics
    ///
    /// Panics if the committee is empty, `elector` does not use single-view rotating terms, or
    /// `floor` fails validation or verification.
    #[cfg(test)]
    pub fn with_floor(
        epoch: Epoch,
        scheme: Scheme<P, F>,
        elector: E,
        floor: crate::simplex::unsigned::types::Floor<D, F::FloorAnchor<P, D>>,
    ) -> Self {
        let (candidate, cert) = floor.resolve::<P, F>(epoch, scheme.finalizer());
        Self::from_resolved_floor(epoch, scheme, elector, candidate, cert)
    }

    /// Creates a new state machine rooted at `floor`, whose certificate `floor_cert` (under
    /// signed finalize) the caller has verified.
    ///
    /// # Panics
    ///
    /// Panics if the committee is empty, `elector` does not use single-view rotating terms, or
    /// `floor` belongs to another epoch or is at view `u64::MAX`.
    pub(super) fn from_resolved_floor(
        epoch: Epoch,
        scheme: Scheme<P, F>,
        elector: E,
        floor: Candidate<D>,
        floor_cert: Option<Certificate<F::Certificate>>,
    ) -> Self {
        assert!(
            !scheme.participants().is_empty(),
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

        let n = scheme.participants().len();
        let quorum = N3f1::quorum(n) as usize;
        let weak_quorum = N3f1::max_faults(n) as usize + 1;
        let me = scheme.me().and_then(|m| m.signer());
        let configured_floor_view = floor.view();
        let cv = View::new(
            configured_floor_view
                .get()
                .checked_add(1)
                .expect("floor view validated < u64::MAX"),
        );

        Self {
            epoch,
            scheme,
            elector,
            me,
            n,
            quorum,
            weak_quorum,
            started: false,
            replayed_any: false,
            configured_floor_view,
            configured_certificate: floor_cert.clone().map(|cert| (floor.clone(), cert)),
            journal_floor_view: View::zero(),
            replayed_notarizations: BTreeMap::new(),
            replayed_certifications: BTreeSet::new(),
            replayed_nullifications: BTreeMap::new(),
            replayed_finalizations: BTreeMap::new(),
            cv,
            cv_stuck: false,
            tick_seq: 0,
            highest_finalized: floor,
            floor_cert,
            blocked: BTreeSet::new(),
            held: View::zero(),
            answered: BTreeSet::new(),
            views: BTreeMap::new(),
            nullified_runs: BTreeMap::new(),
            public_parent_views: BTreeSet::new(),
            future_views: BTreeMap::new(),
            sender_finalized: BTreeMap::new(),
            finalized_stmt_index: BTreeMap::new(),
            held_children: BTreeMap::new(),
            own_nullified_views: BTreeMap::new(),
            recent_own_nullified: Vec::new(),
            cached_nullified_bms: Some((u64::MAX, Vec::new())),
            max_own_nullified_tick: 0,
            own_value_views: BTreeSet::new(),
            summary_cursor: SummaryCursor::AboveWStar(None, 0),
            summary_b0_cursor: SummaryCursor::AboveWStar(None, 0),
            pending_propose: None,
            pending_verify: None,
            verified_rejected: None,
            #[cfg(test)]
            statement_walk_steps: 0,
            #[cfg(test)]
            summary_scan_steps: 0,
        }
    }

    /// Returns this participant's signer index, or `None` if observing.
    pub const fn me(&self) -> Option<Participant> {
        self.me
    }

    /// Returns the current view `cv`.
    pub const fn current_view(&self) -> View {
        self.cv
    }

    /// Returns the highest finalized candidate (or the configured floor).
    pub const fn highest_finalized(&self) -> &Candidate<D> {
        &self.highest_finalized
    }

    /// Single tracked-window predicate: `view >= highest_finalized.view()`.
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

    /// Returns whether `fast(c)` holds for `id` in `view`.
    #[cfg(test)]
    pub fn is_fast(&self, view: View, id: &Id) -> bool {
        self.views
            .get(&view)
            .and_then(|vs| vs.candidates.get(id))
            .is_some_and(|cs| cs.is_fast)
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
        if view.get() == u64::MAX {
            return Ok(());
        }
        match &record {
            Record::Notarized { candidate, signers } if view > self.configured_floor_view => {
                self.replayed_notarizations
                    .entry((view, candidate.id()))
                    .or_insert_with(|| (candidate.clone(), signers.clone()));
            }
            Record::Nullified { round, signers } if view > self.configured_floor_view => {
                self.replayed_nullifications
                    .entry(view)
                    .or_insert_with(|| (*round, signers.clone()));
            }
            Record::Certified {
                payload,
                success: true,
                ..
            } if view > self.configured_floor_view => {
                self.replayed_certifications.insert((view, *payload));
            }
            Record::Finalized { candidate, signers } if F::TRANSFER.finalizations() => {
                // These checks run before the tracked-window filter, so they also hold when a
                // higher record exists.
                if view.is_zero()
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
                if self
                    .configured_certificate
                    .as_ref()
                    .is_some_and(|(floor, _)| floor.view() == view && floor.id() != id)
                {
                    return Err(ReplayError::ConflictingFinalized(view));
                }
                match self.replayed_finalizations.entry(view) {
                    Entry::Occupied(entry) => {
                        if entry.get().0.id() != id {
                            return Err(ReplayError::ConflictingFinalized(view));
                        }
                    }
                    Entry::Vacant(entry) => {
                        entry.insert((candidate.clone(), signers.clone()));
                    }
                }
                if view > self.journal_floor_view {
                    self.journal_floor_view = view;
                }
            }
            Record::Finalized { candidate, signers } => {
                if view > self.journal_floor_view {
                    self.journal_floor_view = view;
                }
                if view > self.configured_floor_view {
                    self.replayed_finalizations
                        .entry(view)
                        .or_insert_with(|| (candidate.clone(), signers.clone()));
                }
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
        // A latch at the floor view gives no exit and no parent.
        if matches!(record, Record::Fast { .. }) && view <= self.highest_finalized.view() {
            return Ok(());
        }
        self.replayed_any = true;

        match record {
            Record::Vote(vote) => {
                let Some(me) = self.me else {
                    return Err(ReplayError::NotASigner);
                };
                let leader = self.leader(view);
                let vs = self.views.entry(view).or_default();
                match vote {
                    Vote::Notarize(c) => {
                        let id = c.id();
                        if let Some((prev, _, _)) = &vs.own.notarize {
                            if *prev != id {
                                return Err(ReplayError::ConflictingNotarize(view));
                            }
                            return Ok(());
                        }
                        vs.own.notarize = Some((id, c.clone(), 0));
                        vs.senders.entry(me).or_default().notarize = Some(id);
                        let new_tuple = !vs.candidates.contains_key(&id);
                        vs.candidates
                            .entry(id)
                            .or_insert_with(|| CandidateState::new(c.clone()))
                            .notarize
                            .insert(me);
                        if me == leader && vs.leader_proposal.is_none() {
                            vs.leader_proposal = Some((id, c.clone()));
                        }
                        if new_tuple {
                            self.register_held_child(&c);
                        }
                    }
                    Vote::Echo(_) => return Err(ReplayError::EchoWithoutTriggers(view)),
                    Vote::Notarized(c) => {
                        let id = c.id();
                        vs.own.notarized.entry(id).or_insert_with(|| (c.clone(), 0));
                        vs.senders.entry(me).or_default().notarized.insert(id);
                        let new_tuple = !vs.candidates.contains_key(&id);
                        vs.candidates
                            .entry(id)
                            .or_insert_with(|| CandidateState::new(c.clone()))
                            .notarized_votes
                            .insert(me);
                        if new_tuple {
                            self.register_held_child(&c);
                        }
                        self.refresh_own_value_view(view);
                    }
                    Vote::Nullify(_) => {
                        if vs.own.finalize.is_some() {
                            return Err(ReplayError::NullifyFinalizeConflict(view));
                        }
                        vs.own.nullify = Some(0);
                        vs.senders.entry(me).or_default().nullify = true;
                        vs.nullify.insert(me);
                    }
                    Vote::Nullified(_) => {
                        vs.own.nullified = Some(0);
                        vs.senders.entry(me).or_default().nullified = true;
                        vs.nullified_votes.insert(me);
                        self.record_own_nullified(view, 0);
                    }
                    Vote::Finalize(c, sig) => {
                        let id = c.id();
                        if vs.own.nullify.is_some() {
                            return Err(ReplayError::NullifyFinalizeConflict(view));
                        }
                        if let Some((prev, _, _, _)) = &vs.own.finalize {
                            if *prev != id {
                                return Err(ReplayError::ConflictingFinalize(view));
                            }
                            return Ok(());
                        }
                        vs.own.finalize = Some((id, c.clone(), sig.clone(), 0));
                        vs.senders.entry(me).or_default().finalize = Some(id);
                        let new_tuple = !vs.candidates.contains_key(&id);
                        vs.candidates
                            .entry(id)
                            .or_insert_with(|| CandidateState::new(c.clone()))
                            .finalize
                            .insert(me, (sig, SignatureState::Verified));
                        if new_tuple {
                            self.register_held_child(&c);
                        }
                        self.refresh_own_value_view(view);
                    }
                }
            }
            Record::Echo {
                candidate,
                triggers,
            } => {
                let Some(me) = self.me else {
                    return Err(ReplayError::NotASigner);
                };
                let id = candidate.id();
                let leader = self.leader(view);
                let vs = self.views.entry(view).or_default();
                vs.own
                    .echo
                    .entry(id)
                    .or_insert_with(|| (candidate.clone(), 0));
                vs.senders.entry(me).or_default().echo.insert(id);
                let new_tuple = !vs.candidates.contains_key(&id);
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(candidate.clone()))
                    .echo
                    .insert(me);
                // Restore triggering Notarize senders so the 3-Echo per-view bound holds across restarts.
                for sender in triggers.signers().iter() {
                    if self.scheme.participants().key(sender).is_none() {
                        continue;
                    }
                    let sv = vs.senders.entry(sender).or_default();
                    if sv.notarize.is_none() {
                        sv.notarize = Some(id);
                        sv.notarize_durable = true;
                        vs.candidates
                            .entry(id)
                            .or_insert_with(|| CandidateState::new(candidate.clone()))
                            .notarize
                            .insert(sender);
                        if sender == leader && vs.leader_proposal.is_none() {
                            vs.leader_proposal = Some((id, candidate.clone()));
                        }
                    }
                }
                if new_tuple {
                    self.register_held_child(&candidate);
                }
            }
            Record::Notarized { candidate, signers } => {
                let id = candidate.id();
                let payload = candidate.payload;
                let vs = self.views.entry(view).or_default();
                let new_tuple = !vs.candidates.contains_key(&id);
                let cs = vs
                    .candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(candidate.clone()));
                cs.is_notarized = true;
                cs.notarized_signers = Some(signers);
                let is_cert = vs.certified(&payload);
                if new_tuple {
                    self.register_held_child(&candidate);
                }
                if is_cert {
                    self.mark_public_parent(view);
                }
            }
            Record::Nullified { signers, .. } => {
                let vs = self.views.entry(view).or_default();
                vs.is_nullified = true;
                vs.nullified_signers = Some(signers);
                self.mark_nullified_run(view);
            }
            Record::Finalized { candidate, .. } => {
                let id = candidate.id();
                let vs = self.views.entry(view).or_default();
                let new_tuple = !vs.candidates.contains_key(&id);
                let cs = vs
                    .candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(candidate.clone()));
                cs.is_finalized = true;
                if new_tuple {
                    self.register_held_child(&candidate);
                }
                if F::TRANSFER.finalizations() && view >= self.highest_finalized.view() {
                    // The floor takes the first journaled certificate of its view, the one
                    // end_replay reports. At the floor view, the checks above make the ids equal,
                    // and the journal's certificate replaces the configured one.
                    self.floor_cert = self
                        .replayed_finalizations
                        .get(&view)
                        .map(|(_, cert)| cert.clone());
                }
                if view > self.highest_finalized.view() {
                    self.highest_finalized = candidate;
                    self.prune_below(view);
                }
            }
            Record::Certified {
                payload, success, ..
            } => {
                let vs = self.views.entry(view).or_default();
                vs.certify
                    .insert(payload, CertifyStatus::Certified(success));
                let became_eligible = success
                    && vs
                        .candidates
                        .values()
                        .any(|cs| cs.is_notarized && cs.candidate.payload == payload);
                if became_eligible {
                    self.mark_public_parent(view);
                }
                if !success {
                    self.refresh_own_value_view(view);
                }
            }
            Record::Floor(candidate) => {
                let id = candidate.id();
                let vs = self.views.entry(view).or_default();
                let new_tuple = !vs.candidates.contains_key(&id);
                let cs = vs
                    .candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(candidate.clone()));
                cs.is_finalized = true;
                if new_tuple {
                    self.register_held_child(&candidate);
                }
                if view > self.highest_finalized.view() {
                    self.highest_finalized = candidate;
                    self.prune_below(view);
                }
            }
            Record::Fast { candidate, signers } => {
                let id = candidate.id();
                let leader = self.leader(view);
                let vs = self.views.entry(view).or_default();
                let new_tuple = !vs.candidates.contains_key(&id);
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(candidate.clone()))
                    .is_fast = true;
                // Restore the Q1 senders so each sender keeps one Notarize in this view across
                // future-view eviction. An Echo record can name the same candidate.
                for sender in signers.signers().iter() {
                    if self.scheme.participants().key(sender).is_none() {
                        continue;
                    }
                    let sv = vs.senders.entry(sender).or_default();
                    if sv.notarize.is_none() {
                        sv.notarize = Some(id);
                    }
                    if sv.notarize != Some(id) {
                        continue;
                    }
                    sv.notarize_durable = true;
                    vs.candidates
                        .get_mut(&id)
                        .expect("candidate exists")
                        .notarize
                        .insert(sender);
                    if sender == leader && vs.leader_proposal.is_none() {
                        vs.leader_proposal = Some((id, candidate.clone()));
                    }
                }
                if new_tuple {
                    self.register_held_child(&candidate);
                }
            }
        }

        Ok(())
    }

    /// Marks the end of journal replay and activates live execution.
    ///
    /// Persists a configured floor above the journal's highest finalized view: as `Record::Floor`
    /// under [`Unsigned`], as `Record::Finalized` with its certificate under
    /// [`crate::simplex::unsigned::Signed`]. Re-reports replayed `Notarization`, `Certification`,
    /// `Nullification`, and `Finalized` records strictly above the configured floor and at or
    /// above the restored floor. Under signed finalize, it also reports the certificate at the
    /// configured floor when that floor is the restored floor. Prunes below any restored floor,
    /// enters `1 + highest restored exit` (emitting [`Output::Entered`] so callers arm `t_l` and
    /// `t_a` afresh), re-requests missing certifications, and evaluates all rules on restored
    /// state.
    pub fn end_replay(&mut self) -> Vec<Output<P, D, F>> {
        if self.started {
            return Vec::new();
        }
        self.started = true;

        let mut highest_exit = self.highest_finalized.view();
        for (&view, vs) in &self.views {
            if view > highest_exit && vs.exit(&self.highest_finalized) {
                highest_exit = view;
            }
        }
        self.cv = View::new(
            highest_exit
                .get()
                .checked_add(1)
                .expect("restored view validated < u64::MAX"),
        );
        // After a restart into cv, summaries include item 4 (all own votes of cv) immediately.
        self.cv_stuck = self.replayed_any;
        if self.replayed_any {
            self.tick_seq = 1;
        }

        let mut outputs = Vec::new();
        let replayed_nots = std::mem::take(&mut self.replayed_notarizations);
        let replayed_certs = std::mem::take(&mut self.replayed_certifications);
        let replayed_nulls = std::mem::take(&mut self.replayed_nullifications);
        let mut replayed_fins = std::mem::take(&mut self.replayed_finalizations);
        if F::TRANSFER.finalizations() {
            // Keep the journaled certificates at or above the configured floor. A configured floor
            // above the journal is journaled first, once, and kept with them. The loop below
            // reports those at or above the restored floor.
            let configured_floor_view = self.configured_floor_view;
            replayed_fins.retain(|view, _| *view >= configured_floor_view);
            if let Some((candidate, cert)) = self.configured_certificate.take()
                && candidate.view() > self.journal_floor_view
            {
                outputs.push(Output::Record(Record::Finalized {
                    candidate: candidate.clone(),
                    signers: cert.clone(),
                }));
                self.journal_floor_view = candidate.view();
                replayed_fins.insert(candidate.view(), (candidate, cert));
            }
        } else if self.configured_floor_view > self.journal_floor_view {
            // Journal a configured floor above the journal's highest finalized view before any
            // other effect so a later restart with a lower configured floor cannot roll back. Use
            // a dedicated Floor record so it is never re-reported as Activity::Finalization.
            outputs.push(Output::Record(Record::Floor(
                self.highest_finalized.clone(),
            )));
            self.journal_floor_view = self.configured_floor_view;
        }

        // Re-report replayed Notarization, Certification, Nullification, and Finalization facts
        // in ascending view order. A crash before the prune of a restored floor can leave sections
        // below it, and their facts are not re-reported.
        let mut fact_views = BTreeSet::new();
        for &(v, _) in replayed_nots.keys() {
            fact_views.insert(v);
        }
        for &v in replayed_nulls.keys() {
            fact_views.insert(v);
        }
        for &v in replayed_fins.keys() {
            fact_views.insert(v);
        }
        for &v in fact_views.range(self.highest_finalized.view()..) {
            for (&(_, id), (candidate, signers)) in replayed_nots.range(
                (v, Id::ZERO)
                    ..=(
                        v,
                        Id::new(commonware_cryptography::sha256::Digest::from([0xFF; 32])),
                    ),
            ) {
                outputs.push(Output::Report(Activity::Notarization(Notarization {
                    proposal: candidate.proposal(),
                    certificate: signers.clone().into_certificate(),
                })));
                if replayed_certs.contains(&(v, candidate.payload)) {
                    if let Some(cs) = self
                        .views
                        .get_mut(&v)
                        .and_then(|vs| vs.candidates.get_mut(&id))
                    {
                        cs.certification_reported = true;
                    }
                    outputs.push(Output::Report(Activity::Certification(Notarization {
                        proposal: candidate.proposal(),
                        certificate: signers.clone().into_certificate(),
                    })));
                }
            }
            if let Some((round, signers)) = replayed_nulls.get(&v) {
                outputs.push(Output::Report(Activity::Nullification(Nullification {
                    round: *round,
                    certificate: signers.clone().into_certificate(),
                })));
            }
            if let Some((candidate, signers)) = replayed_fins.get(&v) {
                outputs.push(Output::Report(Activity::Finalization(Finalization {
                    proposal: candidate.proposal(),
                    certificate: signers.clone(),
                })));
            }
        }

        let leader = self.leader(self.cv);
        outputs.push(Output::Entered {
            view: self.cv,
            leader,
        });

        // Re-request certify for restored fast or notarized candidates lacking a Certified record.
        let floor_view = self.highest_finalized.view();
        if let Some(after_floor) = floor_view.get().checked_add(1).map(View::new) {
            for (&view, vs) in self.views.range_mut(after_floor..) {
                let mut to_certify = Vec::new();
                for cs in vs.candidates.values() {
                    if (cs.is_notarized || cs.is_fast || cs.q1(self.quorum))
                        && !cs.is_finalized
                        && !vs.certify.contains_key(&cs.candidate.payload)
                    {
                        to_certify.push(cs.candidate.payload);
                    }
                }
                for payload in to_certify {
                    if let std::collections::btree_map::Entry::Vacant(e) = vs.certify.entry(payload)
                    {
                        e.insert(CertifyStatus::Pending);
                        outputs.push(Output::Certify {
                            round: Round::new(self.epoch, view),
                            payload,
                        });
                    }
                }
            }
        }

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
        // Remove any journal sections strictly below the restored floor left behind by a crash
        // between journal sync and prune.
        let restored_floor = self.highest_finalized.view();
        if !restored_floor.is_zero() {
            outputs.push(Output::Pruned(restored_floor));
        }
        outputs
    }

    /// Processes a wire [`Batch`] of statements received directly from `sender`.
    ///
    /// Stops processing the rest of the batch once an [`Output::Block`] names `sender`. A block of
    /// another participant does not stop it.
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

    /// Returns `w*`: the highest view strictly below `cv` in which this node holds a public
    /// parent candidate (finalized, notarized and certified, or the floor).
    fn summary_priority_view(&self) -> View {
        let floor_view = self.highest_finalized.view();
        self.public_parent_views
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

    fn record_own_nullified(&mut self, view: View, cast_tick: u64) {
        if view.is_zero() || view < self.highest_finalized.view() {
            return;
        }
        self.own_nullified_views.insert(view, cast_tick);
        self.max_own_nullified_tick = self.max_own_nullified_tick.max(cast_tick);
        if cast_tick >= self.tick_seq && self.started {
            self.recent_own_nullified.push(view);
            if let Some((ref mut cutoff, _)) = self.cached_nullified_bms
                && *cutoff > cast_tick
            {
                // Existing cache covers all own Nullified votes strictly before cast_tick.
                *cutoff = cast_tick;
            }
            return;
        }
        if let Some((cutoff, ref mut bms)) = self.cached_nullified_bms
            && cast_tick < cutoff
            && !append_nullified_to_bms(self.epoch, bms, view)
        {
            self.cached_nullified_bms = None;
        }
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

    /// Advances `tick_seq` after a summary emission and folds recent own `Nullified` votes into
    /// the bitmap cache in O(1) amortized time.
    fn advance_tick_seq(&mut self) {
        self.tick_seq += 1;
        let recent = std::mem::take(&mut self.recent_own_nullified);
        if let Some((ref mut cutoff, ref mut bms)) = self.cached_nullified_bms {
            let mut ok = true;
            for v in recent {
                if !append_nullified_to_bms(self.epoch, bms, v) {
                    ok = false;
                    break;
                }
            }
            if ok {
                *cutoff = self.tick_seq;
            } else {
                self.cached_nullified_bms = None;
            }
        }
    }

    /// Returns the `NullifiedBitmap` chunks for own `Nullified` votes eligible under `skip_recent`
    /// without scanning the full tracked window on cache hits.
    fn own_nullified_bitmaps(&mut self, skip_recent: bool) -> Vec<NullifiedBitmap> {
        if self.own_nullified_views.is_empty() {
            return Vec::new();
        }
        let cutoff = if skip_recent { self.tick_seq } else { u64::MAX };
        let cache_hit = self.cached_nullified_bms.as_ref().is_some_and(|(c, _)| {
            *c == cutoff
                || (*c > self.max_own_nullified_tick && cutoff > self.max_own_nullified_tick)
        });
        if cache_hit {
            return self
                .cached_nullified_bms
                .as_ref()
                .expect("cache hit")
                .1
                .clone();
        }
        // Fast path when skip_recent == false and cache covers everything except recent votes.
        if !skip_recent
            && let Some((c, ref bms)) = self.cached_nullified_bms
            && c == self.tick_seq
        {
            let mut out = bms.clone();
            let mut ok = true;
            for &v in &self.recent_own_nullified {
                if !append_nullified_to_bms(self.epoch, &mut out, v) {
                    ok = false;
                    break;
                }
            }
            if ok {
                return out;
            }
        }
        // Rebuild cache once (only after prune_below or out-of-order old Nullified vote).
        let mut bms = Vec::new();
        for (&v, &t) in &self.own_nullified_views {
            #[cfg(test)]
            {
                self.summary_scan_steps += 1;
            }
            if t < cutoff {
                append_nullified_to_bms(self.epoch, &mut bms, v);
            }
        }
        self.cached_nullified_bms = Some((cutoff, bms.clone()));
        bms
    }

    fn view_value_stmts(
        &self,
        view: View,
        skip_recent: bool,
        tick_seq: u64,
        dst: &mut Vec<Statement<D, F::WireSignature>>,
    ) {
        let include = |cast_tick: u64| !skip_recent || cast_tick < tick_seq;
        let Some(vs) = self.views.get(&view) else {
            return;
        };
        for (c, t) in vs.own.notarized.values() {
            if !vs.certify_failed(&c.payload) && include(*t) {
                dst.push(Statement::Notarized(c.clone()));
            }
        }
        if let Some((_, c, sig, t)) = &vs.own.finalize
            && include(*t)
        {
            dst.push(Statement::Finalize(c.clone(), sig.clone()));
        }
    }

    /// Appends every own vote of `view` to `dst`: `Notarize`, `Echo`, `Notarized` unless its
    /// certification failed, `Nullify` when `with_nullify` is set, and `Finalize`.
    fn view_all_stmts(
        &self,
        view: View,
        with_nullify: bool,
        skip_recent: bool,
        tick_seq: u64,
        dst: &mut Vec<Statement<D, F::WireSignature>>,
    ) {
        let include = |cast_tick: u64| !skip_recent || cast_tick < tick_seq;
        let Some(vs) = self.views.get(&view) else {
            return;
        };
        if let Some((_, c, t)) = &vs.own.notarize
            && include(*t)
        {
            dst.push(Statement::Notarize(c.clone()));
        }
        for (c, t) in vs.own.echo.values() {
            if include(*t) {
                dst.push(Statement::Echo(c.clone()));
            }
        }
        for (c, t) in vs.own.notarized.values() {
            if !vs.certify_failed(&c.payload) && include(*t) {
                dst.push(Statement::Notarized(c.clone()));
            }
        }
        if with_nullify && vs.own.nullify.is_some_and(include) {
            dst.push(Statement::Nullify(Round::new(self.epoch, view)));
        }
        if let Some((_, c, sig, t)) = &vs.own.finalize
            && include(*t)
        {
            dst.push(Statement::Finalize(c.clone(), sig.clone()));
        }
    }

    /// Returns the first rotating statement at or after `cursor` in rotation order, with its
    /// position and the cursors before and after it. The order wraps once from Seg 2 to Seg 0. A
    /// second wrap, with `wrapped` already set, returns `None`.
    fn next_rotating(
        &mut self,
        rotation: &Rotation<'_>,
        cursor: &mut SummaryCursor,
        wrapped: &mut bool,
        view_buf: &mut Vec<Statement<D, F::WireSignature>>,
    ) -> Option<RotatingStatement<D, F::WireSignature>> {
        loop {
            match *cursor {
                SummaryCursor::AboveWStar(bound, sub_idx) => {
                    let next_v = match bound {
                        None => self
                            .own_value_views
                            .range(rotation.prio_start..)
                            .next_back()
                            .copied(),
                        Some(b) if b >= rotation.prio_start => self
                            .own_value_views
                            .range(rotation.prio_start..=b)
                            .next_back()
                            .copied(),
                        Some(_) => None,
                    };
                    let Some(v) = next_v else {
                        *cursor = SummaryCursor::OlderBitmaps(None);
                        continue;
                    };
                    #[cfg(test)]
                    {
                        self.summary_scan_steps += 1;
                    }
                    // A sub-index counts statements of the bound's own view only.
                    let sub_idx = if bound == Some(v) { sub_idx } else { 0 };
                    let next = match v.previous() {
                        Some(nb) if nb >= rotation.prio_start => {
                            SummaryCursor::AboveWStar(Some(nb), 0)
                        }
                        _ => SummaryCursor::OlderBitmaps(None),
                    };
                    let skip = v.is_zero()
                        || v == rotation.w_star
                        || (rotation.include_cv_all && v == rotation.cv)
                        || rotation.prev_cv == Some(v);
                    if !skip {
                        view_buf.clear();
                        self.view_value_stmts(v, rotation.skip_recent, rotation.tick_seq, view_buf);
                        if sub_idx < view_buf.len() {
                            let before = SummaryCursor::AboveWStar(Some(v), sub_idx);
                            let after = if sub_idx + 1 < view_buf.len() {
                                SummaryCursor::AboveWStar(Some(v), sub_idx + 1)
                            } else {
                                next
                            };
                            let stmt = view_buf.swap_remove(sub_idx);
                            return Some((stmt, (0, v.get(), sub_idx), before, after));
                        }
                    }
                    *cursor = next;
                }
                SummaryCursor::OlderBitmaps(rem_opt) => {
                    let len = rotation.older_bms.len();
                    let rem = rem_opt.unwrap_or(len).min(len);
                    if rem == 0 {
                        *cursor = SummaryCursor::BelowWStar(None, 0);
                        continue;
                    }
                    let idx = rem - 1;
                    let after = if idx > 0 {
                        SummaryCursor::OlderBitmaps(Some(idx))
                    } else {
                        SummaryCursor::BelowWStar(None, 0)
                    };
                    let stmt = Statement::NullifiedBitmap(rotation.older_bms[idx].clone());
                    let before = SummaryCursor::OlderBitmaps(Some(rem));
                    return Some((stmt, (1, idx as u64, 0), before, after));
                }
                SummaryCursor::BelowWStar(bound, sub_idx) => {
                    let next_v = if rotation.w_star <= rotation.floor_view {
                        None
                    } else {
                        match bound {
                            None => self
                                .own_value_views
                                .range(rotation.floor_view..rotation.w_star)
                                .next()
                                .copied(),
                            Some(b) if b < rotation.w_star => self
                                .own_value_views
                                .range(b.max(rotation.floor_view)..rotation.w_star)
                                .next()
                                .copied(),
                            Some(_) => None,
                        }
                    };
                    let Some(v) = next_v else {
                        if *wrapped {
                            return None;
                        }
                        *wrapped = true;
                        *cursor = SummaryCursor::AboveWStar(None, 0);
                        continue;
                    };
                    #[cfg(test)]
                    {
                        self.summary_scan_steps += 1;
                    }
                    // A sub-index counts statements of the bound's own view only.
                    let sub_idx = if bound == Some(v) { sub_idx } else { 0 };
                    let next = v
                        .get()
                        .checked_add(1)
                        .map(View::new)
                        .filter(|nb| *nb < rotation.w_star)
                        .map(|nb| SummaryCursor::BelowWStar(Some(nb), 0));
                    let skip = v.is_zero()
                        || (rotation.include_cv_all && v == rotation.cv)
                        || rotation.prev_cv == Some(v);
                    if !skip {
                        view_buf.clear();
                        self.view_value_stmts(v, rotation.skip_recent, rotation.tick_seq, view_buf);
                        if sub_idx < view_buf.len() {
                            let before = SummaryCursor::BelowWStar(Some(v), sub_idx);
                            let after = if sub_idx + 1 < view_buf.len() {
                                SummaryCursor::BelowWStar(Some(v), sub_idx + 1)
                            } else {
                                next.unwrap_or(SummaryCursor::AboveWStar(None, 0))
                            };
                            let stmt = view_buf.swap_remove(sub_idx);
                            return Some((stmt, (2, v.get(), sub_idx), before, after));
                        }
                    }
                    match next {
                        Some(next) => *cursor = next,
                        None => {
                            if *wrapped {
                                return None;
                            }
                            *wrapped = true;
                            *cursor = SummaryCursor::AboveWStar(None, 0);
                        }
                    }
                }
            }
        }
    }

    fn build_summary_inner(&mut self, skip_recent: bool) -> Vec<Batch<D, F::WireSignature>> {
        if !self.started || self.me.is_none() {
            return Vec::new();
        }

        let tick_seq = self.tick_seq;
        let floor_view = self.highest_finalized.view();
        let cv = self.cv;
        let prev_cv = cv.previous().filter(|v| !v.is_zero() && *v >= floor_view);
        let w_star = self.summary_priority_view();
        let include_cv_all = self.cv_stuck;
        let prio_start = w_star.max(floor_view);

        let mut nullified_bms = self.own_nullified_bitmaps(skip_recent);
        let newest_bm = nullified_bms.pop();
        let older_bms = nullified_bms;

        // Fixed priority prefix (at most 38 statements while the per-view bounds hold; capped at
        // 61, and an excess continues in batch 1):
        // 1. Finalized(c*) for highest finalized candidate (when above genesis).
        // 2. Newest NullifiedBitmap chunk.
        // 3. Own Notarized and Finalize votes of w*.
        // 4. Own votes of cv if stuck (t_l or t_a passed, or restarted into cv).
        // 5. All own votes of cv - 1 except Nullify while a private candidate is its only exit,
        //    otherwise own Notarized and Finalize votes of cv - 1.
        let mut fixed_priority: Vec<Statement<D, F::WireSignature>> = Vec::new();
        if !floor_view.is_zero() {
            fixed_priority.push(Statement::Finalized(self.highest_finalized.clone()));
        }
        if let Some(bm) = newest_bm {
            fixed_priority.push(Statement::NullifiedBitmap(bm));
        }
        if !w_star.is_zero() && w_star >= floor_view {
            self.view_value_stmts(w_star, skip_recent, tick_seq, &mut fixed_priority);
        }
        if include_cv_all {
            self.view_all_stmts(cv, true, skip_recent, tick_seq, &mut fixed_priority);
        }
        if let Some(prev) = prev_cv {
            // A view left on a private candidate alone stays open for the nodes that missed the
            // quorum, so its Notarize and Echo votes are restated as well.
            let open = self
                .views
                .get(&prev)
                .is_some_and(|vs| vs.open_candidate(&self.highest_finalized).is_some());
            if open {
                self.view_all_stmts(prev, false, skip_recent, tick_seq, &mut fixed_priority);
            } else if prev != w_star {
                self.view_value_stmts(prev, skip_recent, tick_seq, &mut fixed_priority);
            }
        }

        // Place the fixed prefix and find the free statement and chunk slots of each batch. A
        // batch holds at most MAX_BATCH_SIZE statements and SUMMARY_BITMAPS_PER_BATCH chunks.
        // The fixed prefix leaves batch 0 at least one free slot beyond its chunk slots, and a
        // longer fixed prefix continues in batch 1.
        let is_chunk =
            |stmt: &Statement<D, F::WireSignature>| matches!(stmt, Statement::NullifiedBitmap(_));
        let free_chunk_slots = |batch: &[Statement<D, F::WireSignature>]| {
            let chunks = batch.iter().filter(|stmt| is_chunk(stmt)).count();
            SUMMARY_BITMAPS_PER_BATCH
                .saturating_sub(chunks)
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
        let chunk_cap: usize = batches.iter().map(|batch| free_chunk_slots(batch)).sum();

        // Pull the window: the rotating statements that follow summary_cursor in rotation order,
        // until the next statement exceeds the free slots of this emission or the rotation ends.
        let rotation = Rotation {
            older_bms: &older_bms,
            floor_view,
            w_star,
            prio_start,
            cv,
            prev_cv,
            include_cv_all,
            skip_recent,
            tick_seq,
        };
        let mut cursor = self.summary_cursor;
        let mut wrapped = false;
        let mut first_pos = None;
        let mut full_cycle = true;
        let mut window: Vec<(Statement<D, F::WireSignature>, SummaryCursor, SummaryCursor)> =
            Vec::new();
        let mut window_chunks = 0usize;
        let mut view_buf: Vec<Statement<D, F::WireSignature>> = Vec::new();
        while let Some((stmt, pos, before, after)) =
            self.next_rotating(&rotation, &mut cursor, &mut wrapped, &mut view_buf)
        {
            if first_pos == Some(pos) {
                break;
            }
            first_pos.get_or_insert(pos);
            let chunk = is_chunk(&stmt);
            if window.len() == item_cap || (chunk && window_chunks == chunk_cap) {
                // Leave the cursor on the rejected statement so the next emission starts on it.
                cursor = before;
                full_cycle = false;
                break;
            }
            window_chunks += usize::from(chunk);
            window.push((stmt, before, after));
            cursor = after;
        }
        if !full_cycle {
            self.summary_cursor = cursor;
        }

        // Batch 0 takes a run of the window that starts at the rotating statement owed to batch
        // 0, and the batch-0 cursor moves past that run. The owed position resolves to the first
        // rotating statement at or after it, so the run starts in whichever window holds that
        // statement. Outside a full cycle the run ends at the end of the window.
        let owed = {
            let mut at = self.summary_b0_cursor;
            let mut owed_wrapped = false;
            self.next_rotating(&rotation, &mut at, &mut owed_wrapped, &mut view_buf)
                .map(|(_, _, before, _)| before)
        };
        let run_start =
            owed.and_then(|owed| window.iter().position(|(_, before, _)| *before == owed));
        let mut run: Vec<usize> = Vec::new();
        if let Some(run_start) = run_start {
            // Leave batch 0 a free slot for every chunk slot it has, so the chunks of the window
            // still fit after the run.
            let chunk_slots = free_chunk_slots(&batches[0]);
            let value_slots = MAX_BATCH_SIZE - batches[0].len() - chunk_slots;
            let (mut values, mut chunks) = (0usize, 0usize);
            for offset in 0..window.len() {
                let mut i = run_start + offset;
                if i >= window.len() {
                    if !full_cycle {
                        break;
                    }
                    i -= window.len();
                }
                if is_chunk(&window[i].0) {
                    if chunks == chunk_slots {
                        break;
                    }
                    chunks += 1;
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
            self.summary_b0_cursor = window[last].2;
        }

        // Batch 0 takes the run. Every other chunk then takes the first batch with a free chunk
        // slot, and every other statement takes the first batch with a free slot. The pull
        // admitted no more statements and chunks than these slots hold.
        let mut rest: Vec<Option<Statement<D, F::WireSignature>>> =
            window.into_iter().map(|(stmt, _, _)| Some(stmt)).collect();
        for i in run {
            batches[0].push(rest[i].take().expect("run indices are distinct"));
        }
        for slot in rest.iter_mut() {
            if slot.as_ref().is_some_and(is_chunk) {
                let batch = batches
                    .iter_mut()
                    .find(|batch| free_chunk_slots(batch) > 0)
                    .expect("pull admits no more chunks than chunk slots");
                batch.push(slot.take().expect("slot holds a chunk"));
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

    /// Periodic summary tick (`t_s`): builds and broadcasts up to `B` summary batches. Omits own
    /// votes cast since the previous periodic or timeout emission.
    ///
    /// Under the signed-finalize variant, an identified participant (signer or keyless member)
    /// also takes the floor view as `held`, forgets which peers it answered, and broadcasts
    /// `Have` with that view.
    pub fn summary_tick(&mut self) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let batches = self.build_summary_inner(true);
        self.advance_tick_seq();
        let mut outputs: Vec<_> = batches.into_iter().map(Output::BroadcastBatch).collect();
        if F::TRANSFER.finalizations() && self.scheme.me().is_some() {
            self.held = self.highest_finalized.view();
            self.answered.clear();
            outputs.push(Output::BroadcastHave(Round::new(self.epoch, self.held)));
        }
        outputs
    }

    /// Handles `Have(round)` from `sender` (signed-finalize variant only).
    ///
    /// When the view of `round` is below the floor view held at the last periodic tick, sends
    /// the current floor certificate to `sender`, at most once for each peer and tick.
    pub fn have(&mut self, sender: Participant, round: Round) -> Vec<Output<P, D, F>> {
        if !self.started || !F::TRANSFER.finalizations() {
            return Vec::new();
        }
        let Some(me) = self.scheme.me() else {
            return Vec::new();
        };
        if self.scheme.participants().key(sender).is_none() {
            return vec![Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            }];
        }
        if sender == me.index()
            || self.blocked.contains(&sender)
            || round.epoch() != self.epoch
            || round.view() >= self.held
            || !self.answered.insert(sender)
        {
            return Vec::new();
        }
        let Some(certificate) = self.floor_cert.clone() else {
            // A floor above genesis always holds its certificate, and held is at most the floor.
            return Vec::new();
        };
        vec![Output::SendFinalization {
            to: sender,
            finalization: Finalization {
                proposal: self.highest_finalized.proposal(),
                certificate,
            },
        }]
    }

    /// Handles a finalization certificate that `sender` handed over (signed-finalize variant
    /// only).
    ///
    /// The node drops a certificate from another epoch. In its own epoch it blocks the sender of a
    /// receipt, a proposal at view zero or the last view, or a proposal whose parent view is at or
    /// above its view. It drops a structurally valid certificate at or below the floor. Above the
    /// floor it verifies once and blocks the sender if verification fails. A valid certificate
    /// moves the floor. It credits no sender with a vote and implies no certify result.
    pub fn finalization(
        &mut self,
        sender: Participant,
        finalization: Finalization<Scheme<P, F>, D>,
    ) -> Vec<Output<P, D, F>> {
        if !self.started || !F::TRANSFER.finalizations() {
            return Vec::new();
        }
        if self.scheme.participants().key(sender).is_none() {
            return vec![Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            }];
        }
        if self.scheme.me().is_some_and(|me| me.index() == sender) || self.blocked.contains(&sender)
        {
            return Vec::new();
        }
        let proposal = &finalization.proposal;
        if proposal.epoch() != self.epoch {
            return Vec::new();
        }
        let mut outputs = Vec::new();
        let view = proposal.view();
        let Certificate::Finalization {
            parent_id,
            certificate,
        } = &finalization.certificate
        else {
            self.block(sender, BlockReason::InvalidCertificate, &mut outputs);
            return outputs;
        };
        if view.is_zero() || view.get() == u64::MAX || proposal.parent >= view {
            self.block(sender, BlockReason::InvalidCertificate, &mut outputs);
            return outputs;
        }
        if view <= self.highest_finalized.view() {
            return outputs;
        }
        let candidate = Candidate::new(
            proposal.round,
            proposal.parent,
            *parent_id,
            proposal.payload,
        );
        if !self
            .scheme
            .finalizer()
            .verify_handover_certificate(&candidate.id(), certificate)
        {
            self.block(sender, BlockReason::InvalidCertificate, &mut outputs);
            return outputs;
        }
        if let Some(cs) = self
            .views
            .get_mut(&view)
            .and_then(|vs| vs.candidates.get_mut(&candidate.id()))
        {
            cs.is_finalized = true;
        }
        self.decide(candidate, finalization.certificate, &mut outputs);
        let _ = self.advance_views_and_settle(&mut outputs);
        self.evaluate_current_view(&mut outputs);
        outputs
    }

    /// Handles the application response to an [`Output::Propose`] request.
    ///
    /// Passing `None` indicates the application failed to build a proposal, which is a timeout
    /// trigger for `view` (R5).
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

        let Some(me) = self.me else {
            return outputs;
        };
        if self.leader(view) != me {
            return outputs;
        }
        if self
            .views
            .get(&view)
            .is_some_and(|vs| vs.own.notarize.is_some() || vs.own.nullify.is_some())
        {
            return outputs;
        }

        // The parent stays usable while it is the floor, a public parent above the floor, or the
        // private parent of this view. Otherwise the build is spent, because the application is
        // asked for at most one payload in each view.
        let floor_view = self.highest_finalized.view();
        let parent_id = parent.id();
        let usable = if parent.view() < floor_view {
            false
        } else if parent.view() == floor_view {
            parent_id == self.highest_finalized.id()
        } else {
            self.views.get(&parent.view()).is_some_and(|vs| {
                vs.candidates
                    .get(&parent_id)
                    .is_some_and(|cs| vs.is_public(cs))
            }) || self
                .r1_private_parent(view)
                .is_some_and(|p| p.id() == parent_id)
        };
        if !usable {
            self.trigger_timeout_nullify(view, &mut outputs);
            return outputs;
        }

        let Some(payload) = payload else {
            self.trigger_timeout_nullify(view, &mut outputs);
            return outputs;
        };

        let round = Round::new(self.epoch, view);
        let candidate = Candidate::new(round, parent.view(), parent.id(), payload);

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

        let floor_view = self.highest_finalized.view();
        if candidate.parent_view < floor_view
            || (candidate.parent_view == floor_view
                && candidate.parent_id != self.highest_finalized.id())
        {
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

        vs.certify
            .insert(payload, CertifyStatus::Certified(success));
        outputs.push(Output::Record(Record::Certified {
            round,
            payload,
            success,
        }));

        if success {
            let mut became_eligible = false;
            for cs in vs.candidates.values_mut() {
                if cs.candidate.payload == payload && cs.is_notarized {
                    became_eligible = true;
                    if !cs.certification_reported
                        && let Some(signers) = cs.notarized_signers.clone()
                    {
                        cs.certification_reported = true;
                        outputs.push(Output::Report(Activity::Certification(Notarization {
                            proposal: cs.candidate.proposal(),
                            certificate: signers.into_certificate(),
                        })));
                    }
                }
            }
            if became_eligible {
                self.mark_public_parent(view);
            }
            self.after_view_updated(view, &mut outputs);
        } else {
            self.refresh_own_value_view(view);
            if view == self.cv {
                // certify returning false is a timeout trigger in the current view.
                self.after_view_updated(view, &mut outputs);
            }
        }

        outputs
    }

    /// Handles a `t_l` (leader) or `t_a` (advance) timeout firing in `view`.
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
        // timeout stay eligible for the very next periodic summary tick.
        self.advance_tick_seq();
        outputs
    }

    fn process_statement(
        &mut self,
        sender: Participant,
        stmt: Statement<D, F::WireSignature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        if self.scheme.participants().key(sender).is_none() {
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

    fn process_nullified_bitmap(
        &mut self,
        sender: Participant,
        bm: NullifiedBitmap,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let floor_view = self.highest_finalized.view();
        let cv = self.cv;
        let mut in_window = Vec::new();
        let mut above_cv = Vec::new();
        for v in bm.views() {
            if v <= floor_view {
                continue;
            }
            if v <= cv {
                in_window.push(v);
            } else {
                above_cv.push(v);
            }
        }

        for v in in_window {
            self.process_vote(sender, Vote::Nullified(Round::new(self.epoch, v)), outputs);
        }
        // Cap future views processed from a single bitmap to the sender's K highest views.
        let keep_start = above_cv.len().saturating_sub(FUTURE_VIEW_BUDGET);
        for v in &above_cv[keep_start..] {
            self.process_vote(sender, Vote::Nullified(Round::new(self.epoch, *v)), outputs);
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
            self.register_held_child(&cand);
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

    fn register_held_child(&mut self, cand: &Candidate<D>) {
        let floor_view = self.highest_finalized.view();
        let cv = cand.view();
        let pv = cand.parent_view;
        if cv > floor_view && pv > floor_view && pv < cv {
            self.held_children
                .entry((pv, cand.parent_id))
                .or_default()
                .insert((cv, cand.id()));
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
        let Some(vs) = self.views.get_mut(&view) else {
            return;
        };
        let removed = vs.compact_below_cv();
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
    /// own `Notarized` is owed, or made `|N| >= Q` while `notarized` is unset. Under the pure
    /// variant, also tracks in `best` the highest walked candidate that meets finality
    /// (`|F| >= W` or `|FV| >= Q`).
    fn propagate_statement_support(
        &mut self,
        sender: Participant,
        start_v: View,
        start_id: Id,
        best: &mut Option<(View, Id)>,
        dirty_views: &mut BTreeSet<View>,
    ) {
        let floor_view = self.highest_finalized.view();
        let can_vote = self.me.is_some();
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

    /// Settles statement propagation in order:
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
            // Re-evaluate current view: a new floor or newly latched parent enables R1 and R2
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

    /// R8 via `|F(c)| >= W` or `|FV(c)| >= Q` during statement propagation (pure variant only):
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

    /// R8: journals `Finalized(candidate)` with `signers` and reports it. A signer also broadcasts
    /// the decision as `Finalized(candidate)` once. Then `highest_finalized` moves to
    /// `candidate` and views strictly below it are pruned. A receiver that accepts the statement
    /// can count this node in `N` (and in `FV` under the pure variant) before the next summary.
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
        outputs.push(Output::Report(Activity::Finalization(Finalization {
            proposal: candidate.proposal(),
            certificate: signers.clone(),
        })));
        if self.me.is_some() {
            outputs.push(Output::BroadcastFinalized(candidate.clone()));
        }
        if F::TRANSFER.finalizations() {
            self.floor_cert = Some(signers);
        }
        self.highest_finalized = candidate;
        self.prune_below(view);
        outputs.push(Output::Pruned(view));
    }

    /// Emits [`Output::Block`] for `sender`. Under the signed-finalize variant, a committee member
    /// also enters the blocked set and each of its pending `Finalize` signatures, in every view,
    /// becomes invalid.
    fn block(
        &mut self,
        sender: Participant,
        reason: BlockReason,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        outputs.push(Output::Block { sender, reason });
        if !F::TRANSFER.finalizations()
            || self.scheme.participants().key(sender).is_none()
            || !self.blocked.insert(sender)
        {
            return;
        }
        for vs in self.views.values_mut() {
            for cs in vs.candidates.values_mut() {
                if let Some((_, state)) = cs.finalize.get_mut(&sender)
                    && *state == SignatureState::Pending
                {
                    *state = SignatureState::Invalid;
                }
            }
        }
    }

    /// Returns the state in which a peer's `Finalize` signature enters: `Pending` when it
    /// carries a signature, `Verified` when it carries nothing to check.
    const fn peer_signature_state() -> SignatureState {
        if F::TRANSFER.finalizations() {
            SignatureState::Pending
        } else {
            SignatureState::Verified
        }
    }

    /// R8 under the signed-finalize variant: looks for a certificate among the stored `Finalize`
    /// signatures of the candidate in `view` that is not finalized and holds a quorum of
    /// signatures not found invalid. A sender has one `Finalize` in a view and `2Q > n`, so at
    /// most one candidate qualifies.
    ///
    /// A quorum of verified signatures assembles at once. Otherwise, one quorum attempt runs.
    /// `Ok` returns an authenticated certificate. `Err` gives every pending signature a verdict
    /// and blocks each sender whose signature failed. A verified quorum after the verdicts
    /// assembles in the same step.
    fn certificate_from_signatures(
        &mut self,
        view: View,
        outputs: &mut Vec<Output<P, D, F>>,
    ) -> Option<(Candidate<D>, Certificate<F::Certificate>)> {
        let id = self
            .views
            .get(&view)?
            .candidates
            .iter()
            .find_map(|(&id, cs)| {
                let counted = cs
                    .finalize
                    .values()
                    .filter(|(_, state)| *state != SignatureState::Invalid)
                    .count();
                (!cs.is_finalized && counted >= self.quorum).then_some(id)
            })?;
        let cs = self.views.get(&view)?.candidates.get(&id)?;
        let candidate = cs.candidate.clone();
        let verified = cs.signatures(SignatureState::Verified);
        if verified.len() >= self.quorum {
            return Some(self.assemble_verified(candidate, verified));
        }
        let pending = cs.signatures(SignatureState::Pending);
        let (passed, failed) = match self
            .scheme
            .finalizer()
            .optimistic_assemble(&id, &pending, &verified)
        {
            Ok(inner) => {
                let cert = Certificate::finalization(candidate.parent_id, inner);
                return Some((candidate, cert));
            }
            Err(verdicts) => verdicts,
        };
        let pending: Vec<Participant> = pending.into_iter().map(|(p, _)| p).collect();
        debug_assert!(
            pending
                .iter()
                .all(|p| passed.contains(p) || failed.contains(p)),
            "the inner scheme gives every pending signature a verdict"
        );
        let passed: BTreeSet<Participant> = passed.into_iter().collect();
        let cs = self.views.get_mut(&view)?.candidates.get_mut(&id)?;
        // The inner scheme gives every pending signature a verdict. A signature left without
        // one also becomes invalid, so that no attempt leaves a pending signature, but its
        // sender is not blocked because no check found it faulty.
        for signer in &pending {
            if let Some((_, state)) = cs.finalize.get_mut(signer) {
                *state = if passed.contains(signer) {
                    SignatureState::Verified
                } else {
                    SignatureState::Invalid
                };
            }
        }
        for sender in failed {
            self.block(sender, BlockReason::InvalidSignature, outputs);
        }
        let cs = self.views.get(&view)?.candidates.get(&id)?;
        let verified = cs.signatures(SignatureState::Verified);
        if verified.len() >= self.quorum {
            return Some(self.assemble_verified(candidate, verified));
        }
        None
    }

    /// Assembles a finalization certificate for `candidate` from a quorum of verified signatures.
    fn assemble_verified(
        &self,
        candidate: Candidate<D>,
        verified: Vec<(Participant, &F::WireSignature)>,
    ) -> (Candidate<D>, Certificate<F::Certificate>) {
        let inner = self
            .scheme
            .finalizer()
            .assemble(verified.into_iter().map(|(p, sig)| (p, sig.clone())))
            .expect("a quorum of verified Finalize signatures assembles");
        let cert = Certificate::finalization(candidate.parent_id, inner);
        (candidate, cert)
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

        // Below cv: count only N(c), Nullified, Finalize, and Finalized.
        // Drop Notarize, Echo, and Nullify.
        if view < self.cv {
            match &vote {
                Vote::Notarize(_) | Vote::Echo(_) | Vote::Nullify(_) => return,
                Vote::Notarized(_) | Vote::Nullified(_) | Vote::Finalize(..) => {}
            }
        }

        // Above cv: enforce per-sender future-view budget K for peer votes.
        if view > self.cv && Some(sender) != self.me && !self.admit_future_view(sender, view) {
            return;
        }

        let new_cand_id = vote.candidate().map(Candidate::id);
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
        if new_tuple {
            if let Some(id) = new_cand_id {
                self.on_new_view_candidate(view, id, outputs);
            }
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
    ///
    /// A `Notarize` that replay restored from an own `Record::Echo` or a `Record::Fast` is kept,
    /// with its place in the candidate's `Notarize` set and the leader proposal it set.
    fn evict_sender_from_future_view(&mut self, sender: Participant, view: View) {
        let leader = self.leader(view);
        let mut remove_view = false;
        let mut removed = Vec::new();
        if let Some(vs) = self.views.get_mut(&view) {
            let kept = match vs.senders.get_mut(&sender) {
                Some(sv) if sv.notarize_durable => {
                    let kept = sv.notarize;
                    *sv = SenderViewState {
                        notarize: kept,
                        notarize_durable: true,
                        ..Default::default()
                    };
                    kept
                }
                _ => {
                    vs.senders.remove(&sender);
                    None
                }
            };
            vs.nullify.remove(&sender);
            vs.nullified_votes.remove(&sender);
            if sender == leader && kept.is_none() {
                vs.leader_proposal = None;
                vs.leader_static_failed = false;
            }
            vs.candidates.retain(|&id, cs| {
                cs.remove_sender(sender, kept == Some(id));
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
            remove_view = !vs.has_durable_or_own() && vs.senders.is_empty();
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
    /// Returns `(inserted, new_candidate_tuple)`, or the fault that blocks `sender`. Excess
    /// `Echo` (> 3) and `Notarized` (> 8) candidates per sender per view are dropped silently
    /// without blocking.
    fn insert_peer_vote(
        &mut self,
        sender: Participant,
        vote: Vote<D, F::WireSignature>,
    ) -> Result<(bool, bool), BlockReason> {
        let view = vote.view();
        let leader = self.leader(view);
        let vs = self.views.entry(view).or_default();

        match vote {
            Vote::Notarize(c) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if let Some(prev) = sv.notarize {
                    if prev == id {
                        return Ok((false, false));
                    }
                    return Err(BlockReason::ConflictingNotarize);
                }
                sv.notarize = Some(id);
                let new_tuple = !vs.candidates.contains_key(&id);
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(c.clone()))
                    .notarize
                    .insert(sender);
                if sender == leader && vs.leader_proposal.is_none() {
                    vs.leader_proposal = Some((id, c.clone()));
                }
                if new_tuple {
                    self.register_held_child(&c);
                }
                Ok((true, new_tuple))
            }
            Vote::Echo(c) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if sv.echo.contains(&id) || sv.echo.len() >= MAX_ECHO_PER_SENDER {
                    return Ok((false, false));
                }
                sv.echo.insert(id);
                let new_tuple = !vs.candidates.contains_key(&id);
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(c.clone()))
                    .echo
                    .insert(sender);
                if new_tuple {
                    self.register_held_child(&c);
                }
                Ok((true, new_tuple))
            }
            Vote::Notarized(c) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if sv.notarized.contains(&id) || sv.notarized.len() >= MAX_NOTARIZED_PER_SENDER {
                    return Ok((false, false));
                }
                sv.notarized.insert(id);
                let new_tuple = !vs.candidates.contains_key(&id);
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(c.clone()))
                    .notarized_votes
                    .insert(sender);
                if new_tuple {
                    self.register_held_child(&c);
                }
                Ok((true, new_tuple))
            }
            Vote::Nullify(_) => {
                let sv = vs.senders.entry(sender).or_default();
                if sv.nullify {
                    return Ok((false, false));
                }
                if sv.finalize.is_some() {
                    return Err(BlockReason::NullifyFinalize);
                }
                sv.nullify = true;
                vs.nullify.insert(sender);
                Ok((true, false))
            }
            Vote::Nullified(_) => {
                let sv = vs.senders.entry(sender).or_default();
                if sv.nullified {
                    return Ok((false, false));
                }
                sv.nullified = true;
                vs.nullified_votes.insert(sender);
                Ok((true, false))
            }
            Vote::Finalize(c, sig) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if let Some(prev) = sv.finalize {
                    if prev == id {
                        return Ok((false, false));
                    }
                    return Err(BlockReason::ConflictingFinalize);
                }
                if sv.nullify {
                    return Err(BlockReason::NullifyFinalize);
                }
                sv.finalize = Some(id);
                let new_tuple = !vs.candidates.contains_key(&id);
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(c.clone()))
                    .finalize
                    .insert(sender, (sig.detached(), Self::peer_signature_state()));
                if new_tuple {
                    self.register_held_child(&c);
                }
                Ok((true, new_tuple))
            }
        }
    }

    /// Journals an own `Echo(c)` together with its triggering `Notarize(c)` senders,
    /// broadcasts it, and counts it locally.
    fn cast_own_echo(
        &mut self,
        candidate: Candidate<D>,
        triggers: Certificate<Never>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let me = self.me.expect("only a signer casts own votes");
        let view = candidate.view();
        let id = candidate.id();
        let tick = self.tick_seq;

        outputs.push(Output::Record(Record::Echo {
            candidate: candidate.clone(),
            triggers,
        }));
        outputs.push(Output::Broadcast(Vote::Echo(candidate.clone())));

        let vs = self.views.entry(view).or_default();
        debug_assert!(!vs.own.echo.contains_key(&id));
        vs.own.echo.insert(id, (candidate.clone(), tick));
        // The trigger sets of own Echo votes in one view are disjoint, and each holds at least W
        // peers, so they stay within the per-sender bound.
        debug_assert!(vs.own.echo.len() <= MAX_ECHO_PER_SENDER);
        vs.senders.entry(me).or_default().echo.insert(id);
        let new_tuple = !vs.candidates.contains_key(&id);
        vs.candidates
            .entry(id)
            .or_insert_with(|| CandidateState::new(candidate.clone()))
            .echo
            .insert(me);
        if new_tuple {
            self.register_held_child(&candidate);
        }
    }

    /// Journals, broadcasts, and locally counts an own vote (all kinds except `Echo`).
    /// Returns `Some((view, id))` if this vote inserted a new candidate tuple into `self.views`.
    fn cast_own_vote(
        &mut self,
        vote: Vote<D, F::WireSignature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) -> Option<(View, Id)> {
        let me = self.me.expect("only a signer casts own votes");
        let view = vote.view();
        let leader = self.leader(view);
        let tick = self.tick_seq;

        debug_assert!(!matches!(vote, Vote::Echo(_)), "use cast_own_echo for Echo");
        outputs.push(Output::Record(Record::Vote(vote.clone())));
        outputs.push(Output::Broadcast(vote.clone()));

        let is_nullified = matches!(vote, Vote::Nullified(_));
        let is_value = matches!(vote, Vote::Notarized(_) | Vote::Finalize(..));
        let mut new_cand: Option<Candidate<D>> = None;
        let vs = self.views.entry(view).or_default();
        match vote {
            Vote::Notarize(c) => {
                let id = c.id();
                debug_assert!(vs.own.notarize.is_none());
                debug_assert!(vs.own.nullify.is_none());
                vs.own.notarize = Some((id, c.clone(), tick));
                vs.senders.entry(me).or_default().notarize = Some(id);
                if !vs.candidates.contains_key(&id) {
                    new_cand = Some(c.clone());
                }
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(c.clone()))
                    .notarize
                    .insert(me);
                if me == leader && vs.leader_proposal.is_none() {
                    vs.leader_proposal = Some((id, c));
                }
            }
            Vote::Echo(_) => unreachable!("use cast_own_echo for Echo"),
            Vote::Notarized(c) => {
                let id = c.id();
                debug_assert!(!vs.own.notarized.contains_key(&id));
                vs.own.notarized.insert(id, (c.clone(), tick));
                vs.senders.entry(me).or_default().notarized.insert(id);
                if !vs.candidates.contains_key(&id) {
                    new_cand = Some(c.clone());
                }
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(c))
                    .notarized_votes
                    .insert(me);
            }
            Vote::Nullify(_) => {
                debug_assert!(vs.own.nullify.is_none());
                debug_assert!(vs.own.finalize.is_none());
                vs.own.nullify = Some(tick);
                vs.senders.entry(me).or_default().nullify = true;
                vs.nullify.insert(me);
            }
            Vote::Nullified(_) => {
                debug_assert!(vs.own.nullified.is_none());
                vs.own.nullified = Some(tick);
                vs.senders.entry(me).or_default().nullified = true;
                vs.nullified_votes.insert(me);
            }
            Vote::Finalize(c, sig) => {
                let id = c.id();
                debug_assert!(vs.own.finalize.is_none());
                debug_assert!(vs.own.nullify.is_none());
                debug_assert!(vs.own.nullified.is_none());
                vs.own.finalize = Some((id, c.clone(), sig.clone(), tick));
                vs.senders.entry(me).or_default().finalize = Some(id);
                if !vs.candidates.contains_key(&id) {
                    new_cand = Some(c.clone());
                }
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(c))
                    .finalize
                    .insert(me, (sig, SignatureState::Verified));
            }
        }
        if is_nullified {
            self.record_own_nullified(view, tick);
        }
        if is_value {
            self.refresh_own_value_view(view);
        }
        new_cand.map(|c| {
            self.register_held_child(&c);
            (c.view(), c.id())
        })
    }

    /// R5 NULLIFY: runs only for a local timeout trigger in `view == self.cv`: a timer, a dropped
    /// proposal, a failed verification, or a failed R2 static check. It casts nothing in the
    /// terminal view `u64::MAX`, where a timeout still marks the view stuck and sends a summary.
    /// The other R5 trigger, `certify = false` in `cv`, cannot occur there because `certified`
    /// drops view `u64::MAX`.
    fn trigger_timeout_nullify(&mut self, view: View, outputs: &mut Vec<Output<P, D, F>>) {
        if view != self.cv || view.get() == u64::MAX || self.me.is_none() {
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

    /// Iterates R3, R4, R6, the FAST latch, R7, quorum facts (notarized/nullified/finalized),
    /// and CERTIFY on `view` until no further local transition fires.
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
            let mut new_echoes: Vec<(Candidate<D>, Certificate<Never>)> = Vec::new();
            let mut new_votes: Vec<Vote<D, F::WireSignature>> = Vec::new();
            if self.me.is_some() {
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
                            let triggers = Certificate::<Never>::new(
                                self.n as u32,
                                cs.notarize.iter().copied(),
                            )
                            .expect("weak quorum of distinct in-range senders");
                            new_echoes.push((cs.candidate.clone(), triggers));
                        }
                    }
                }

                // R4 NOTARIZED: Q2(c) [current view only], or |N(c)| >= W [any tracked view].
                for (id, cs) in &vs.candidates {
                    let q2_trigger = is_cv && cs.q2(self.quorum);
                    let n_trigger = cs.n_count() >= self.weak_quorum;
                    if (q2_trigger || n_trigger) && !vs.own.notarized.contains_key(id) {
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
                if vs.own.nullified.is_none()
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

            // FAST [current view only]: latch fast(c) on Q1(c) after the own votes of R3 and R4
            // and journal it before R7 reads it. Each sender counts one first Notarize in a view,
            // so at most one candidate holds Q1.
            if is_cv {
                let quorum = self.quorum;
                let vs = self.views.get_mut(&view).expect("view exists");
                if let Some(cs) = vs
                    .candidates
                    .values_mut()
                    .find(|cs| !cs.is_fast && cs.q1(quorum))
                {
                    let signers = self
                        .scheme
                        .receipt_never(cs.notarize.iter().copied())
                        .expect("quorum of distinct in-range senders");
                    cs.is_fast = true;
                    outputs.push(Output::Record(Record::Fast {
                        candidate: cs.candidate.clone(),
                        signers,
                    }));
                    continue;
                }
            }

            // R7 FINALIZE [any tracked view at or below cv].
            // Trigger: (fast(c) OR notarized(c)) AND certified(c), with my_notarize in {none, c}.
            if self.me.is_some() && view <= self.cv {
                let vs = self.views.get(&view).expect("view exists");
                let finalize_candidate = if vs.own.finalize.is_none()
                    && vs.own.nullify.is_none()
                    && vs.own.nullified.is_none()
                {
                    vs.candidates.iter().find_map(|(id, cs)| {
                        let triggered =
                            (cs.is_fast || cs.is_notarized) && vs.certified(&cs.candidate.payload);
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
                        .scheme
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
            let newly_notarized: Vec<(Id, Candidate<D>, Certificate<Never>, bool)> = {
                let vs = self.views.get(&view).expect("view exists");
                vs.candidates
                    .iter()
                    .filter_map(|(&id, cs)| {
                        if !cs.is_notarized && cs.n_count() >= self.quorum {
                            let signers = self
                                .scheme
                                .receipt_never(cs.n_senders())
                                .expect("quorum of distinct in-range senders");
                            let is_cert = vs.certified(&cs.candidate.payload);
                            Some((id, cs.candidate.clone(), signers, is_cert))
                        } else {
                            None
                        }
                    })
                    .collect()
            };
            for (id, candidate, signers, is_cert) in newly_notarized {
                let vs = self.views.get_mut(&view).expect("view exists");
                let cs = vs.candidates.get_mut(&id).expect("candidate exists");
                cs.is_notarized = true;
                cs.notarized_signers = Some(signers.clone());
                outputs.push(Output::Record(Record::Notarized {
                    candidate: candidate.clone(),
                    signers: signers.clone(),
                }));
                outputs.push(Output::Report(Activity::Notarization(Notarization {
                    proposal: candidate.proposal(),
                    certificate: signers.clone().into_certificate(),
                })));
                if is_cert {
                    if !cs.certification_reported {
                        cs.certification_reported = true;
                        outputs.push(Output::Report(Activity::Certification(Notarization {
                            proposal: candidate.proposal(),
                            certificate: signers.into_certificate(),
                        })));
                    }
                    self.mark_public_parent(view);
                }
                progress = true;
            }

            // nullified(v) := |Nullified(v)| >= Q.
            let newly_nullified = {
                let vs = self.views.get(&view).expect("view exists");
                if !vs.is_nullified && vs.nullified_votes.len() >= self.quorum {
                    Some(
                        self.scheme
                            .receipt_never(vs.nullified_votes.iter().copied())
                            .expect("quorum of distinct in-range senders"),
                    )
                } else {
                    None
                }
            };
            if let Some(signers) = newly_nullified {
                let vs = self.views.get_mut(&view).expect("view exists");
                vs.is_nullified = true;
                vs.nullified_signers = Some(signers.clone());
                self.mark_nullified_run(view);
                outputs.push(Output::Record(Record::Nullified {
                    round,
                    signers: signers.clone(),
                }));
                outputs.push(Output::Report(Activity::Nullification(Nullification {
                    round,
                    certificate: signers.into_certificate(),
                })));
                progress = true;
            }

            // R8 DECIDE: |FV(c)| >= Q under the pure variant, a finalization certificate from
            // Finalize signatures under the signed-finalize variant.
            let decided = if F::TRANSFER.finalizations() {
                self.certificate_from_signatures(view, outputs)
            } else {
                let vs = self.views.get(&view).expect("view exists");
                vs.candidates.values().find_map(|cs| {
                    (!cs.is_finalized && cs.fv_count() >= self.quorum).then(|| {
                        let signers = self
                            .scheme
                            .receipt(cs.fv_senders())
                            .expect("quorum of distinct in-range senders");
                        (cs.candidate.clone(), signers)
                    })
                })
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
            let to_certify: Vec<D> = {
                let vs = self.views.get(&view).expect("view exists");
                vs.candidates
                    .values()
                    .filter_map(|cs| {
                        if (cs.q1(self.quorum) || cs.is_notarized)
                            && !cs.is_finalized
                            && !vs.certify.contains_key(&cs.candidate.payload)
                        {
                            Some(cs.candidate.payload)
                        } else {
                            None
                        }
                    })
                    .collect()
            };
            if !to_certify.is_empty() {
                let vs = self.views.get_mut(&view).expect("view exists");
                for payload in to_certify {
                    if let std::collections::btree_map::Entry::Vacant(e) = vs.certify.entry(payload)
                    {
                        e.insert(CertifyStatus::Pending);
                        outputs.push(Output::Certify { round, payload });
                    }
                }
            }

            if !progress {
                break;
            }
        }
    }

    /// R0 ENTER: advances `cv` to `u + 1` for the highest `u >= cv` with `exit(u)`.
    fn maybe_advance_view(&mut self, outputs: &mut Vec<Output<P, D, F>>) -> bool {
        let mut highest_exit: Option<View> = None;
        if self.highest_finalized.view() >= self.cv {
            highest_exit = Some(self.highest_finalized.view());
        }
        for (&view, vs) in self.views.range(self.cv..) {
            if vs.exit(&self.highest_finalized) {
                highest_exit = Some(highest_exit.map_or(view, |prev| prev.max(view)));
            }
        }

        let Some(u) = highest_exit else {
            return false;
        };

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
        let Some(me) = self.me else {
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
            .scheme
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
        if let Some(parent) = self.r1_private_parent(view) {
            return Some(parent.clone());
        }
        let target_w = self
            .public_parent_views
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
                .and_then(ViewState::public_parent)
                .cloned()
        }
    }

    /// Returns the private parent that R1 may use in `view`: the candidate of `view - 1` that is
    /// private on the floor while `view - 1` has no public exit.
    fn r1_private_parent(&self, view: View) -> Option<&Candidate<D>> {
        self.views
            .get(&view.previous()?)?
            .open_candidate(&self.highest_finalized)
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
        let floor_view = self.highest_finalized.view();
        if w >= view || w < floor_view {
            if let Some(vs) = self.views.get_mut(&view) {
                vs.leader_static_failed = true;
            }
            self.trigger_timeout_nullify(view, outputs);
            return;
        }

        let parent = if w == floor_view {
            if self.highest_finalized.id() == cand.parent_id {
                Some(self.highest_finalized.clone())
            } else {
                if let Some(vs) = self.views.get_mut(&view) {
                    vs.leader_static_failed = true;
                }
                self.trigger_timeout_nullify(view, outputs);
                return;
            }
        } else {
            self.views
                .get(&w)
                .and_then(|vs| {
                    vs.parent_if_eligible(&cand.parent_id, &self.highest_finalized, view)
                })
                .cloned()
        };
        let Some(parent) = parent else {
            return;
        };

        if !self.all_nullified_between_readonly(w, view) {
            return;
        }

        let leader_key = self
            .scheme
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

    /// Marks `view` in `public_parent_views` when strictly above `highest_finalized`.
    fn mark_public_parent(&mut self, view: View) {
        if view > self.highest_finalized.view() {
            self.public_parent_views.insert(view);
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

    /// Drops all tracked views strictly below `floor_view` and covered incremental indexes.
    fn prune_below(&mut self, floor_view: View) {
        self.views.retain(|v, _| *v >= floor_view);
        self.own_nullified_views
            .retain(|v, _| *v >= floor_view && !v.is_zero());
        self.recent_own_nullified
            .retain(|v| *v >= floor_view && !v.is_zero());
        self.cached_nullified_bms = None;
        self.max_own_nullified_tick = self
            .own_nullified_views
            .values()
            .copied()
            .max()
            .unwrap_or(0);
        self.own_value_views
            .retain(|v| *v >= floor_view && !v.is_zero());
        self.public_parent_views.retain(|v| *v > floor_view);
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
        self.held_children.retain(|(pv, _), children| {
            children.retain(|(cv, _)| *cv > floor_view);
            *pv > floor_view && !children.is_empty()
        });
    }

    /// Verifies exact bounds and consistency of all statement-finality auxiliary maps.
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
            scheme::{Signature, fixture},
            types::Floor,
        },
    };
    use commonware_codec::{Decode, Encode};
    use commonware_cryptography::{ed25519::PublicKey, sha256::Digest as Sha256Digest};
    use commonware_utils::test_rng;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    type TestState = State<PublicKey, Sha256Digest, RoundRobinElector<Scheme<PublicKey>>>;
    type TestOutputs = Vec<Output<PublicKey, Sha256Digest>>;
    type AnyState<F> = State<PublicKey, Sha256Digest, RoundRobinElector<Scheme<PublicKey, F>>, F>;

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
            .map(|scheme| {
                let elector = RoundRobin::<commonware_cryptography::Sha256>::default()
                    .build(scheme.participants());
                State::new(epoch, scheme, elector, genesis.clone())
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
        // The candidate sits directly on the floor, so the leader leaves view 1 in this turn.
        let rec_cert = out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Certified { .. })))
            .unwrap();
        let entered = out
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)))
            .unwrap();
        assert!(rec_cert < entered);
        assert_eq!(states[l_idx].current_view(), View::new(2));

        let _ = states[l_idx].vote(Participant::from_usize(f_idx), finalize_vote.clone());
        let out = states[l_idx].vote(Participant::from_usize(f2_idx), finalize_vote.clone());
        let rec_fin = out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Finalized { .. })))
            .unwrap();
        let rep_fin = out
            .iter()
            .position(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            .unwrap();
        let pruned = out
            .iter()
            .position(|o| matches!(o, Output::Pruned(v) if *v == View::new(1)))
            .unwrap();
        assert!(rec_fin < rep_fin && rec_fin < pruned);
        assert_eq!(states[l_idx].current_view(), View::new(2));
        assert_eq!(states[l_idx].highest_finalized(), &cand);

        // A node that enters view 2 on the decision records Finalized before Entered.
        let f3_idx = (l_idx + 3) % 4;
        let _ = states[f3_idx].vote(leader1, finalize_vote.clone());
        let _ = states[f3_idx].vote(Participant::from_usize(f_idx), finalize_vote.clone());
        let out = states[f3_idx].vote(Participant::from_usize(f2_idx), finalize_vote);
        let rec_fin = out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Finalized { .. })))
            .unwrap();
        let entered = out
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)))
            .unwrap();
        assert!(rec_fin < entered);
    }

    #[test]
    fn test_d9_no_nullify_from_peer_votes() {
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
    fn test_d10_echo_only_from_notarize_in_current_view() {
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
    fn test_d8_finalize_counts_as_notarized_not_q1_or_q2() {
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
    fn test_d11_finalized_statements_direct_parent_junk_and_restart() {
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
            .position(|o| matches!(o, Output::Report(Activity::Finalization(_))))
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
            states[0].scheme.clone(),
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

        // 1. R8 by |FV(c1)| >= Q: the third peer Finalize(c1) decides c1. The decision journals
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

        // 2. R8 by |F(c1)| >= W: node 1 adopts c1 from two Finalized statements and broadcasts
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
            Scheme::verifier(states[0].scheme.participants().clone()),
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

        // 3 distinct Echo candidates counted, 4th silently dropped (no Block, not counted).
        let echoed: BTreeSet<Id> = (0..3u8)
            .map(|k| {
                let ck = Candidate::new(round1, View::zero(), genesis.id(), digest(10 + k));
                let out = states[0].vote(Participant::new(1), Vote::Echo(ck.clone()));
                assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
                ck.id()
            })
            .collect();
        let extra_echo = Candidate::new(round1, View::zero(), genesis.id(), digest(99));
        let out = states[0].vote(Participant::new(1), Vote::Echo(extra_echo.clone()));
        assert!(out.is_empty());
        let vs = &states[0].views[&View::new(1)];
        assert_eq!(vs.senders[&Participant::new(1)].echo, echoed);
        assert!(!vs.candidates.contains_key(&extra_echo.id()));

        // 8 distinct Notarized candidates counted, 9th silently dropped (no Block, not counted).
        let notarized: BTreeSet<Id> = (0..8u8)
            .map(|k| {
                let ck = Candidate::new(round1, View::zero(), genesis.id(), digest(50 + k));
                let out = states[0].vote(Participant::new(2), Vote::Notarized(ck.clone()));
                assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
                ck.id()
            })
            .collect();
        let extra_not = Candidate::new(round1, View::zero(), genesis.id(), digest(199));
        let out = states[0].vote(Participant::new(2), Vote::Notarized(extra_not.clone()));
        assert!(out.is_empty());
        let vs = &states[0].views[&View::new(1)];
        assert_eq!(vs.senders[&Participant::new(2)].notarized, notarized);
        assert!(!vs.candidates.contains_key(&extra_not.id()));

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

        // First summary_tick: capped at B = 4 batches, priority (Finalized(c1), NullifiedBitmap,
        // Notarized(c320)) at front of batch 0.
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

        // Collect every rest view seen across 2 ticks: full rotation covers all 318 views 2..=319.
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

        // Recent-vote omission: a vote cast after the previous tick is omitted on the next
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
    fn test_locked_node_never_nullifies_or_echoes_other_candidate() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(4, epoch);
        let round1 = Round::new(epoch, View::new(1));
        let round = Round::new(epoch, View::new(2));
        let c1 = Candidate::new(round, View::zero(), genesis.id(), digest(1));
        let c2 = Candidate::new(round, View::zero(), genesis.id(), digest(2));

        // View 1 ends by nullification, so c1 in view 2 does not sit on the floor and its lock
        // gives no exit.
        let _ = states[0].vote(Participant::new(1), Vote::Nullified(round1));
        let _ = states[0].vote(Participant::new(2), Vote::Nullified(round1));
        assert_eq!(states[0].current_view(), View::new(2));
        let leader2 = states[0].leader(View::new(2));
        if leader2 == Participant::new(0) {
            let _ = states[0].proposed(View::new(2), Some(digest(1)));
        } else {
            let _ = states[0].vote(leader2, Vote::Notarize(c1.clone()));
            let _ = states[0].verified(View::new(2), c1.id(), true);
        }
        for p in 1..3u32 {
            let _ = states[0].vote(Participant::new(p), Vote::Notarize(c1.clone()));
        }
        let out = states[0].certified(round, digest(1), true);
        assert!(has_broadcast(&out, &Vote::Finalize(c1, Signature)));
        assert_eq!(states[0].current_view(), View::new(2));

        // Timeout t_a while locked does NOT send Nullify, but DOES emit summary.
        let out = states[0].timeout(View::new(2), TimeoutReason::Certification);
        assert!(!has_broadcast(&out, &Vote::Nullify(round)));
        assert!(out.iter().any(|o| matches!(o, Output::BroadcastBatch(_))));

        // W Notarize(c2) while locked does NOT send Echo(c2).
        let _ = states[0].vote(Participant::new(2), Vote::Notarize(c2.clone()));
        let out = states[0].vote(Participant::new(3), Vote::Notarize(c2.clone()));
        assert!(!has_broadcast(&out, &Vote::Echo(c2.clone())));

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
            states[l_idx].scheme.clone(),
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

        // A peer's votes for views 2..=30 keep only its 16 highest views, 15..=30. The tuple of
        // view 12, held only through that peer's vote, leaves with the view.
        let peer = Participant::new(1);
        let c12 = Candidate::new(
            Round::new(epoch, View::new(12)),
            View::zero(),
            genesis.id(),
            digest(12),
        );
        for v in 2..=30u64 {
            let vote = if v == 12 {
                Vote::Notarized(c12.clone())
            } else {
                Vote::Nullified(Round::new(epoch, View::new(v)))
            };
            let _ = states[0].vote(peer, vote);
        }
        assert_eq!(states[0].future_views[&peer], expected);
        assert!(!states[0].views.contains_key(&View::new(12)));

        // One bitmap for views 2..=30 from another peer is admitted for the same 16 views.
        let bitmap_peer = Participant::new(2);
        let bm = NullifiedBitmap::new(epoch, View::new(2), BitMap::ones(29)).unwrap();
        let _ = states[0].statement(bitmap_peer, Statement::NullifiedBitmap(bm));
        assert_eq!(states[0].future_views[&bitmap_peer], expected);
        states[0].assert_statement_finality_bounds();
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

        // The full journal restores the fast latch, and c1 sits on the floor, so node 0 restarts
        // in view 2.
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        for rec in &journal {
            restarted.replay(rec.clone()).unwrap();
        }
        let _ = restarted.end_replay();
        assert_eq!(restarted.current_view(), View::new(2));

        // Without Record::Fast, replay restores the lock without the fast latch or Q1 senders:
        // node 0 restarts in view 1 and peer Notarize votes are gone.
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for rec in journal {
            if !matches!(rec, Record::Fast { .. }) {
                restarted.replay(rec).unwrap();
            }
        }
        let _ = restarted.end_replay();
        assert_eq!(restarted.current_view(), View::new(1));

        // W = 2 fresh peer Notarize(c2) votes arrive, and the lock guard prevents Echo(c2).
        let _ = restarted.vote(Participant::new(1), Vote::Notarize(c2.clone()));
        let out = restarted.vote(Participant::new(2), Vote::Notarize(c2.clone()));
        assert!(!has_broadcast(&out, &Vote::Echo(c2)));
    }

    #[test]
    fn test_n4_echo_triggers_journaled_and_restored_across_restart() {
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

        // Restart node 0 from journal: triggering Notarize senders {1, 5, 6} are restored.
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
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
    fn test_d11_transitive_multi_hop_and_late_tuple_link() {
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
            states[0].scheme.clone(),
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
                Output::Report(Activity::Finalization(f)) => Some(f.view()),
                _ => None,
            })
            .collect();
        // Strictly above the configured floor (v2) and at or above the restored floor (v8): only
        // c8 is re-reported.
        assert_eq!(reported_views, vec![View::new(8)]);
        assert_eq!(node.highest_finalized(), &c8);
        assert_eq!(node.current_view(), View::new(9));

        // Higher configured floor (c8) ignores older journal Finalized(c2) and never moves down.
        // A Finalized record at the configured floor itself is not re-reported.
        let mut higher = State::new(
            epoch,
            states[0].scheme.clone(),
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
                .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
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
            states[f].scheme.clone(),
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

        // 5. Certify requested while the view was still a future view: a follower of view 2 in
        // cv = 1 notarizes c2 and requests certify, holds the leader's Notarize(c2), and then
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
                states[f_idx].scheme.clone(),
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
            states[f_idx].scheme.clone(),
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
            states[f_idx].scheme.clone(),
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
    fn test_r7_all_guards_and_d12_both_directions() {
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
                states[f_idx].scheme.clone(),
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

        // 7. Own Echo(c2) (WITHOUT own Notarized(c2)!) blocks Finalize(c1).
        let mut s = make_follower();
        let _ = s.vote(other_peers[0], Vote::Notarize(c2.clone()));
        let _ = s.vote(other_peers[1], Vote::Notarize(c2.clone()));
        // s cast Echo(c2) and Q2(c2)={0,1,s}=Q=3 also triggered Notarized(c2) for n=4!
        // Use n=7 (W=3, Q=5) so W=3 Notarize(c2) triggers ONLY Echo(c2) and NOT Notarized(c2)!
        let (states7, _) = make_cluster(7, epoch);
        let leader7 = states7[0].leader(View::new(1));
        let f7 = ((leader7.get() + 1) % 7) as usize;
        let peers7: Vec<Participant> = (0..7u32)
            .map(Participant::new)
            .filter(|&p| p.get() as usize != f7)
            .collect();
        let mut s7 = State::new(
            epoch,
            states7[f7].scheme.clone(),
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
            states[0].scheme.clone(),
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
            states[0].scheme.clone(),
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
            states[0].scheme.clone(),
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
                .any(|o| matches!(o, Output::Report(Activity::Finalization(_)))),
            "configured floor must not be reported on initial boot"
        );
        let journal: Vec<Record<Sha256Digest>> = out
            .into_iter()
            .filter_map(|o| match o {
                Output::Record(r) => Some(r),
                _ => None,
            })
            .collect();

        // Restart with a LOWER configured floor (genesis): floor must not roll back.
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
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
                .any(|o| matches!(o, Output::Report(Activity::Finalization(_)))),
            "configured floor must never be re-reported as Activity::Finalization on lower-floor restart"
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

        // 1. 270 uncertified own Notarized votes between w* = 5 and cv = 280, plus certify=false
        //    at view 275, plus floor = v2, Nullified at v279, own vote in stuck cv = 280,
        //    and own Notarized at v3 (< w*).
        let c2 = make_cand(2, &genesis, 1);
        let c3 = make_cand(3, &c2, 1);
        let c5 = make_cand(5, &c2, 1);
        let mut node = State::new(
            epoch,
            states[0].scheme.clone(),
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

            // Fixed priority order in batch 0 on EVERY tick:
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
            states[0].scheme.clone(),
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
            states[0].scheme.clone(),
            states[0].elector.clone(),
            c1.clone(),
        );
        // View 1 == configured floor: must NOT be re-reported.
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
        // Views 2 and 3 > configured floor: MUST be re-reported.
        node.replay(Record::Notarized {
            candidate: c2.clone(),
            signers: cert.clone(),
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
            signers: cert,
        })
        .unwrap();

        let out = node.end_replay();
        let nots: Vec<View> = out
            .iter()
            .filter_map(|o| match o {
                Output::Report(Activity::Notarization(n)) => Some(n.view()),
                _ => None,
            })
            .collect();
        let certs: Vec<View> = out
            .iter()
            .filter_map(|o| match o {
                Output::Report(Activity::Certification(c)) => Some(c.view()),
                _ => None,
            })
            .collect();
        let nulls: Vec<View> = out
            .iter()
            .filter_map(|o| match o {
                Output::Report(Activity::Nullification(n)) => Some(n.view()),
                _ => None,
            })
            .collect();
        assert_eq!(
            nots,
            vec![View::new(2)],
            "must re-report Notarization above floor"
        );
        assert_eq!(
            certs,
            vec![View::new(2)],
            "must re-report Certification above floor"
        );
        assert_eq!(
            nulls,
            vec![View::new(3)],
            "must re-report Nullification above floor"
        );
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
            let mut node = State::new(epoch, s.scheme, s.elector, floor.clone());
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
                node.scheme.participants().len(),
                node.scheme.finalizer().certificate_codec_config(),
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
            records
        }

        let records = check(node, out);
        let genesis = Candidate::genesis(node.epoch, digest(0));
        let mut restarted = State::from_resolved_floor(
            node.epoch,
            node.scheme.clone(),
            node.elector.clone(),
            genesis,
            None,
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
            assert!(outs[idx].contains(&Output::Record(Record::Floor(floor.clone()))));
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
                    assert!(out.contains(&Output::Certify {
                        round,
                        payload: c.payload,
                    }));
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

    /// Appends the records in `out` to `journal`. A torn sync keeps only the records of
    /// section `view`.
    fn journal_records(
        journal: &mut Vec<Record<Sha256Digest>>,
        out: &TestOutputs,
        torn: Option<View>,
    ) {
        for o in out {
            if let Output::Record(record) = o
                && torn.is_none_or(|view| record.view() == view)
            {
                journal.push(record.clone());
            }
        }
    }

    /// Restarts a fresh state of `node`'s participant from `journal` at the genesis floor.
    fn restart_from_journal(
        node: &TestState,
        journal: &[Record<Sha256Digest>],
    ) -> (TestState, TestOutputs) {
        let genesis = Candidate::genesis(node.epoch, digest(0));
        let mut s = State::new(
            node.epoch,
            node.scheme.clone(),
            node.elector.clone(),
            genesis,
        );
        for r in journal {
            s.replay(r.clone()).unwrap();
        }
        let out = s.end_replay();
        (s, out)
    }

    /// Restarts `node` at a genesis floor from `journal` and journals the outputs of the start.
    fn restart_from(node: &TestState, journal: &mut Vec<Record<Sha256Digest>>) -> TestState {
        let (fresh, out) = restart_from_journal(node, journal);
        journal_records(journal, &out, None);
        fresh
    }

    #[test]
    fn test_echo_bound_holds_across_torn_syncs_and_future_view_eviction() {
        // n = 6: Q = 5, W = 2. Z leads view 2 and sends c_k to honest h_k. Each round, H restarts
        // below view 2 with the Echo records of earlier rounds, and Z evicts view 2 from its
        // future views. The batch exits view 1 and submits Z's vote for c_k. Only c_0 reaches W.
        // The sync of that turn keeps section 2 and loses section 1, so H restarts below view 2
        // again.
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
        let cands: Vec<Candidate<Sha256Digest>> = (0..4u8)
            .map(|k| Candidate::new(v2, View::zero(), genesis.id(), digest(0x80 + k)))
            .collect();

        let mut journal = Vec::new();
        let mut node = restart_from(&states[h], &mut journal);
        for (k, c) in cands.iter().enumerate() {
            if k > 0 {
                node = restart_from(&node, &mut journal);
            }
            assert_eq!(node.current_view(), View::new(1));

            // Z admits view 2 with a repeated vote and evicts it with votes in K higher views.
            let mut out = node.vote(z, Vote::Notarize(cands[0].clone()));
            for v in 3..3 + FUTURE_VIEW_BUDGET as u64 {
                out.extend(node.vote(z, Vote::Nullify(Round::new(epoch, View::new(v)))));
            }
            out.extend(node.vote(honest[k], Vote::Notarize(c.clone())));
            for &p in &honest[..3] {
                out.extend(node.vote(p, Vote::Nullified(v1)));
            }
            journal_records(&mut journal, &out, None);
            assert_eq!(node.current_view(), View::new(1));

            let batch = Batch::new(vec![
                Statement::Nullified(v1),
                Statement::Notarize(c.clone()),
            ])
            .unwrap();
            let out = node.batch(z, batch);
            assert_eq!(node.current_view(), View::new(2));
            journal_records(&mut journal, &out, Some(View::new(2)));
        }

        let echoes: BTreeSet<Id> = journal
            .iter()
            .filter_map(|record| match record {
                Record::Echo { candidate, .. } => Some(candidate.id()),
                _ => None,
            })
            .collect();
        assert_eq!(echoes, BTreeSet::from([cands[0].id()]));
    }

    #[test]
    fn test_replayed_echo_triggers_survive_future_view_eviction() {
        // n = 4: Q = 3, W = 2. H restarts below view 2 with an own Echo(c) whose triggers are the
        // leader of view 2 and peer a. Peer b has an ordinary vote in view 2.
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let v1 = Round::new(epoch, View::new(1));
        let v2 = Round::new(epoch, View::new(2));
        let leader = states[0].leader(v2.view());
        let h = (leader.get() as usize + 1) % 4;
        let a = Participant::from_usize((h + 1) % 4);
        let b = Participant::from_usize((h + 2) % 4);
        let c = Candidate::new(v2, View::zero(), genesis.id(), digest(0x91));
        let rival = Candidate::new(v2, View::zero(), genesis.id(), digest(0x92));

        let mut journal = vec![Record::Echo {
            candidate: c.clone(),
            triggers: Certificate::new(4, [leader, a]).unwrap(),
        }];
        let mut node = restart_from(&states[h], &mut journal);
        assert_eq!(node.current_view(), View::new(1));

        // Each peer votes once in view 2 and then in K higher views, which evicts view 2. Peer a
        // also casts Nullified(2), which eviction removes although a keeps its restored vote.
        let _ = node.vote(a, Vote::Nullified(v2));
        assert!(node.views[&v2.view()].nullified_votes.contains(&a));
        for p in [leader, a, b] {
            let _ = node.vote(p, Vote::Notarize(c.clone()));
            for v in 3..3 + FUTURE_VIEW_BUDGET as u64 {
                let _ = node.vote(p, Vote::Nullify(Round::new(epoch, View::new(v))));
            }
        }

        assert!(node.views[&v2.view()].nullified_votes.is_empty());

        // H enters view 2 and still counts the restored triggers in Notarize(c). It holds the
        // restored proposal, so the leader timer casts nothing. A Nullified(2) from a counts
        // again.
        for p in [leader, a, b] {
            let _ = node.vote(p, Vote::Nullified(v1));
        }
        assert_eq!(node.current_view(), View::new(2));
        assert_eq!(
            node.views[&v2.view()].candidates[&c.id()].notarize,
            BTreeSet::from([leader, a])
        );
        let _ = node.vote(a, Vote::Nullified(v2));
        assert_eq!(node.views[&v2.view()].nullified_votes, BTreeSet::from([a]));
        let out = node.timeout(v2.view(), TimeoutReason::Leader);
        assert!(!has_broadcast(&out, &Vote::Nullify(v2)), "{out:?}");

        // A rival Notarize from a restored trigger is a fault. Peer b can replace its evicted first
        // vote.
        for p in [leader, a] {
            let out = node.vote(p, Vote::Notarize(rival.clone()));
            assert!(
                out.contains(&Output::Block {
                    sender: p,
                    reason: BlockReason::ConflictingNotarize,
                }),
                "{p}: {out:?}"
            );
        }
        let out = node.vote(b, Vote::Notarize(rival.clone()));
        assert!(
            !out.iter().any(|o| matches!(o, Output::Block { .. })),
            "{out:?}"
        );
        assert!(
            node.views[&v2.view()].candidates[&rival.id()]
                .notarize
                .contains(&b)
        );
        assert_eq!(
            node.views[&v2.view()]
                .leader_proposal
                .as_ref()
                .map(|(id, _)| *id),
            Some(c.id())
        );
    }

    #[test]
    fn test_incremental_statement_finality_and_r2_work_bounded() {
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

        // R2 ancestry check: the leader proposes on genesis across 2000 nullified views.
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
        // Proposal with missing parent evidence (so R2 does not emit Verify yet and re-evaluates
        // on every counted vote) OR valid parent genesis across 2000 nullified views:
        let prop = Candidate::new(
            Round::new(epoch, cv),
            View::zero(),
            genesis2.id(),
            digest(99),
        );
        let out = sf.vote(leader, Vote::Notarize(prop));
        assert!(out.iter().any(|o| matches!(o, Output::Verify { .. })));
        // R2 checks the nullified views between the parent and cv through one run.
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

        // 10,000 iterations: Z sends Notarized(X_i) in increasing future views u_i > cv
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
            states[0].scheme.clone(),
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
            out.contains(&Output::Pruned(View::new(5))),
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
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis,
        );
        assert_eq!(
            node.replay(Record::Vote(Vote::Echo(c1))),
            Err(ReplayError::EchoWithoutTriggers(View::new(1)))
        );
    }

    #[test]
    fn test_end_replay_reports_nothing_below_a_restored_floor() {
        // A crash between the sync of Record::Floor(c5) and the prune of the sections below it
        // leaves sections 2 to 4. A restart with the genesis floor replays them.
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
            states[0].scheme.clone(),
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
        assert!(out.contains(&Output::Pruned(View::new(5))));
    }

    #[test]
    fn test_summary_tick_work_bounded_on_long_window() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let mut node = State::new(
            epoch,
            states[0].scheme.clone(),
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
                states[0].scheme.clone(),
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

            // Fixed priority holds 6 statements: Finalized(c1), newest NullifiedBitmap,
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
        // A contiguous ring, and a ring whose missing view 153 falls on a window boundary.
        let contiguous: Vec<u64> = (3..=403).collect();
        let gapped: Vec<u64> = (3..=152).chain(154..=404).collect();
        for lower in [contiguous, gapped] {
            let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
            let mut node = State::new(
                epoch,
                states[0].scheme.clone(),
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
            // Own Nullified votes pack into the older chunks at 2..=2049 and 2050..=4097, which
            // rotate, and the newest chunk at 4400..=4500.
            rest.insert((true, View::new(2)));
            rest.insert((true, View::new(2050)));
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
            states[0].scheme.clone(),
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
        // Notarized candidates that are not certified yet: one in view 50, so w* is the floor, and
        // both in view 61. Each has a certify request.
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
            assert!(out.contains(&Output::Certify {
                round: c.round,
                payload: c.payload,
            }));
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
            SummaryCursor::AboveWStar(Some(View::new(61)), 1)
        );

        // Certify returns false for both candidates of view 61, so both votes leave the rotation.
        // The batch-0 cursor then resolves to the first vote of view 60. A sub-index kept from
        // view 61 would skip it.
        for c in &pairs[&View::new(61)] {
            let _ = node.certified(c.round, c.payload, false);
            rest.remove(c);
        }
        let sweep = rest.len().div_ceil(value_slots);
        let mut seen_b0 = BTreeSet::new();
        for emission in 0..sweep {
            let batches = batches_of(node.summary_tick());
            assert_eq!(notarized_in(&batches), rest);
            let b0 = batches[0].statements();
            if emission == 0 {
                assert_eq!(
                    b0[1],
                    Statement::Notarized(pairs[&View::new(60)][0].clone())
                );
            }
            seen_b0.extend(notarized_in(&batches[..1]));
        }
        assert_eq!(
            seen_b0, rest,
            "batch 0 must sweep the rotation in {sweep} emissions"
        );

        // Certifying view 50 moves w* to it. Its two votes join the fixed prefix, and the other
        // views reorder: views 91..=51 first, then views 2..=49 in ascending order. Own Notarized
        // for the other candidate of view 50 blocks R7.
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
            Output::Report(Activity::Finalization(f)) if f.proposal == c1.proposal()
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

        // Peer 5 states Finalized(d2): d2 itself is the missing link. |F(d1)| = 2 < W = 3,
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

        // N-only variant with conflicting Finalize: also verify sv.finalize stays c1_alt.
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

        // Restart: latched Notarized(c1) survives, while volatile statement support and volatile
        // c2 tuple are gone. Restating equal W = 2 Finalized(c2) floors decides c2.
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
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
            states[0].scheme.clone(),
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

        // Part A: n = 7 (Q = 5, W = 3). View 1 ends by nullification. Node 0 holds Q1(c1) in
        // cv = 2, certified(c1), own Notarized(c1) and Finalize(c1), and Notarized(c1) from peers
        // 1 and 2 (N = 3, FV = 1). c1 does not sit on the floor, so node 0 stays in view 2. Two
        // Finalized(c2) statements from peers 3 and 4 keep F = 2 < W and FV = 3 < Q (no floor
        // adoption) while completing N(c1) = 5 = Q. The second statement must latch
        // Record::Notarized(c1) and advance cv to 3 in the same call.
        let round3 = Round::new(epoch, View::new(3));
        let (mut states, genesis) = make_started_cluster(7, epoch);
        for p in [1u32, 2, 3, 4] {
            let _ = states[0].vote(Participant::new(p), Vote::Nullified(round1));
        }
        assert_eq!(states[0].current_view(), View::new(2));
        let c1 = Candidate::new(round2, View::zero(), genesis.id(), digest(161));
        let c2 = Candidate::new(round3, View::new(2), c1.id(), digest(162));

        for p in [1u32, 2, 3, 4, 5] {
            let _ = states[0].vote(Participant::new(p), Vote::Notarize(c1.clone()));
        }
        let _ = states[0].certified(round2, c1.payload, true);
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Notarized(c1.clone()));
        assert_eq!(states[0].current_view(), View::new(2));
        assert_eq!(states[0].highest_finalized(), &genesis);
        assert!(!states[0].is_notarized(View::new(2), &c1.id()));
        assert!(
            states[0]
                .own_votes(View::new(2))
                .contains(&Vote::Finalize(c1.clone(), Signature))
        );

        let out3 = states[0].statement(Participant::new(3), Statement::Finalized(c2.clone()));
        assert_eq!(states[0].current_view(), View::new(2));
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
                .any(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(3))),
            "completing N(c1) = Q for an already certified candidate in cv must emit Entered(3) in the same call: {out4:?}"
        );
        assert_eq!(states[0].current_view(), View::new(3));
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

        // Peer 4 states Finalized(p1): F = 1 < W, FV = 1 < Q (no adoption), N(p1) = 5 = Q.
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

    /// Tests of the fast latch and of fast exits.
    mod fast {
        use super::*;

        /// Returns the position of the first output that `matches` accepts.
        fn pos(
            outputs: &[Output<PublicKey, Sha256Digest>],
            matches: impl Fn(&Output<PublicKey, Sha256Digest>) -> bool,
        ) -> usize {
            outputs
                .iter()
                .position(matches)
                .unwrap_or_else(|| panic!("missing output in {outputs:?}"))
        }

        fn has_fast_record(outputs: &[Output<PublicKey, Sha256Digest>]) -> bool {
            outputs
                .iter()
                .any(|o| matches!(o, Output::Record(Record::Fast { .. })))
        }

        fn entered(outputs: &[Output<PublicKey, Sha256Digest>], view: u64) -> bool {
            outputs
                .iter()
                .any(|o| matches!(o, Output::Entered { view: v, .. } if v.get() == view))
        }

        /// Returns the participants of a cluster of `n` other than `idx`.
        fn peers(n: usize, idx: usize) -> Vec<Participant> {
            (0..n)
                .filter(|&p| p != idx)
                .map(Participant::from_usize)
                .collect()
        }

        /// Feeds `Notarize(c)` from every peer of node `idx` and certifies `c`, so the node
        /// holds `fast(c)` and `certified(c)`.
        fn fast_and_certified(
            state: &mut TestState,
            idx: usize,
            c: &Candidate<Sha256Digest>,
        ) -> Vec<Output<PublicKey, Sha256Digest>> {
            let mut out = Vec::new();
            for p in peers(state.n, idx) {
                out.extend(state.vote(p, Vote::Notarize(c.clone())));
            }
            out.extend(state.certified(c.round, c.payload, true));
            out
        }

        /// Feeds `vote` from two peers of node `idx` and returns the outputs of the second.
        fn from_two_peers(
            state: &mut TestState,
            idx: usize,
            vote: Vote<Sha256Digest>,
        ) -> Vec<Output<PublicKey, Sha256Digest>> {
            let peers = peers(state.n, idx);
            let _ = state.vote(peers[0], vote.clone());
            state.vote(peers[1], vote)
        }

        /// Feeds `Finalized(c)` from two peers of node `idx` (`W = 2` at `n = 4`).
        fn stated_by_two_peers(state: &mut TestState, idx: usize, c: &Candidate<Sha256Digest>) {
            let peers = peers(state.n, idx);
            let _ = state.statement(peers[0], Statement::Finalized(c.clone()));
            let _ = state.statement(peers[1], Statement::Finalized(c.clone()));
            assert_eq!(state.highest_finalized(), c);
        }

        #[test]
        fn test_fast_latch_records_quorum_between_notarized_and_finalize() {
            let epoch = Epoch::new(1);
            let round1 = Round::new(epoch, View::new(1));
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let l = states[0].leader(View::new(1));
            let l_idx = l.get() as usize;
            let peers: Vec<Participant> = (0..4u32)
                .map(Participant::new)
                .filter(|p| *p != l)
                .collect();
            let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(11));

            // The leader holds its own Notarize and a certify answer. The Q-th Notarize casts
            // Notarized, latches fast(c1), and then casts Finalize, in this order.
            let _ = states[l_idx].proposed(View::new(1), Some(c1.payload));
            let _ = states[l_idx].certified(round1, c1.payload, true);
            let _ = states[l_idx].vote(peers[0], Vote::Notarize(c1.clone()));
            assert!(!states[l_idx].is_fast(View::new(1), &c1.id()));
            let out = states[l_idx].vote(peers[1], Vote::Notarize(c1.clone()));
            let notarized = Vote::Notarized(c1.clone());
            let finalize = Vote::Finalize(c1.clone(), Signature);
            let signers = states[l_idx]
                .scheme
                .receipt_never([l, peers[0], peers[1]])
                .unwrap();
            let rec_notarized = pos(
                &out,
                |o| matches!(o, Output::Record(Record::Vote(v)) if *v == notarized),
            );
            let sent_notarized = pos(
                &out,
                |o| matches!(o, Output::Broadcast(v) if *v == notarized),
            );
            let rec_fast = pos(
                &out,
                |o| matches!(o, Output::Record(Record::Fast { candidate, signers: s }) if *candidate == c1 && *s == signers),
            );
            let rec_finalize = pos(
                &out,
                |o| matches!(o, Output::Record(Record::Vote(v)) if *v == finalize),
            );
            let sent_finalize = pos(
                &out,
                |o| matches!(o, Output::Broadcast(v) if *v == finalize),
            );
            assert!(rec_notarized < sent_notarized);
            assert!(sent_notarized < rec_fast);
            assert!(rec_fast < rec_finalize);
            assert!(rec_finalize < sent_finalize);
            // c1 sits directly on the genesis floor, so the leader leaves view 1 after Finalize.
            let entered = pos(
                &out,
                |o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)),
            );
            assert!(sent_finalize < entered);
            assert!(states[l_idx].is_fast(View::new(1), &c1.id()));
            // The latch reports nothing.
            assert!(!out.iter().any(|o| matches!(o, Output::Report(_))));
        }

        #[test]
        fn test_fast_latch_only_in_current_view() {
            let epoch = Epoch::new(1);
            let round1 = Round::new(epoch, View::new(1));
            let round2 = Round::new(epoch, View::new(2));
            let round3 = Round::new(epoch, View::new(3));

            // A quorum of Notarize votes for a future view latches nothing and casts no Finalize,
            // even once certified. Entering the view latches it after Echo and Notarized.
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let c2 = Candidate::new(round2, View::zero(), genesis.id(), digest(22));
            for p in [1u32, 2, 3] {
                let out = states[0].vote(Participant::new(p), Vote::Notarize(c2.clone()));
                assert!(!has_fast_record(&out));
            }
            let out = states[0].certified(round2, c2.payload, true);
            assert!(!has_fast_record(&out));
            assert!(!has_broadcast(&out, &Vote::Finalize(c2.clone(), Signature)));
            assert!(!states[0].is_fast(View::new(2), &c2.id()));
            let _ = states[0].vote(Participant::new(1), Vote::Nullified(round1));
            let out = states[0].vote(Participant::new(2), Vote::Nullified(round1));
            assert_eq!(states[0].current_view(), View::new(2));
            assert!(states[0].is_fast(View::new(2), &c2.id()));
            let echo = pos(
                &out,
                |o| matches!(o, Output::Broadcast(Vote::Echo(c)) if *c == c2),
            );
            let notarized = pos(
                &out,
                |o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c2),
            );
            let fast = pos(
                &out,
                |o| matches!(o, Output::Record(Record::Fast { candidate, .. }) if *candidate == c2),
            );
            let finalize = pos(
                &out,
                |o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c2),
            );
            assert!(echo < notarized && notarized < fast && fast < finalize);
            // c2 does not sit directly on the genesis floor, so the node stays in view 2.
            assert!(!entered(&out, 3));
            assert_eq!(states[0].current_view(), View::new(2));

            // A quorum of Notarize votes in a view that the node jumps over latches nothing, so
            // R7 waits for notarized(c2).
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let c2 = Candidate::new(round2, View::zero(), genesis.id(), digest(23));
            for p in [1u32, 2, 3] {
                let _ = states[0].vote(Participant::new(p), Vote::Notarize(c2.clone()));
            }
            let _ = states[0].certified(round2, c2.payload, true);
            let _ = states[0].vote(Participant::new(1), Vote::Nullified(round3));
            let out = states[0].vote(Participant::new(2), Vote::Nullified(round3));
            assert_eq!(states[0].current_view(), View::new(4));
            assert!(!states[0].is_fast(View::new(2), &c2.id()));
            assert!(!has_fast_record(&out));
            assert!(states[0].own_votes(View::new(2)).is_empty());
            let _ = states[0].vote(Participant::new(1), Vote::Notarized(c2.clone()));
            let out = states[0].vote(Participant::new(2), Vote::Notarized(c2.clone()));
            let notarized = pos(
                &out,
                |o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c2),
            );
            let finalize = pos(
                &out,
                |o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c2),
            );
            assert!(notarized < finalize);
        }

        #[test]
        fn test_fast_replay_restores_latch_and_senders() {
            let epoch = Epoch::new(1);
            let round1 = Round::new(epoch, View::new(1));
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let l = states[0].leader(View::new(1));
            let l_idx = l.get() as usize;
            let peers: Vec<Participant> = (0..4u32)
                .map(Participant::new)
                .filter(|p| *p != l)
                .collect();
            let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(31));
            let mut records = Vec::new();
            let mut keep = |out: Vec<Output<PublicKey, Sha256Digest>>| {
                for o in out {
                    if let Output::Record(r) = o {
                        records.push(r);
                    }
                }
            };
            keep(states[l_idx].proposed(View::new(1), Some(c1.payload)));
            keep(states[l_idx].vote(peers[0], Vote::Notarize(c1.clone())));
            keep(states[l_idx].vote(peers[1], Vote::Notarize(c1.clone())));
            assert!(records.iter().any(|r| matches!(r, Record::Fast { .. })));

            // Replay restores the latch and asks for the missing certification again.
            let (mut restarted, out) = restart_from_journal(&states[l_idx], &records);
            assert!(restarted.is_fast(View::new(1), &c1.id()));
            assert!(out.iter().any(
                |o| matches!(o, Output::Certify { round, payload } if *round == round1 && *payload == c1.payload)
            ));
            // A restored sender keeps its one Notarize in the view.
            let other = Candidate::new(round1, View::zero(), genesis.id(), digest(32));
            let out = restarted.vote(peers[0], Vote::Notarize(other));
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Block { sender, reason: BlockReason::ConflictingNotarize } if *sender == peers[0]
            )));

            // A Fast record at or below the configured floor is ignored, and a later Finalized
            // record prunes lower Fast records.
            let signers = states[0]
                .scheme
                .receipt_never([peers[0], peers[1], l])
                .unwrap();
            let c3 = Candidate::new(
                Round::new(epoch, View::new(3)),
                View::zero(),
                genesis.id(),
                digest(33),
            );
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                genesis.id(),
                digest(35),
            );
            let mut at_floor = State::new(
                epoch,
                states[0].scheme.clone(),
                states[0].elector.clone(),
                c5.clone(),
            );
            for r in [
                Record::Fast {
                    candidate: c3.clone(),
                    signers: signers.clone(),
                },
                Record::Fast {
                    candidate: c5.clone(),
                    signers: signers.clone(),
                },
            ] {
                at_floor.replay(r).unwrap();
            }
            let out = at_floor.end_replay();
            assert_eq!(at_floor.current_view(), View::new(6));
            assert!(!at_floor.is_fast(View::new(5), &c5.id()));
            assert!(!at_floor.is_fast(View::new(3), &c3.id()));
            assert!(!out.iter().any(|o| matches!(o, Output::Certify { .. })));

            let (restarted, out) = restart_from_journal(
                &states[0],
                &[
                    Record::Fast {
                        candidate: c3.clone(),
                        signers: signers.clone(),
                    },
                    Record::Finalized {
                        candidate: c5,
                        signers,
                    },
                ],
            );
            assert_eq!(restarted.current_view(), View::new(6));
            assert!(!restarted.is_fast(View::new(3), &c3.id()));
            assert!(!out.iter().any(|o| matches!(o, Output::Certify { .. })));

            // H follows L2 in view 2. H buffers Notarize(x) of a and b, gets Nullified(1) of a,
            // and then L2's batch Nullified(1), Notarize(x). That turn enters view 2 and journals
            // Echo(x) with triggers {a, b}, Notarized(x), and Fast(x) with {a, b, L2}. The sync
            // keeps section 2 and loses section 1, so H restarts below view 2, and only the Fast
            // record restores L2's first vote and its proposal.
            let l2 = states[0].leader(View::new(2));
            let h = (l2.get() as usize + 1) % 4;
            let a = Participant::from_usize((h + 1) % 4);
            let b = Participant::from_usize((h + 2) % 4);
            let round2 = Round::new(epoch, View::new(2));
            let x = Candidate::new(round2, View::zero(), genesis.id(), digest(36));
            let rival = Candidate::new(round2, View::zero(), genesis.id(), digest(37));
            let mut journal = Vec::new();
            let mut node = restart_from(&states[h], &mut journal);
            let mut out = Vec::new();
            for p in [a, b] {
                out.extend(node.vote(p, Vote::Notarize(x.clone())));
            }
            out.extend(node.vote(a, Vote::Nullified(round1)));
            journal_records(&mut journal, &out, None);
            let batch = Batch::new(vec![
                Statement::Nullified(round1),
                Statement::Notarize(x.clone()),
            ])
            .unwrap();
            let out = node.batch(l2, batch);
            assert_eq!(node.current_view(), View::new(2));
            let fast_signers = node.scheme.receipt_never([a, b, l2]).unwrap();
            let fast_at = pos(
                &out,
                |o| matches!(o, Output::Record(Record::Fast { candidate, signers }) if *candidate == x && *signers == fast_signers),
            );
            let echo_triggers = Certificate::<Never>::new(4, [a, b]).unwrap();
            assert!(has_record(
                &out,
                &Record::Echo {
                    candidate: x.clone(),
                    triggers: echo_triggers,
                }
            ));
            let mut full = journal.clone();
            journal_records(&mut full, &out, Some(View::new(2)));
            let mut short = journal;
            journal_records(&mut short, &out[..fast_at].to_vec(), Some(View::new(2)));

            // After a restart below view 2, L2 votes once in view 2 and then in K higher views,
            // which evicts view 2. Nullified(1) of a and b enters view 2 again.
            let evict_and_reenter = |journal: &mut Vec<Record<Sha256Digest>>| {
                let mut node = restart_from(&states[h], journal);
                assert_eq!(node.current_view(), View::new(1));
                let _ = node.vote(l2, Vote::Notarize(x.clone()));
                for v in 3..3 + FUTURE_VIEW_BUDGET as u64 {
                    let _ = node.vote(l2, Vote::Nullify(Round::new(epoch, View::new(v))));
                }
                for p in [a, b] {
                    let _ = node.vote(p, Vote::Nullified(round1));
                }
                assert_eq!(node.current_view(), View::new(2));
                node
            };

            // The Fast record keeps L2's first vote and proposal through the eviction. The leader
            // timer finds the proposal and casts nothing, and a rival from L2 is a fault.
            let mut node = evict_and_reenter(&mut full);
            assert!(node.is_fast(View::new(2), &x.id()));
            assert_eq!(
                node.views[&View::new(2)].candidates[&x.id()].notarize,
                BTreeSet::from([a, b, l2])
            );
            let out = node.timeout(View::new(2), TimeoutReason::Leader);
            assert!(!has_broadcast(&out, &Vote::Nullify(round2)), "{out:?}");
            let out = node.vote(l2, Vote::Notarize(rival));
            assert!(
                out.contains(&Output::Block {
                    sender: l2,
                    reason: BlockReason::ConflictingNotarize,
                }),
                "{out:?}"
            );
            assert_eq!(
                node.views[&View::new(2)]
                    .leader_proposal
                    .as_ref()
                    .map(|(id, _)| *id),
                Some(x.id())
            );

            // Without the Fast record, L2's vote after the restart is an ordinary future vote.
            // Eviction removes it, so the leader timer finds no proposal and casts Nullify(2).
            let mut node = evict_and_reenter(&mut short);
            assert!(node.views[&View::new(2)].leader_proposal.is_none());
            let out = node.timeout(View::new(2), TimeoutReason::Leader);
            assert!(has_broadcast(&out, &Vote::Nullify(round2)), "{out:?}");
        }

        #[test]
        fn test_journal_backed_notarize_reservations_survive_future_eviction() {
            // n = 7 (Q = 5, W = 3). H follows L in view 2. L and Z are faulty, h1, h2, h3 vote
            // for x, and h4 is the volatile control. Two syncs keep section 2 and lose section 1:
            // the first after H enters view 2 on the votes of h1, h2, h3 (Echo(x) with those
            // triggers), the second after H enters again with the votes of L and Z as well
            // (Notarized(x) and Fast(x) with all five senders). Only the Fast record restores the
            // first votes of L and Z.
            let epoch = Epoch::new(0);
            let (states, genesis) = make_cluster(7, epoch);
            let round1 = Round::new(epoch, View::new(1));
            let round2 = Round::new(epoch, View::new(2));
            let l = states[0].leader(View::new(2));
            let others: Vec<Participant> = (0..7)
                .map(Participant::from_usize)
                .filter(|p| *p != l)
                .collect();
            let h = others[0].get() as usize;
            let (z, h1, h2, h3, h4) = (others[1], others[2], others[3], others[4], others[5]);
            let x = Candidate::new(round2, View::zero(), genesis.id(), digest(38));
            let rival = Candidate::new(round2, View::zero(), genesis.id(), digest(39));
            let enter_view_two = |node: &mut TestState| -> TestOutputs {
                let mut out = Vec::new();
                for p in [h1, h2, h3, h4] {
                    out.extend(node.vote(p, Vote::Nullified(round1)));
                }
                assert_eq!(node.current_view(), View::new(2));
                out
            };

            let mut journal = Vec::new();
            for voters in [vec![h1, h2, h3], vec![l, z]] {
                let mut node = restart_from(&states[h], &mut journal);
                assert_eq!(node.current_view(), View::new(1));
                let mut out = Vec::new();
                for p in voters {
                    out.extend(node.vote(p, Vote::Notarize(x.clone())));
                }
                journal_records(&mut journal, &out, None);
                let out = enter_view_two(&mut node);
                journal_records(&mut journal, &out, Some(View::new(2)));
            }
            let fast_signers = states[h].scheme.receipt_never([l, z, h1, h2, h3]).unwrap();
            assert!(journal.contains(&Record::Fast {
                candidate: x.clone(),
                signers: fast_signers,
            }));

            // After the restart, L and Z vote once in view 2 and then in K higher views, and so
            // does h4 with an ordinary vote. This evicts view 2 for all three.
            let mut node = restart_from(&states[h], &mut journal);
            assert_eq!(node.current_view(), View::new(1));
            for p in [l, z, h4] {
                let _ = node.vote(p, Vote::Notarize(x.clone()));
                for v in 3..3 + FUTURE_VIEW_BUDGET as u64 {
                    let _ = node.vote(p, Vote::Nullify(Round::new(epoch, View::new(v))));
                }
            }
            let _ = enter_view_two(&mut node);
            assert_eq!(
                node.views[&View::new(2)].candidates[&x.id()].notarize,
                BTreeSet::from([l, z, h1, h2, h3])
            );
            let out = node.timeout(View::new(2), TimeoutReason::Leader);
            assert!(!has_broadcast(&out, &Vote::Nullify(round2)), "{out:?}");

            // L and Z keep their first votes: a rival from either is a fault. h4's evicted vote
            // was ordinary, so its rival counts with no fault. One rival vote is below W, so H
            // sends no Echo for the rival.
            for p in [l, z, h4] {
                let out = node.vote(p, Vote::Notarize(rival.clone()));
                let blocked = out.contains(&Output::Block {
                    sender: p,
                    reason: BlockReason::ConflictingNotarize,
                });
                assert_eq!(blocked, p != h4, "{p}: {out:?}");
                assert!(!has_broadcast(&out, &Vote::Echo(rival.clone())), "{out:?}");
            }
            assert_eq!(
                node.views[&View::new(2)]
                    .leader_proposal
                    .as_ref()
                    .map(|(id, _)| *id),
                Some(x.id())
            );

            // With its own Echo and Notarized for x only, H casts Finalize(x) once x certifies.
            let out = node.certified(round2, x.payload, true);
            assert!(
                has_broadcast(&out, &Vote::Finalize(x, Signature)),
                "{out:?}"
            );
        }

        #[test]
        fn test_fast_private_parent_only_for_next_view() {
            let epoch = Epoch::new(1);
            let round2 = Round::new(epoch, View::new(2));
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let l3 = states[0].leader(View::new(3));
            let l3_idx = l3.get() as usize;
            let voter = (l3_idx + 1) % 4;
            let p = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(41),
            );
            for idx in [l3_idx, voter] {
                // p is private on the genesis floor and view 1 gets no public exit.
                let _ = fast_and_certified(&mut states[idx], idx, &p);
                assert_eq!(states[idx].current_view(), View::new(2));
                assert!(!states[idx].is_nullified(View::new(1)));
                assert!(!states[idx].is_notarized(View::new(1), &p.id()));
                let out = from_two_peers(&mut states[idx], idx, Vote::Nullified(round2));
                assert_eq!(states[idx].current_view(), View::new(3));
                if idx == l3_idx {
                    // p is not in view 3 - 1, and view 1 is not nullified: no parent.
                    assert!(
                        !out.iter().any(|o| matches!(o, Output::Propose(_))),
                        "{out:?}"
                    );
                }
            }
            let c3 = Candidate::new(
                Round::new(epoch, View::new(3)),
                View::new(1),
                p.id(),
                digest(42),
            );
            let out = states[voter].vote(l3, Vote::Notarize(c3));
            assert!(
                !out.iter().any(|o| matches!(o, Output::Verify { .. })),
                "{out:?}"
            );
        }

        #[test]
        fn test_fast_floor_install_releases_a_waiting_latch() {
            let epoch = Epoch::new(1);
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let q = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(51),
            );
            let p = Candidate::new(
                Round::new(epoch, View::new(2)),
                View::new(1),
                q.id(),
                digest(52),
            );
            // Node 0 leaves view 1 privately on q, then holds fast(p) and certified(p). p does not
            // sit on the genesis floor and view 2 has no public exit, so node 0 waits.
            let _ = fast_and_certified(&mut states[0], 0, &q);
            let _ = fast_and_certified(&mut states[0], 0, &p);
            assert_eq!(states[0].current_view(), View::new(2));
            assert!(
                states[0]
                    .own_votes(View::new(2))
                    .contains(&Vote::Finalize(p, Signature))
            );
            let waiting = states[0].clone();

            // Finalize votes decide q: the node leaves view 2 in that turn.
            let mut s = waiting.clone();
            let _ = s.vote(Participant::new(1), Vote::Finalize(q.clone(), Signature));
            assert_eq!(s.current_view(), View::new(2));
            let out = s.vote(Participant::new(2), Vote::Finalize(q.clone(), Signature));
            assert_eq!(s.highest_finalized(), &q);
            assert!(entered(&out, 3), "{out:?}");

            // W statements install exactly q: the node leaves view 2 in that turn.
            let mut s = waiting;
            let _ = s.statement(Participant::new(1), Statement::Finalized(q.clone()));
            assert_eq!(s.current_view(), View::new(2));
            let out = s.statement(Participant::new(2), Statement::Finalized(q.clone()));
            assert_eq!(s.highest_finalized(), &q);
            assert!(entered(&out, 3), "{out:?}");
        }

        #[test]
        fn test_fast_voter_waits_for_the_floor_under_its_parent() {
            let epoch = Epoch::new(1);
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let l3 = states[0].leader(View::new(3));
            let v = (l3.get() as usize + 1) % 4;
            let q = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(53),
            );
            let p = Candidate::new(
                Round::new(epoch, View::new(2)),
                View::new(1),
                q.id(),
                digest(54),
            );
            let l3_idx = l3.get() as usize;
            for idx in [v, l3_idx] {
                let _ = fast_and_certified(&mut states[idx], idx, &q);
                let _ = fast_and_certified(&mut states[idx], idx, &p);
                assert_eq!(states[idx].current_view(), View::new(2));
            }

            // The leader of view 3 in the same state: the nullification of view 2 is a public
            // exit, so R1 never takes p. Once the floor is q, it builds on q.
            let _ = from_two_peers(
                &mut states[l3_idx],
                l3_idx,
                Vote::Nullified(Round::new(epoch, View::new(2))),
            );
            assert_eq!(states[l3_idx].current_view(), View::new(3));
            let out = from_two_peers(
                &mut states[l3_idx],
                l3_idx,
                Vote::Finalize(q.clone(), Signature),
            );
            assert_eq!(states[l3_idx].highest_finalized(), &q);
            assert!(
                out.iter().any(
                    |o| matches!(o, Output::Propose(ctx) if ctx.parent == (View::new(1), q.payload))
                ),
                "{out:?}"
            );

            // The voter enters view 3 on nullified(2) while p is fast-only and the floor is
            // below q. A proposal on p gets no Verify.
            let _ = from_two_peers(
                &mut states[v],
                v,
                Vote::Nullified(Round::new(epoch, View::new(2))),
            );
            assert_eq!(states[v].current_view(), View::new(3));
            let c3 = Candidate::new(
                Round::new(epoch, View::new(3)),
                View::new(2),
                p.id(),
                digest(55),
            );
            let out = states[v].vote(l3, Vote::Notarize(c3.clone()));
            assert!(
                !out.iter().any(|o| matches!(o, Output::Verify { .. })),
                "{out:?}"
            );

            // Finalize votes decide q: p is private and the voter verifies c3 in that turn,
            // although view 2 is nullified and the current view does not change.
            let out = from_two_peers(&mut states[v], v, Vote::Finalize(q.clone(), Signature));
            assert_eq!(states[v].highest_finalized(), &q);
            assert_eq!(states[v].current_view(), View::new(3));
            assert!(
                out.iter().any(
                    |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == c3.id())
                ),
                "{out:?}"
            );
        }

        #[test]
        fn test_fast_propose_and_verify_callbacks_recheck_the_parent() {
            let epoch = Epoch::new(1);
            let round1 = Round::new(epoch, View::new(1));
            let round2 = Round::new(epoch, View::new(2));
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let l2 = states[0].leader(View::new(2));
            let l2_idx = l2.get() as usize;
            let f2 = (l2_idx + 1) % 4;
            let p = Candidate::new(round1, View::zero(), genesis.id(), digest(61));
            let rival = Candidate::new(round1, View::zero(), genesis.id(), digest(62));
            let built = |out: &[Output<PublicKey, Sha256Digest>]| {
                out.iter().any(|o| matches!(o, Output::Relay { .. }))
                    && out
                        .iter()
                        .any(|o| matches!(o, Output::Broadcast(Vote::Notarize(c)) if c.parent_id == p.id()))
            };
            let spent = |out: &[Output<PublicKey, Sha256Digest>]| {
                !out.iter().any(|o| {
                    matches!(
                        o,
                        Output::Relay { .. }
                            | Output::Propose(_)
                            | Output::Broadcast(Vote::Notarize(_))
                    )
                }) && out
                    .iter()
                    .filter(|o| matches!(o, Output::Broadcast(Vote::Nullify(r)) if *r == round2))
                    .count()
                    == 1
            };

            // The leader of view 2 leaves view 1 privately on p and asks for a payload on p.
            let out = fast_and_certified(&mut states[l2_idx], l2_idx, &p);
            assert!(out.iter().any(
                |o| matches!(o, Output::Propose(ctx) if ctx.parent == (View::new(1), p.payload))
            ));
            let leader = states[l2_idx].clone();

            // (a) The floor moves to p: the proposal goes out.
            let mut s = leader.clone();
            stated_by_two_peers(&mut s, l2_idx, &p);
            assert!(built(&s.proposed(View::new(2), Some(digest(63)))));

            // (b) View 1 is nullified while p stays fast-only: one Nullify, no second Propose.
            let mut s = leader.clone();
            let _ = from_two_peers(&mut s, l2_idx, Vote::Nullified(round1));
            assert!(s.is_nullified(View::new(1)));
            let out = s.proposed(View::new(2), Some(digest(63)));
            assert!(spent(&out), "{out:?}");

            // (c) View 1 is nullified and p is notarized and certified: the proposal goes out.
            let mut s = leader.clone();
            let _ = from_two_peers(&mut s, l2_idx, Vote::Nullified(round1));
            let _ = from_two_peers(&mut s, l2_idx, Vote::Notarized(p.clone()));
            assert!(s.is_nullified(View::new(1)) && s.is_notarized(View::new(1), &p.id()));
            assert!(built(&s.proposed(View::new(2), Some(digest(63)))));

            // (d) The floor moves to a rival of p: the build is spent.
            let mut s = leader;
            stated_by_two_peers(&mut s, l2_idx, &rival);
            let out = s.proposed(View::new(2), Some(digest(63)));
            assert!(spent(&out), "{out:?}");

            // A voter of view 2 verifies a child of private p.
            let _ = fast_and_certified(&mut states[f2], f2, &p);
            let c2 = Candidate::new(round2, View::new(1), p.id(), digest(64));
            let out = states[f2].vote(l2, Vote::Notarize(c2.clone()));
            assert!(
                out.iter().any(|o| matches!(o, Output::Verify { .. })),
                "{out:?}"
            );
            let voter = states[f2].clone();

            // (e) The floor moves to a rival of p: Nullify, no Notarize.
            let mut s = voter.clone();
            stated_by_two_peers(&mut s, f2, &rival);
            let out = s.verified(View::new(2), c2.id(), true);
            assert!(has_broadcast(&out, &Vote::Nullify(round2)), "{out:?}");
            assert!(!has_broadcast(&out, &Vote::Notarize(c2.clone())));

            // (f) The floor moves to p: Notarize.
            let mut s = voter;
            stated_by_two_peers(&mut s, f2, &p);
            let out = s.verified(View::new(2), c2.id(), true);
            assert!(has_broadcast(&out, &Vote::Notarize(c2)), "{out:?}");
        }

        #[test]
        fn test_fast_summary_anchor_ignores_a_private_exit() {
            let epoch = Epoch::new(1);
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let summary = |s: &mut TestState| -> Vec<Statement<Sha256Digest>> {
                s.build_summary()
                    .iter()
                    .flat_map(|b| b.statements().to_vec())
                    .collect()
            };
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(81),
            );
            let _ = from_two_peers(&mut states[0], 0, Vote::Notarized(c1.clone()));
            let _ = states[0].certified(c1.round, c1.payload, true);
            let _ = from_two_peers(&mut states[0], 0, Vote::Finalize(c1.clone(), Signature));
            assert_eq!(states[0].highest_finalized(), &c1);
            assert_eq!(states[0].current_view(), View::new(2));

            // Node 0 leaves view 2 on c2, which is private on the floor c1. w* stays at the floor
            // view, and the summary restates the Echo of the open view 2.
            let c2 = Candidate::new(
                Round::new(epoch, View::new(2)),
                View::new(1),
                c1.id(),
                digest(82),
            );
            let _ = fast_and_certified(&mut states[0], 0, &c2);
            assert_eq!(states[0].current_view(), View::new(3));
            assert!(!states[0].is_notarized(View::new(2), &c2.id()));
            assert_eq!(states[0].summary_priority_view(), View::new(1));
            let stmts = summary(&mut states[0]);
            assert!(stmts.contains(&Statement::Echo(c2.clone())), "{stmts:?}");
            assert!(stmts.contains(&Statement::Notarized(c2.clone())));

            // Once c2 is notarized, w* moves to view 2 and view 2 is no longer open.
            let _ = from_two_peers(&mut states[0], 0, Vote::Notarized(c2.clone()));
            assert_eq!(states[0].summary_priority_view(), View::new(2));
            let stmts = summary(&mut states[0]);
            assert!(!stmts.contains(&Statement::Echo(c2.clone())), "{stmts:?}");
            assert!(stmts.contains(&Statement::Notarized(c2)));
        }

        #[test]
        fn test_fast_statements_never_set_the_latch() {
            let epoch = Epoch::new(0);
            let round1 = Round::new(epoch, View::new(1));
            let round2 = Round::new(epoch, View::new(2));
            let (mut states, genesis) = make_started_cluster(7, epoch); // Q = 5, W = 3
            let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(171));
            let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(172));

            // Four Notarize votes, fewer than Q, make node 0 echo c1 and cast Notarized(c1).
            for peer in [1u32, 2, 3, 4] {
                let out = states[0].vote(Participant::new(peer), Vote::Notarize(c1.clone()));
                assert!(!has_fast_record(&out));
            }
            let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
            let _ = states[0].vote(Participant::new(2), Vote::Notarized(c1.clone()));
            let _ = states[0].vote(Participant::new(5), Vote::Notarized(c2.clone()));

            // Two Finalized(c2) statements complete N(c1) = Q while |Notarize(c1)| stays below Q
            // and |F(c1)| below W: c1 is notarized, and fast(c1) stays unset.
            let out = states[0].statement(Participant::new(5), Statement::Finalized(c2.clone()));
            assert!(!has_fast_record(&out));
            let out = states[0].statement(Participant::new(6), Statement::Finalized(c2));
            assert!(!has_fast_record(&out));
            assert!(states[0].is_notarized(View::new(1), &c1.id()));
            assert!(!states[0].is_fast(View::new(1), &c1.id()));
            assert!(out.iter().any(
                |o| matches!(o, Output::Certify { round, payload } if *round == round1 && *payload == c1.payload)
            ));
            assert_eq!(states[0].current_view(), View::new(1));
            assert_eq!(states[0].highest_finalized(), &genesis);
        }

        #[test]
        fn test_fast_restart_takes_a_private_exit_only_on_the_floor() {
            let epoch = Epoch::new(1);
            let (mut states, genesis) = make_started_cluster(4, epoch);
            let q = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(71),
            );
            let rival = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(72),
            );
            let p = Candidate::new(
                Round::new(epoch, View::new(2)),
                View::new(1),
                q.id(),
                digest(73),
            );
            let finalize_p = Vote::Finalize(p.clone(), Signature);

            // Node 0 leaves view 1 on q, decides q, and leaves view 2 privately on p.
            let mut journal = records(fast_and_certified(&mut states[0], 0, &q));
            journal.extend(records(from_two_peers(
                &mut states[0],
                0,
                Vote::Finalize(q.clone(), Signature),
            )));
            assert_eq!(states[0].highest_finalized(), &q);
            journal.extend(records(fast_and_certified(&mut states[0], 0, &p)));
            assert_eq!(states[0].current_view(), View::new(3));
            let node0 = states[0].clone();
            let restart = |journal: &[Record<Sha256Digest>]| restart_from_journal(&node0, journal);

            // (a) Every record is durable: the node restarts in view 3 and records no own vote
            // again. Without the Finalize record, R7 casts it once at restart.
            let (s, out) = restart(&journal);
            assert_eq!(s.current_view(), View::new(3));
            assert!(
                !out.iter()
                    .any(|o| matches!(o, Output::Record(Record::Vote(_)))),
                "{out:?}"
            );
            let cut: Vec<_> = journal
                .iter()
                .filter(|r| !matches!(r, Record::Vote(v) if *v == finalize_p))
                .cloned()
                .collect();
            let (s, out) = restart(&cut);
            assert_eq!(s.current_view(), View::new(3));
            let finalize_records = out
                .iter()
                .filter(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == finalize_p))
                .count();
            assert_eq!(finalize_records, 1);

            // (b) The certify answer for p is lost: the node restarts in view 2, asks again, and
            // leaves in the turn of the answer.
            let certified_at = journal
                .iter()
                .position(|r| {
                    matches!(r, Record::Certified { round, .. } if round.view() == View::new(2))
                })
                .expect("certified record of p");
            let (mut s, out) = restart(&journal[..certified_at]);
            assert_eq!(s.current_view(), View::new(2));
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Certify { round, payload } if *round == p.round && *payload == p.payload
            )));
            let out = s.certified(p.round, p.payload, true);
            assert!(has_broadcast(&out, &finalize_p), "{out:?}");
            assert!(entered(&out, 3), "{out:?}");

            // (c) The floor record is lost: node 1 holds fast(p) and certified(p) in view 2 while
            // its floor is still genesis, and the decision of q comes last. Without that record it
            // restarts in view 2 and leaves when the floor is installed, or on notarized(p).
            let mut journal_c = records(fast_and_certified(&mut states[1], 1, &q));
            journal_c.extend(records(fast_and_certified(&mut states[1], 1, &p)));
            assert_eq!(states[1].current_view(), View::new(2));
            let out = from_two_peers(&mut states[1], 1, Vote::Finalize(q.clone(), Signature));
            assert!(entered(&out, 3), "{out:?}");
            let (mut s, out) = restart_from_journal(&states[1], &journal_c);
            assert_eq!(s.current_view(), View::new(2));
            assert!(!entered(&out, 3));
            let waiting = s.clone();
            let out = from_two_peers(&mut s, 1, Vote::Finalize(q.clone(), Signature));
            assert_eq!(s.highest_finalized(), &q);
            assert!(entered(&out, 3), "{out:?}");
            let mut s = waiting;
            let out = from_two_peers(&mut s, 1, Vote::Notarized(p.clone()));
            assert!(entered(&out, 3), "{out:?}");

            // (e) Fast(p) above the current view: node 2 holds Q Notarize(p) for view 2 while it
            // waits for certify(q). The answer leaves view 1 and latches p in one turn, and the
            // sync keeps section 2 and loses the tail of section 1. Node 2 restarts in view 1, and
            // Fast(p) gives no exit until the floor is its parent q.
            let mut journal_e = Vec::new();
            for c in [&q, &p] {
                for peer in peers(4, 2) {
                    let out = states[2].vote(peer, Vote::Notarize(c.clone()));
                    journal_records(&mut journal_e, &out, None);
                }
            }
            assert_eq!(states[2].current_view(), View::new(1));
            let out = states[2].certified(q.round, q.payload, true);
            assert!(out.iter().any(
                |o| matches!(o, Output::Record(Record::Fast { candidate, .. }) if *candidate == p)
            ));
            journal_records(&mut journal_e, &out, Some(View::new(2)));
            let (mut s, _) = restart_from_journal(&states[2], &journal_e);
            assert_eq!(s.current_view(), View::new(1));
            assert!(s.is_fast(View::new(2), &p.id()));
            let out = s.certified(q.round, q.payload, true);
            assert_eq!(s.current_view(), View::new(2));
            assert!(!entered(&out, 3));
            let out = s.certified(p.round, p.payload, true);
            assert!(!entered(&out, 3));
            let _ = s.statement(Participant::new(0), Statement::Finalized(q.clone()));
            let out = s.statement(Participant::new(1), Statement::Finalized(q.clone()));
            assert_eq!(s.highest_finalized(), &q);
            assert!(entered(&out, 3), "{out:?}");

            // (d) The floor is a rival of q in view 1: p does not sit on it.
            let cut: Vec<_> = journal
                .iter()
                .map(|r| match r {
                    Record::Finalized { signers, .. } => Record::Finalized {
                        candidate: rival.clone(),
                        signers: signers.clone(),
                    },
                    r => r.clone(),
                })
                .collect();
            let (s, out) = restart(&cut);
            assert_eq!(s.highest_finalized(), &rival);
            assert_eq!(s.current_view(), View::new(2));
            assert!(!entered(&out, 3));
        }
    }

    /// Tests of the signed-finalize variant.
    mod signed {
        use super::*;
        use crate::simplex::{
            scheme::Transfer,
            types::{Finalization, Subject},
            unsigned::scheme::{
                FinalizeSubject, Signed,
                counted::{Sig as CountedSig, decodes},
                ed25519 as u_ed25519,
                sealed::Sealed,
                signed_ed25519_fixture,
            },
        };
        use bytes::Bytes;
        use commonware_codec::{FixedSize, Read, ReadExt, types::lazy::Lazy};
        use commonware_cryptography::{
            PublicKey as PublicKeyTrait, Sha256,
            certificate::{Attestation, Membership, Verifier as _},
            ed25519::Signature as EdSig,
        };
        use commonware_parallel::{Sequential, Strategy};
        use commonware_utils::sync::Mutex;
        use rand_core::CryptoRng;
        use std::{cell::Cell, sync::Arc};

        const NS: &[u8] = b"state_signed_finalize_tests";
        const EPOCH: Epoch = Epoch::new(1);

        type SignedEd = Signed<u_ed25519::Scheme>;
        type EdScheme = Scheme<PublicKey, SignedEd>;
        type EdState = State<PublicKey, Sha256Digest, RoundRobinElector<EdScheme>, SignedEd>;
        type CountScheme = Scheme<PublicKey, Counting>;
        type CountState = State<PublicKey, Sha256Digest, RoundRobinElector<CountScheme>, Counting>;
        type Attempts = Arc<Mutex<Vec<Vec<Participant>>>>;
        type EdRecord = Record<Sha256Digest, Lazy<EdSig>, <SignedEd as Finalizer>::Certificate>;
        type Restarted =
            Result<(EdState, Vec<Output<PublicKey, Sha256Digest, SignedEd>>), ReplayError>;

        thread_local! {
            static HANDOVERS: Cell<usize> = const { Cell::new(0) };
        }

        /// Ed25519 finalizer that records the pending signers of every quorum attempt. With
        /// `ok` false, an attempt never returns a certificate and returns one verdict for each
        /// pending signature instead.
        #[derive(Clone, Debug)]
        struct Counting {
            inner: SignedEd,
            ok: bool,
            attempts: Attempts,
        }

        impl Sealed for Counting {}

        impl Counting {
            fn to_inner(signature: &Lazy<CountedSig>) -> Option<Lazy<EdSig>> {
                signature.get().map(|sig| Lazy::new(sig.0.clone()))
            }

            fn verifies(&self, id: &Id, signer: Participant, signature: Lazy<EdSig>) -> bool {
                self.inner.inner().verify_attestation::<_, Sha256Digest>(
                    &mut test_rng(),
                    FinalizeSubject { id },
                    &Attestation { signer, signature },
                    &Sequential,
                )
            }
        }

        impl Finalizer for Counting {
            type WireSignature = Lazy<CountedSig>;
            type Certificate = <SignedEd as Finalizer>::Certificate;
            type FloorAnchor<P: PublicKeyTrait, D: Digest> = Finalization<Scheme<P, Self>, D>;

            const TRANSFER: Transfer = Transfer::Finalizations;

            fn sign(&self, id: &Id) -> Option<Self::WireSignature> {
                let sig = self.inner.sign(id)?;
                Some(Lazy::new(CountedSig(sig.get()?.clone())))
            }

            fn assemble<I>(&self, signatures: I) -> Option<Self::Certificate>
            where
                I: Iterator<Item = (Participant, Self::WireSignature)> + Send,
            {
                let signatures: Vec<_> = signatures
                    .map(|(p, s)| (p, Self::to_inner(&s).expect("verified signature decodes")))
                    .collect();
                self.inner.assemble(signatures.into_iter())
            }

            fn optimistic_assemble(
                &self,
                id: &Id,
                pending: &[(Participant, &Self::WireSignature)],
                verified: &[(Participant, &Self::WireSignature)],
            ) -> Result<Self::Certificate, (Vec<Participant>, Vec<Participant>)> {
                self.attempts
                    .lock()
                    .push(pending.iter().map(|(p, _)| *p).collect());
                let verified: Vec<_> = verified
                    .iter()
                    .map(|(p, s)| (*p, Self::to_inner(s).expect("verified signature decodes")))
                    .collect();
                let mut decoded = Vec::new();
                let mut failed = Vec::new();
                for (p, s) in pending {
                    match Self::to_inner(s) {
                        Some(sig) => decoded.push((*p, sig)),
                        None => failed.push(*p),
                    }
                }
                if self.ok && !decoded.is_empty() {
                    let decoded: Vec<_> = decoded.iter().map(|(p, s)| (*p, s)).collect();
                    let verified: Vec<_> = verified.iter().map(|(p, s)| (*p, s)).collect();
                    return self
                        .inner
                        .optimistic_assemble(id, &decoded, &verified)
                        .map_err(|(passed, mut bad)| {
                            bad.extend(failed);
                            (passed, bad)
                        });
                }
                let mut passed = Vec::new();
                for (p, sig) in decoded {
                    if self.verifies(id, p, sig) {
                        passed.push(p);
                    } else {
                        failed.push(p);
                    }
                }
                Err((passed, failed))
            }

            fn verify_certificate<R: CryptoRng>(
                &self,
                rng: &mut R,
                id: &Id,
                certificate: &Self::Certificate,
                strategy: &impl Strategy,
            ) -> bool {
                self.inner
                    .verify_certificate(rng, id, certificate, strategy)
            }

            fn verify_handover_certificate(
                &self,
                id: &Id,
                certificate: &Self::Certificate,
            ) -> bool {
                HANDOVERS.with(|h| h.set(h.get() + 1));
                self.inner.verify_handover_certificate(id, certificate)
            }

            fn max_certificate_size(participants: u32) -> usize {
                SignedEd::max_certificate_size(participants)
            }

            fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
                self.inner.certificate_codec_config()
            }

            fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
                SignedEd::certificate_codec_config_unbounded()
            }

            fn resolve_floor_anchor<P: PublicKeyTrait, D: Digest>(
                &self,
                _epoch: Epoch,
                _anchor: &Self::FloorAnchor<P, D>,
            ) -> (Candidate<D>, Option<Certificate<Self::Certificate>>) {
                unimplemented!("counting tests start at genesis")
            }
        }

        fn start<F: Finalizer>(
            scheme: Scheme<PublicKey, F>,
            floor: Floor<Sha256Digest, F::FloorAnchor<PublicKey, Sha256Digest>>,
        ) -> State<PublicKey, Sha256Digest, RoundRobinElector<Scheme<PublicKey, F>>, F> {
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            let mut state = State::with_floor(EPOCH, scheme, elector, floor);
            let _ = state.end_replay();
            state
        }

        fn ed_cluster(n: u32) -> (Vec<EdState>, Vec<EdScheme>, EdScheme) {
            let fx = signed_ed25519_fixture(&mut test_rng(), NS, n);
            let states = fx
                .schemes
                .iter()
                .map(|s| start(s.clone(), Floor::Genesis(digest(0))))
                .collect();
            (states, fx.schemes, fx.verifier)
        }

        /// Returns states that start at genesis, their schemes, one attempt log per node, and an
        /// Ed25519 verifier for the certificates they assemble.
        fn counting_cluster(
            n: u32,
            ok: bool,
        ) -> (Vec<CountState>, Vec<CountScheme>, Vec<Attempts>, EdScheme) {
            let fx = u_ed25519::fixture(&mut test_rng(), NS, n);
            let verifier = Scheme::signed(fx.verifier);
            let mut states = Vec::new();
            let mut schemes = Vec::new();
            let mut logs = Vec::new();
            for inner in fx.schemes {
                let attempts = Attempts::default();
                let scheme = Scheme::with_finalizer(
                    inner.participants().clone(),
                    inner.me(),
                    Counting {
                        inner: Signed::new(inner),
                        ok,
                        attempts: attempts.clone(),
                    },
                );
                states.push(start(scheme.clone(), Floor::Genesis(digest(0))));
                schemes.push(scheme);
                logs.push(attempts);
            }
            (states, schemes, logs, verifier)
        }

        /// Candidate of `view` on genesis with payload `byte`.
        fn on_genesis(view: u64, byte: u8) -> Candidate<Sha256Digest> {
            Candidate::new(
                Round::new(EPOCH, View::new(view)),
                View::zero(),
                Candidate::genesis(EPOCH, digest(0)).id(),
                digest(byte),
            )
        }

        /// Returns the encoded signature of `scheme` over `cand` as it arrives from the wire.
        fn wire<F: Finalizer>(
            scheme: &Scheme<PublicKey, F>,
            cand: &Candidate<Sha256Digest>,
        ) -> F::WireSignature {
            let sig = scheme.finalizer().sign(&cand.id()).expect("signer signs");
            let mut bytes = Bytes::from(sig.encode().to_vec());
            F::WireSignature::read(&mut bytes).expect("signature bytes decode lazily")
        }

        /// Returns a signature of `CountedSig::SIZE` bytes that fails to decode.
        fn garbage() -> Lazy<CountedSig> {
            Lazy::deferred(&mut Bytes::from(vec![0xFFu8; CountedSig::SIZE]), ())
        }

        fn blocks<F: Finalizer>(
            outputs: &[Output<PublicKey, Sha256Digest, F>],
        ) -> Vec<(Participant, BlockReason)> {
            outputs
                .iter()
                .filter_map(|o| match o {
                    Output::Block { sender, reason } => Some((*sender, *reason)),
                    _ => None,
                })
                .collect()
        }

        fn finalized<F: Finalizer>(
            outputs: &[Output<PublicKey, Sha256Digest, F>],
        ) -> Vec<(Candidate<Sha256Digest>, Certificate<F::Certificate>)> {
            outputs
                .iter()
                .filter_map(|o| match o {
                    Output::Record(Record::Finalized { candidate, signers }) => {
                        Some((candidate.clone(), signers.clone()))
                    }
                    _ => None,
                })
                .collect()
        }

        fn finalization_reports<F: Finalizer>(
            outputs: &[Output<PublicKey, Sha256Digest, F>],
        ) -> Vec<Finalization<Scheme<PublicKey, F>, Sha256Digest>> {
            outputs
                .iter()
                .filter_map(|o| match o {
                    Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                    _ => None,
                })
                .collect()
        }

        fn verifies(
            verifier: &EdScheme,
            cand: &Candidate<Sha256Digest>,
            cert: &Certificate<<SignedEd as Finalizer>::Certificate>,
        ) -> bool {
            verifier.verify_certificate(
                &mut test_rng(),
                Subject::Finalize {
                    proposal: &cand.proposal(),
                },
                cert,
                &Sequential,
            )
        }

        fn n_count<F: Finalizer>(
            state: &State<PublicKey, Sha256Digest, RoundRobinElector<Scheme<PublicKey, F>>, F>,
            cand: &Candidate<Sha256Digest>,
        ) -> usize {
            state.views[&cand.view()].candidates[&cand.id()].n_count()
        }

        fn signature_states<F: Finalizer>(
            state: &State<PublicKey, Sha256Digest, RoundRobinElector<Scheme<PublicKey, F>>, F>,
            cand: &Candidate<Sha256Digest>,
        ) -> Vec<(Participant, SignatureState)> {
            state.views[&cand.view()].candidates[&cand.id()]
                .finalize
                .iter()
                .map(|(p, (_, s))| (*p, *s))
                .collect()
        }

        #[test]
        fn test_signed_statements_count_in_n_and_never_move_floor() {
            let c = on_genesis(1, 7);
            let notarized_by = |p: u32| (Participant::new(p), Statement::Notarized(c.clone()));
            let finalized_by = |p: u32| (Participant::new(p), Statement::Finalized(c.clone()));
            // Claims in arrival order, and the step at which N(c) reaches W = 2 with the tuple known:
            // the second distinct claimant when the tuple comes first, else the tuple.
            for (claims, at_w) in [
                (
                    vec![
                        notarized_by(1),
                        finalized_by(1),
                        finalized_by(2),
                        finalized_by(3),
                    ],
                    2,
                ),
                (
                    vec![
                        finalized_by(1),
                        finalized_by(2),
                        finalized_by(3),
                        notarized_by(1),
                    ],
                    3,
                ),
            ] {
                let (mut states, _schemes, _verifier) = ed_cluster(4);
                let mut outputs = Vec::new();
                for (step, (sender, stmt)) in claims.into_iter().enumerate() {
                    let out = states[0].statement(sender, stmt);

                    // Statements feed N(c). The own Notarized follows at W, and with it N(c)
                    // reaches Q = 3: notarized(c) is reported in the same step.
                    let own = out
                        .iter()
                        .any(|o| matches!(o, Output::Broadcast(Vote::Notarized(v)) if *v == c));
                    let report = out.iter().any(|o| {
                        matches!(
                            o,
                            Output::Report(Activity::Notarization(n)) if n.proposal == c.proposal()
                        )
                    });
                    assert_eq!(own, step == at_w, "own Notarized at step {step}");
                    assert_eq!(report, step == at_w, "notarization report at step {step}");
                    outputs.extend(out);
                }
                assert_eq!(n_count(&states[0], &c), 4);
                assert!(states[0].is_notarized(View::new(1), &c.id()));

                // Statements never finalize under Signed.
                assert_eq!(states[0].highest_finalized().view(), View::zero());
                assert!(finalized(&outputs).is_empty());
                assert!(finalization_reports(&outputs).is_empty());
                assert!(states[0].floor_cert.is_none());
            }
        }

        #[test]
        fn test_pure_statements_at_weak_quorum_move_floor() {
            for statements_first in [false, true] {
                let (mut states, _genesis) = make_started_cluster(4, EPOCH);
                let c = on_genesis(1, 7);
                if !statements_first {
                    let _ = states[0].vote(Participant::new(1), Vote::Notarized(c.clone()));
                }
                let _ = states[0].statement(Participant::new(1), Statement::Finalized(c.clone()));
                assert_eq!(states[0].highest_finalized().view(), View::zero());
                let out = states[0].statement(Participant::new(2), Statement::Finalized(c.clone()));
                assert_eq!(states[0].highest_finalized(), &c);
                assert!(out.iter().any(|o| matches!(
                    o,
                    Output::Report(Activity::Finalization(f)) if f.proposal == c.proposal()
                )));
            }
        }

        #[test]
        fn test_signed_quorum_attempt_blocks_bad_signature_and_finalizes() {
            let c = on_genesis(1, 7);
            let other = on_genesis(1, 8);

            // Q claims with one bad: the attempt blocks the sender, N(c) keeps it, and no floor
            // moves. With a working scheme, one fresh honest signature then finalizes. With a
            // scheme that returns only verdicts, the verified quorum left by the attempt
            // assembles in the same step.
            for ok in [true, false] {
                let (mut states, schemes, logs, verifier) = counting_cluster(7, ok);
                let mut outputs = states[0].vote(
                    Participant::new(1),
                    Vote::Finalize(c.clone(), wire(&schemes[1], &other)),
                );
                for peer in [2usize, 3, 4, 5] {
                    outputs.extend(states[0].vote(
                        Participant::from_usize(peer),
                        Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
                    ));
                }
                assert_eq!(logs[0].lock().len(), 1);
                assert_eq!(
                    blocks(&outputs),
                    vec![(Participant::new(1), BlockReason::InvalidSignature)]
                );
                assert!(states[0].blocked.contains(&Participant::new(1)));
                assert_eq!(n_count(&states[0], &c), 6);
                assert_eq!(
                    signature_states(&states[0], &c)
                        .iter()
                        .filter(|(_, s)| *s == SignatureState::Verified)
                        .count(),
                    4
                );
                assert!(finalized(&outputs).is_empty());
                assert_eq!(states[0].highest_finalized().view(), View::zero());

                let out = states[0].vote(
                    Participant::new(6),
                    Vote::Finalize(c.clone(), wire(&schemes[6], &c)),
                );
                assert_eq!(
                    *logs[0].lock(),
                    vec![
                        (1..=5).map(Participant::new).collect::<Vec<_>>(),
                        vec![Participant::new(6)],
                    ]
                );
                let decided = finalized(&out);
                assert_eq!(decided.len(), 1);
                assert_eq!(decided[0].0, c);
                assert!(verifies(&verifier, &c, &decided[0].1));
                assert_eq!(finalization_reports(&out).len(), 1);
                assert_eq!(states[0].highest_finalized(), &c);
            }

            // Q peer claims with one bad while the own certify is pending: after the verdicts no
            // peer signature follows, and the own R7 signature completes a verified quorum with
            // no further attempt.
            let (mut states, schemes, logs, verifier) = counting_cluster(4, true);
            let _ = states[0].vote(
                Participant::new(1),
                Vote::Finalize(c.clone(), wire(&schemes[1], &other)),
            );
            let mut outputs = Vec::new();
            for peer in [2usize, 3] {
                outputs.extend(states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
                ));
            }
            assert!(outputs.iter().any(|o| matches!(o, Output::Certify { .. })));
            assert_eq!(logs[0].lock().len(), 1);
            assert!(finalized(&outputs).is_empty());
            let out = states[0].certified(c.round, c.payload, true);
            assert!(
                out.iter()
                    .any(|o| matches!(o, Output::Broadcast(Vote::Finalize(..))))
            );
            assert_eq!(logs[0].lock().len(), 1);
            let decided = finalized(&out);
            assert_eq!(decided.len(), 1);
            assert!(verifies(&verifier, &c, &decided[0].1));

            // A committee of one finalizes on its own signature.
            let (mut states, _schemes, logs, verifier) = counting_cluster(1, true);
            let payload = digest(77);
            let _ = states[0].proposed(View::new(1), Some(payload));
            let out = states[0].certified(Round::new(EPOCH, View::new(1)), payload, true);
            let decided = finalized(&out);
            assert_eq!(decided.len(), 1);
            assert!(verifies(&verifier, &decided[0].0, &decided[0].1));
            assert!(logs[0].lock().is_empty());
        }

        #[test]
        fn test_signed_signatures_are_decoded_and_checked_only_at_quorum() {
            let c = on_genesis(1, 7);
            let (mut states, schemes, logs, _verifier) = counting_cluster(7, true);
            let before = decodes();

            // Below Q = 5 claims nothing is decoded or checked, malformed bytes included.
            let mut outputs =
                states[0].vote(Participant::new(1), Vote::Finalize(c.clone(), garbage()));
            for peer in [2usize, 3, 4] {
                outputs.extend(states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
                ));
            }
            assert_eq!(decodes(), before);
            assert!(logs[0].lock().is_empty());
            assert!(blocks(&outputs).is_empty());

            // The Q-th claim starts one attempt over the pending signatures, which blocks the
            // malformed one without a panic.
            let out = states[0].vote(
                Participant::new(5),
                Vote::Finalize(c.clone(), wire(&schemes[5], &c)),
            );
            assert_eq!(
                *logs[0].lock(),
                vec![(1..=5).map(Participant::new).collect::<Vec<_>>()]
            );
            assert!(decodes() > before);
            assert_eq!(
                blocks(&out),
                vec![(Participant::new(1), BlockReason::InvalidSignature)]
            );

            // The next attempt passes only the signature that is not yet verified.
            let _ = states[0].vote(
                Participant::new(6),
                Vote::Finalize(c.clone(), wire(&schemes[6], &c)),
            );
            assert_eq!(logs[0].lock()[1], vec![Participant::new(6)]);

            // One sender with 64 Finalize votes in empty future views starts no attempt.
            let (mut states, schemes, logs, _verifier) = counting_cluster(7, true);
            let before = decodes();
            for view in 2..=65u64 {
                let d = on_genesis(view, 9);
                let _ = states[0].vote(
                    Participant::new(2),
                    Vote::Finalize(d.clone(), wire(&schemes[2], &d)),
                );
            }
            assert!(logs[0].lock().is_empty());
            assert_eq!(decodes(), before);
        }

        #[test]
        fn test_signed_finalize_takes_future_slots_like_any_vote() {
            // Finalize votes fill the 16 slots and a Nullify evicts the lowest of them.
            let (mut states, schemes, _verifier) = ed_cluster(4);
            let sender = Participant::new(1);
            for view in 2..=17u64 {
                let d = on_genesis(view, 9);
                let _ = states[0].vote(sender, Vote::Finalize(d.clone(), wire(&schemes[1], &d)));
            }
            assert_eq!(states[0].future_views[&sender].len(), FUTURE_VIEW_BUDGET);
            let _ = states[0].vote(sender, Vote::Nullify(Round::new(EPOCH, View::new(18))));
            assert!(!states[0].future_views[&sender].contains(&View::new(2)));
            assert!(states[0].future_views[&sender].contains(&View::new(18)));
            assert!(!states[0].views.contains_key(&View::new(2)));

            // Nullify votes fill the slots and a Finalize evicts the lowest of them.
            let (mut states, schemes, _verifier) = ed_cluster(4);
            for view in 2..=17u64 {
                let _ = states[0].vote(sender, Vote::Nullify(Round::new(EPOCH, View::new(view))));
            }
            let d = on_genesis(18, 9);
            let _ = states[0].vote(sender, Vote::Finalize(d.clone(), wire(&schemes[1], &d)));
            assert!(!states[0].future_views[&sender].contains(&View::new(2)));
            assert_eq!(
                signature_states(&states[0], &d),
                vec![(sender, SignatureState::Pending)]
            );
        }

        #[test]
        fn test_signed_stored_signature_does_not_keep_the_message() {
            let (mut states, schemes, _verifier) = ed_cluster(4);
            let c = on_genesis(1, 7);
            let batch = Batch::new(vec![
                Statement::Notarized(c.clone()),
                Statement::Finalize(c.clone(), wire(&schemes[1], &c)),
            ])
            .unwrap();
            let bytes = Bytes::from(batch.encode().to_vec());
            let received =
                Batch::<Sha256Digest, Lazy<EdSig>>::decode_cfg(bytes.clone(), &MAX_BATCH_SIZE)
                    .unwrap();
            assert!(!bytes.is_unique());

            // The node keeps the pending signature of peer 1, but not the message it came in.
            let _ = states[0].batch(Participant::new(1), received);
            assert_eq!(
                signature_states(&states[0], &c),
                vec![(Participant::new(1), SignatureState::Pending)]
            );
            assert!(bytes.is_unique());
        }

        #[test]
        fn test_signed_block_of_third_party_does_not_stop_batch() {
            let c = on_genesis(1, 7);
            let other = on_genesis(1, 8);
            let (mut states, schemes, _logs, _verifier) = counting_cluster(4, true);
            let _ = states[0].vote(
                Participant::new(1),
                Vote::Finalize(c.clone(), wire(&schemes[1], &other)),
            );
            let _ = states[0].vote(
                Participant::new(3),
                Vote::Finalize(c.clone(), wire(&schemes[3], &c)),
            );
            let batch = Batch::new(vec![
                Statement::Finalize(c.clone(), wire(&schemes[2], &c)),
                Statement::Nullified(Round::new(EPOCH, View::new(1))),
            ])
            .unwrap();
            let out = states[0].batch(Participant::new(2), batch);
            assert_eq!(
                blocks(&out),
                vec![(Participant::new(1), BlockReason::InvalidSignature)]
            );
            assert!(
                states[0].views[&View::new(1)]
                    .nullified_votes
                    .contains(&Participant::new(2))
            );
        }

        #[test]
        fn test_signed_blocked_sender_input_dropped_and_pending_signatures_invalid() {
            let c = on_genesis(1, 7);
            let other = on_genesis(1, 8);
            let d = on_genesis(2, 9);
            let (mut states, schemes, logs, _verifier) = counting_cluster(7, true);
            let bad = Participant::new(1);

            // The sender's signature in view 2 waits as pending until the block.
            let _ = states[0].vote(bad, Vote::Finalize(d.clone(), wire(&schemes[1], &d)));
            let _ = states[0].vote(bad, Vote::Finalize(c.clone(), wire(&schemes[1], &other)));
            for peer in [2usize, 3, 4, 5] {
                let _ = states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
                );
            }
            assert!(states[0].blocked.contains(&bad));
            assert_eq!(logs[0].lock().len(), 1);
            assert!(signature_states(&states[0], &d).contains(&(bad, SignatureState::Invalid)));

            // Q - 1 honest signatures in view 2 start no attempt. The Q-th starts one that
            // excludes the blocked sender.
            for peer in [2usize, 3, 4, 5] {
                let _ = states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(d.clone(), wire(&schemes[peer], &d)),
                );
            }
            assert_eq!(logs[0].lock().len(), 1);
            let _ = states[0].vote(
                Participant::new(6),
                Vote::Finalize(d.clone(), wire(&schemes[6], &d)),
            );
            assert_eq!(
                logs[0].lock()[1],
                (2..=6).map(Participant::new).collect::<Vec<_>>()
            );

            // Later input from the sender is dropped unstored.
            let e = on_genesis(3, 10);
            assert!(states[0].vote(bad, Vote::Notarized(e.clone())).is_empty());
            assert!(states[0].statement(bad, Statement::Finalized(e)).is_empty());
            assert!(
                states[0]
                    .views
                    .get(&View::new(3))
                    .is_none_or(|vs| !vs.senders.contains_key(&bad))
            );
            assert!(!states[0].sender_finalized.contains_key(&bad));
        }

        /// Finalizes `cand` at node 0 from the signatures of nodes 1, 2 and 3 and returns the
        /// journal records of node 0.
        fn finalize_at_node_zero(
            states: &mut [EdState],
            schemes: &[EdScheme],
            cand: &Candidate<Sha256Digest>,
        ) -> Vec<EdRecord> {
            let mut journal = Vec::new();
            for peer in [1usize, 2, 3] {
                journal.extend(records(states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(cand.clone(), wire(&schemes[peer], cand)),
                )));
            }
            assert_eq!(states[0].highest_finalized(), cand);
            journal
        }

        fn assemble(
            schemes: &[EdScheme],
            signers: &[usize],
            cand: &Candidate<Sha256Digest>,
        ) -> Certificate<<SignedEd as Finalizer>::Certificate> {
            let signatures = signers.iter().map(|&i| {
                (
                    Participant::from_usize(i),
                    schemes[i].finalizer().sign(&cand.id()).unwrap(),
                )
            });
            Certificate::finalization(
                cand.parent_id,
                schemes[0].finalizer().assemble(signatures).unwrap(),
            )
        }

        fn restart(
            scheme: &EdScheme,
            floor: Floor<Sha256Digest, Finalization<EdScheme, Sha256Digest>>,
            journal: Vec<EdRecord>,
        ) -> Restarted {
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            let mut state = State::with_floor(EPOCH, scheme.clone(), elector, floor);
            for record in journal {
                state.replay(record)?;
            }
            let outputs = state.end_replay();
            Ok((state, outputs))
        }

        #[test]
        fn test_signed_replay_reports_certificates_and_rejects_conflicts() {
            let (mut states, schemes, verifier) = ed_cluster(4);
            let c1 = on_genesis(1, 7);
            let journal = finalize_at_node_zero(&mut states, &schemes, &c1);
            let (_, cert) = journal
                .iter()
                .find_map(|r| match r {
                    Record::Finalized { candidate, signers } => {
                        Some((candidate.clone(), signers.clone()))
                    }
                    _ => None,
                })
                .expect("the decision is journaled");

            // Only the Finalized record survives (older sections pruned, or the report was lost
            // after the sync). The restart reports it with no input.
            let only_finalized: Vec<_> = journal
                .iter()
                .filter(|r| matches!(r, Record::Finalized { .. }))
                .cloned()
                .collect();
            let (state, out) = restart(
                &schemes[0],
                Floor::Genesis(digest(0)),
                only_finalized.clone(),
            )
            .unwrap();
            assert!(records(out.clone()).is_empty());
            let reports = finalization_reports(&out);
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].certificate, cert);
            assert_eq!(state.highest_finalized(), &c1);
            assert_eq!(state.floor_cert.as_ref(), Some(&cert));

            // Same candidate, another signer subset in the configuration: the journal's
            // certificate wins and nothing is written.
            let configured = assemble(&schemes, &[0, 2, 3], &c1);
            assert_ne!(configured, cert);
            let fin = Finalization {
                proposal: c1.proposal(),
                certificate: configured,
            };
            let (state, out) = restart(
                &schemes[0],
                Floor::Finalized(fin.clone()),
                only_finalized.clone(),
            )
            .unwrap();
            assert!(records(out.clone()).is_empty());
            let reports = finalization_reports(&out);
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].certificate, cert);
            assert_eq!(state.floor_cert.as_ref(), Some(&cert));

            // Another candidate at the configured floor view fails, also when a higher record
            // comes first.
            let rival = on_genesis(1, 8);
            let rival_record = Record::Finalized {
                candidate: rival.clone(),
                signers: assemble(&schemes, &[1, 2, 3], &rival),
            };
            assert_eq!(
                restart(
                    &schemes[0],
                    Floor::Finalized(fin.clone()),
                    vec![rival_record.clone()]
                )
                .err(),
                Some(ReplayError::ConflictingFinalized(View::new(1)))
            );
            let c2 = Candidate::new(
                Round::new(EPOCH, View::new(2)),
                View::new(1),
                c1.id(),
                digest(9),
            );
            let higher = Record::Finalized {
                candidate: c2.clone(),
                signers: assemble(&schemes, &[1, 2, 3], &c2),
            };
            assert_eq!(
                restart(
                    &schemes[0],
                    Floor::Finalized(fin.clone()),
                    vec![higher.clone(), rival_record.clone()]
                )
                .err(),
                Some(ReplayError::ConflictingFinalized(View::new(1)))
            );
            assert_eq!(
                restart(
                    &schemes[0],
                    Floor::Genesis(digest(0)),
                    vec![only_finalized[0].clone(), rival_record]
                )
                .err(),
                Some(ReplayError::ConflictingFinalized(View::new(1)))
            );

            // A configured floor below the journal's floor: the journal's certificate is the
            // floor and is reported, and nothing is written.
            let (state, out) = restart(
                &schemes[0],
                Floor::Finalized(fin.clone()),
                vec![higher.clone()],
            )
            .unwrap();
            assert!(records(out.clone()).is_empty());
            let reports = finalization_reports(&out);
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].proposal, c2.proposal());
            assert_eq!(state.highest_finalized(), &c2);
            let Record::Finalized { signers, .. } = &higher else {
                unreachable!()
            };
            assert_eq!(state.floor_cert.as_ref(), Some(signers));

            // A Floor record and a receipt below the floor fail.
            assert_eq!(
                restart(
                    &schemes[0],
                    Floor::Genesis(digest(0)),
                    vec![Record::Floor(c1.clone())]
                )
                .err(),
                Some(ReplayError::InvalidFinalized(View::new(1)))
            );
            let receipt = Record::Finalized {
                candidate: c1.clone(),
                signers: schemes[0].receipt([1, 2, 3].map(Participant::new)).unwrap(),
            };
            assert_eq!(
                restart(
                    &schemes[0],
                    Floor::Genesis(digest(0)),
                    vec![higher, receipt]
                )
                .err(),
                Some(ReplayError::InvalidFinalized(View::new(1)))
            );

            // A certificate that names another parent id than its candidate fails.
            let Certificate::Finalization { certificate, .. } = cert.clone() else {
                unreachable!()
            };
            let mismatched = Record::Finalized {
                candidate: c1.clone(),
                signers: Certificate::finalization(Id::new(digest(99)), certificate),
            };
            assert_eq!(
                restart(&schemes[0], Floor::Genesis(digest(0)), vec![mismatched]).err(),
                Some(ReplayError::InvalidFinalized(View::new(1)))
            );

            // A configured floor above the journal is written once, first, and reported. The
            // state keeps the certificate as its floor certificate only.
            let (state, out) =
                restart(&schemes[0], Floor::Finalized(fin.clone()), Vec::new()).unwrap();
            assert!(state.configured_certificate.is_none());
            assert_eq!(state.floor_cert.as_ref(), Some(&fin.certificate));
            assert!(matches!(
                &out[0],
                Output::Record(Record::Finalized { candidate, signers })
                    if *candidate == c1 && *signers == fin.certificate
            ));
            let written = records(out.clone());
            assert_eq!(written.len(), 1);
            assert_eq!(finalization_reports(&out).len(), 1);
            assert!(verifies(&verifier, &c1, &fin.certificate));
            let (_, out) =
                restart(&schemes[0], Floor::Finalized(fin.clone()), written.clone()).unwrap();
            assert!(records(out.clone()).is_empty());
            assert_eq!(finalization_reports(&out).len(), 1);
            let (_, out) = restart(&schemes[0], Floor::Genesis(digest(0)), written).unwrap();
            assert!(records(out.clone()).is_empty());
            assert_eq!(finalization_reports(&out)[0].certificate, fin.certificate);

            // A finalization record at view 0 or with a parent at or above its view fails.
            let at_zero = Record::Finalized {
                candidate: Candidate::genesis(EPOCH, digest(0)),
                signers: cert.clone(),
            };
            assert_eq!(
                restart(&schemes[0], Floor::Genesis(digest(0)), vec![at_zero]).err(),
                Some(ReplayError::InvalidFinalized(View::zero()))
            );
            let late_parent = Candidate::new(
                Round::new(EPOCH, View::new(2)),
                View::new(2),
                c1.id(),
                digest(9),
            );
            let late_parent = Record::Finalized {
                candidate: late_parent,
                signers: cert,
            };
            assert_eq!(
                restart(&schemes[0], Floor::Genesis(digest(0)), vec![late_parent]).err(),
                Some(ReplayError::InvalidFinalized(View::new(2)))
            );

            // An empty journal at genesis writes and reports nothing.
            let (_, out) = restart(&schemes[0], Floor::Genesis(digest(0)), Vec::new()).unwrap();
            assert!(records(out.clone()).is_empty());
            assert!(finalization_reports(&out).is_empty());
        }

        #[test]
        fn test_signed_own_signature_journaled_before_broadcast_and_replayed() {
            let (mut states, schemes, _verifier) = ed_cluster(4);
            let c1 = on_genesis(1, 7);
            let mut journal = Vec::new();
            for peer in 1..=3u32 {
                journal.extend(records(
                    states[0].vote(Participant::new(peer), Vote::Notarize(c1.clone())),
                ));
            }
            let out = states[0].certified(c1.round, c1.payload, true);
            let rec = out
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(..)))))
                .expect("own Finalize is journaled");
            let sent = out
                .iter()
                .position(|o| matches!(o, Output::Broadcast(Vote::Finalize(..))))
                .expect("own Finalize is broadcast");
            assert!(rec < sent);
            let Output::Broadcast(Vote::Finalize(_, sig)) = &out[sent] else {
                unreachable!()
            };
            let sig = sig.encode();
            journal.extend(records(out));

            let (restarted, _) =
                restart(&schemes[0], Floor::Genesis(digest(0)), journal.clone()).unwrap();
            let own = restarted.own_votes(View::new(1));
            assert!(
                own.iter()
                    .any(|v| matches!(v, Vote::Finalize(c, s) if *c == c1 && s.encode() == sig))
            );

            // Replay restores the recorded bytes, not a fresh signature: a record that holds
            // other bytes yields those bytes.
            let recorded = schemes[0].finalizer().sign(&on_genesis(1, 8).id()).unwrap();
            let journal: Vec<_> = journal
                .into_iter()
                .map(|r| match r {
                    Record::Vote(Vote::Finalize(c, _)) => {
                        Record::Vote(Vote::Finalize(c, recorded.clone()))
                    }
                    r => r,
                })
                .collect();
            let (restarted, _) = restart(&schemes[0], Floor::Genesis(digest(0)), journal).unwrap();
            assert!(
                restarted
                    .own_votes(View::new(1))
                    .iter()
                    .any(|v| matches!(v, Vote::Finalize(_, s) if s.encode() == recorded.encode()))
            );
        }

        #[test]
        #[should_panic(expected = "floor finalization certificate must verify")]
        fn test_signed_tampered_floor_rejected_at_startup() {
            let (_states, schemes, _verifier) = ed_cluster(4);
            let c5 = on_genesis(5, 55);
            let cert = assemble(&schemes, &[0, 1, 2], &c5);
            let Certificate::Finalization { certificate, .. } = cert else {
                unreachable!()
            };
            let tampered = Finalization {
                proposal: c5.proposal(),
                certificate: Certificate::finalization(Id::new(digest(99)), certificate),
            };
            let _ = start(schemes[0].clone(), Floor::Finalized(tampered));
        }

        #[test]
        fn test_signed_same_proposal_with_other_parent_id_does_not_merge() {
            let (mut states, schemes, _verifier) = ed_cluster(4);
            let round = Round::new(EPOCH, View::new(2));
            let c_a = Candidate::new(round, View::new(1), Id::new(digest(1)), digest(99));
            let c_b = Candidate::new(round, View::new(1), Id::new(digest(2)), digest(99));
            assert_eq!(c_a.proposal(), c_b.proposal());
            let mut outputs = Vec::new();
            for peer in [1usize, 2] {
                outputs.extend(states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(c_a.clone(), wire(&schemes[peer], &c_a)),
                ));
            }
            outputs.extend(states[0].vote(
                Participant::new(3),
                Vote::Finalize(c_b.clone(), wire(&schemes[3], &c_b)),
            ));
            assert!(finalized(&outputs).is_empty());
            assert!(blocks(&outputs).is_empty());
        }

        fn have_outputs(outputs: &[Output<PublicKey, Sha256Digest, SignedEd>]) -> Vec<Round> {
            outputs
                .iter()
                .filter_map(|o| match o {
                    Output::BroadcastHave(round) => Some(*round),
                    _ => None,
                })
                .collect()
        }

        fn sent(
            outputs: &[Output<PublicKey, Sha256Digest, SignedEd>],
        ) -> Vec<(Participant, Finalization<EdScheme, Sha256Digest>)> {
            outputs
                .iter()
                .filter_map(|o| match o {
                    Output::SendFinalization { to, finalization } => {
                        Some((*to, finalization.clone()))
                    }
                    _ => None,
                })
                .collect()
        }

        fn handed(
            schemes: &[EdScheme],
            cand: &Candidate<Sha256Digest>,
        ) -> Finalization<EdScheme, Sha256Digest> {
            Finalization {
                proposal: cand.proposal(),
                certificate: assemble(schemes, &[1, 2, 3], cand),
            }
        }

        #[test]
        fn test_signed_have_at_each_periodic_tick_from_identified_participants() {
            let (mut states, schemes, verifier) = ed_cluster(4);

            // A signer at genesis with an empty summary states view 0.
            let out = states[0].summary_tick();
            assert_eq!(have_outputs(&out), vec![Round::new(EPOCH, View::zero())]);

            // A keyless member states its floor view. A verifier-only instance states nothing.
            let member = Scheme::with_finalizer(
                verifier.participants().clone(),
                Some(Membership::Member(Participant::new(1))),
                verifier.finalizer().clone(),
            );
            let mut member = start(member, Floor::Genesis(digest(0)));
            let out = member.summary_tick();
            assert!(out.iter().all(|o| matches!(o, Output::BroadcastHave(_))));
            assert_eq!(have_outputs(&out), vec![Round::new(EPOCH, View::zero())]);
            let mut observer = start(verifier, Floor::Genesis(digest(0)));
            assert!(have_outputs(&observer.summary_tick()).is_empty());

            // A timeout summary is not a tick: it states nothing and keeps held.
            let c1 = on_genesis(1, 7);
            let _ = finalize_at_node_zero(&mut states, &schemes, &c1);
            let cv = states[0].current_view();
            let out = states[0].timeout(cv, TimeoutReason::Certification);
            assert!(have_outputs(&out).is_empty());
            assert_eq!(states[0].held, View::zero());
            let out = states[0].summary_tick();
            assert_eq!(have_outputs(&out), vec![Round::new(EPOCH, View::new(1))]);
            assert_eq!(states[0].held, View::new(1));
        }

        #[test]
        fn test_signed_have_answers_once_per_peer_and_tick_with_current_floor() {
            let (mut states, schemes, verifier) = ed_cluster(4);
            let c1 = on_genesis(1, 7);
            let _ = finalize_at_node_zero(&mut states, &schemes, &c1);
            let _ = states[0].summary_tick();
            let cert1 = states[0].floor_cert.clone().unwrap();

            // A view below held draws one certificate for each peer and tick.
            let out = states[0].have(Participant::new(1), Round::new(EPOCH, View::zero()));
            let answers = sent(&out);
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[0].0, Participant::new(1));
            assert_eq!(answers[0].1.proposal, c1.proposal());
            assert_eq!(answers[0].1.certificate, cert1);
            assert!(answers[0].1.verify(&mut test_rng(), &verifier, &Sequential));
            assert!(
                states[0]
                    .have(Participant::new(1), Round::new(EPOCH, View::zero()))
                    .is_empty()
            );

            // A view at or above held, another epoch, an unknown sender, or the node itself
            // draws nothing or a block.
            assert!(
                states[0]
                    .have(Participant::new(2), Round::new(EPOCH, View::new(1)))
                    .is_empty()
            );
            assert!(
                states[0]
                    .have(Participant::new(2), Round::new(EPOCH, View::new(5)))
                    .is_empty()
            );
            assert!(
                states[0]
                    .have(Participant::new(2), Round::new(Epoch::new(2), View::zero()))
                    .is_empty()
            );
            assert!(
                states[0]
                    .have(Participant::new(0), Round::new(EPOCH, View::zero()))
                    .is_empty()
            );
            assert_eq!(
                blocks(&states[0].have(Participant::new(9), Round::new(EPOCH, View::zero()))),
                vec![(Participant::new(9), BlockReason::UnknownParticipant)]
            );

            // After the floor moves past the snapshot, an answer carries the current floor.
            let c2 = Candidate::new(
                Round::new(EPOCH, View::new(2)),
                View::new(1),
                c1.id(),
                digest(8),
            );
            let _ = finalize_at_node_zero(&mut states, &schemes, &c2);
            assert_eq!(states[0].held, View::new(1));
            let answers =
                sent(&states[0].have(Participant::new(2), Round::new(EPOCH, View::zero())));
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[0].1.proposal, c2.proposal());
            assert_eq!(
                Some(&answers[0].1.certificate),
                states[0].floor_cert.as_ref()
            );

            // A view at or above held draws nothing, also below the current floor view, and so
            // does the last view.
            assert!(
                states[0]
                    .have(Participant::new(3), Round::new(EPOCH, View::new(1)))
                    .is_empty()
            );
            assert!(
                states[0]
                    .have(Participant::new(3), Round::new(EPOCH, View::new(u64::MAX)))
                    .is_empty()
            );

            // The next tick answers peer 1 again.
            let _ = states[0].summary_tick();
            let answers =
                sent(&states[0].have(Participant::new(1), Round::new(EPOCH, View::new(1))));
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[0].1.proposal, c2.proposal());
        }

        #[test]
        fn test_signed_install_checks_cheap_rules_first_and_moves_floor() {
            let (mut states, schemes, verifier) = ed_cluster(4);
            let c1 = on_genesis(1, 7);
            let good = handed(&schemes, &c1);

            // A certificate from the node's own index is dropped.
            assert!(
                states[0]
                    .finalization(Participant::new(0), good.clone())
                    .is_empty()
            );
            assert_eq!(states[0].highest_finalized().view(), View::zero());

            // Another epoch is dropped without a fault.
            let mut other_epoch = good.clone();
            other_epoch.proposal.round = Round::new(Epoch::new(2), View::new(1));
            assert!(
                states[0]
                    .finalization(Participant::new(1), other_epoch)
                    .is_empty()
            );

            // A receipt and a bad structure block the sender.
            let receipt = Finalization {
                proposal: c1.proposal(),
                certificate: schemes[0].receipt([1, 2, 3].map(Participant::new)).unwrap(),
            };
            assert_eq!(
                blocks(&states[0].finalization(Participant::new(1), receipt)),
                vec![(Participant::new(1), BlockReason::InvalidCertificate)]
            );
            let mut bad_parent = good.clone();
            bad_parent.proposal.parent = View::new(1);
            assert_eq!(
                blocks(&states[0].finalization(Participant::new(2), bad_parent)),
                vec![(Participant::new(2), BlockReason::InvalidCertificate)]
            );

            // A tampered payload costs one verification and blocks the sender. Its later valid
            // certificate is dropped.
            let mut tampered = good.clone();
            tampered.proposal.payload = digest(70);
            assert_eq!(
                blocks(&states[0].finalization(Participant::new(3), tampered)),
                vec![(Participant::new(3), BlockReason::InvalidCertificate)]
            );
            assert!(
                states[0]
                    .finalization(Participant::new(3), good.clone())
                    .is_empty()
            );
            assert_eq!(states[0].highest_finalized().view(), View::zero());

            // A view at or below the floor is dropped unverified, also a tampered certificate and
            // a rival candidate there.
            let (mut states, schemes, _) = ed_cluster(4);
            let _ = states[0].finalization(Participant::new(1), good.clone());
            assert_eq!(states[0].highest_finalized(), &c1);
            let mut tampered = good;
            tampered.proposal.payload = digest(70);
            assert!(
                states[0]
                    .finalization(Participant::new(2), tampered)
                    .is_empty()
            );
            let rival = on_genesis(1, 8);
            let mut rival_bad = handed(&schemes, &rival);
            rival_bad.proposal.payload = digest(71);
            assert!(
                states[0]
                    .finalization(Participant::new(2), rival_bad)
                    .is_empty()
            );
            assert!(states[0].blocked.is_empty());

            // Between the floor and cv: cv stays, own votes in surviving views stay.
            let (mut states, schemes, _) = ed_cluster(4);
            for view in 1..=3u64 {
                for peer in [1u32, 2, 3] {
                    let _ = states[0].vote(
                        Participant::new(peer),
                        Vote::Nullified(Round::new(EPOCH, View::new(view))),
                    );
                }
            }
            assert_eq!(states[0].current_view(), View::new(4));
            let c2 = on_genesis(2, 9);
            let out = states[0].finalization(Participant::new(1), handed(&schemes, &c2));
            assert_eq!(states[0].highest_finalized(), &c2);
            assert_eq!(states[0].current_view(), View::new(4));
            assert!(
                states[0]
                    .own_votes(View::new(3))
                    .contains(&Vote::Nullified(Round::new(EPOCH, View::new(3))))
            );
            let rec = out
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Finalized { candidate, .. }) if *candidate == c2))
                .expect("the install is journaled");
            let rep = out
                .iter()
                .position(|o| matches!(o, Output::Report(Activity::Finalization(_))))
                .expect("the install is reported");
            let broadcast = out
                .iter()
                .position(|o| matches!(o, Output::BroadcastFinalized(c) if *c == c2))
                .expect("a signer broadcasts the decision");
            let pruned = out
                .iter()
                .position(|o| matches!(o, Output::Pruned(v) if *v == View::new(2)))
                .expect("the install prunes below its view");
            assert!(rec < rep && rep < broadcast && broadcast < pruned);

            // Above cv: cv moves past it, R1 or R2 runs on the new floor, and the install casts
            // no vote and records no certify result.
            let c5 = Candidate::new(
                Round::new(EPOCH, View::new(5)),
                View::new(2),
                c2.id(),
                digest(10),
            );
            let leader = states[0].leader(View::new(6));
            if leader != Participant::new(0) {
                let c6 = Candidate::new(
                    Round::new(EPOCH, View::new(6)),
                    View::new(5),
                    c5.id(),
                    digest(11),
                );
                let _ = states[0].vote(leader, Vote::Notarize(c6));
            }
            let out = states[0].finalization(Participant::new(1), handed(&schemes, &c5));
            assert_eq!(states[0].highest_finalized(), &c5);
            assert_eq!(states[0].current_view(), View::new(6));
            let parent = (View::new(5), c5.payload);
            assert!(out.iter().any(|o| match o {
                Output::Propose(context) => context.parent == parent,
                Output::Verify { context, .. } => context.parent == parent,
                _ => false,
            }));
            assert!(
                !out.iter()
                    .any(|o| matches!(o, Output::Record(Record::Certified { .. })))
            );
            assert!(!out.iter().any(|o| matches!(
                o,
                Output::Broadcast(vote) if vote.candidate() == Some(&c5)
            )));

            // Far above cv, below the 16 future views that the sender already fills: no vote
            // admission applies, and the floor and cv move there.
            let (mut states, schemes, _) = ed_cluster(4);
            for view in 121..121 + FUTURE_VIEW_BUDGET as u64 {
                let _ = states[0].vote(
                    Participant::new(1),
                    Vote::Nullified(Round::new(EPOCH, View::new(view))),
                );
            }
            assert_eq!(states[0].current_view(), View::new(1));
            assert_eq!(
                states[0].future_views[&Participant::new(1)].len(),
                FUTURE_VIEW_BUDGET
            );
            let far = on_genesis(120, 12);
            let out = states[0].finalization(Participant::new(1), handed(&schemes, &far));
            assert_eq!(states[0].highest_finalized(), &far);
            assert_eq!(states[0].current_view(), View::new(121));
            assert_eq!(finalization_reports(&out).len(), 1);

            // A verifier-only instance installs without a broadcast.
            let mut observer = start(verifier, Floor::Genesis(digest(0)));
            let out = observer.finalization(Participant::new(1), handed(&schemes, &c2));
            assert_eq!(observer.highest_finalized(), &c2);
            assert!(
                !out.iter()
                    .any(|o| matches!(o, Output::BroadcastFinalized(_)))
            );
        }

        #[test]
        fn test_signed_installed_floor_takes_no_vote() {
            let (mut states, schemes, _verifier) = ed_cluster(4);
            let c1 = on_genesis(1, 7);
            let _ = states[0].finalization(Participant::new(1), handed(&schemes, &c1));
            assert_eq!(states[0].highest_finalized(), &c1);
            for peer in [1u32, 2] {
                assert!(
                    states[0]
                        .vote(Participant::new(peer), Vote::Notarized(c1.clone()))
                        .is_empty()
                );
            }
            assert!(states[0].own_votes(View::new(1)).is_empty());
            // The votes at the floor view are not stored either.
            let stored = states[0]
                .views
                .get(&View::new(1))
                .and_then(|vs| vs.candidates.get(&c1.id()))
                .map(|cs| cs.notarized_votes.clone())
                .unwrap_or_default();
            assert!(stored.is_empty(), "{stored:?}");
        }

        #[test]
        fn test_signed_torn_sync_loses_installed_floor_and_keeps_next_view_votes() {
            let (mut states, schemes, _verifier) = ed_cluster(4);
            let c2 = on_genesis(2, 7);
            let c3 = Candidate::new(
                Round::new(EPOCH, View::new(3)),
                View::new(2),
                c2.id(),
                digest(8),
            );

            // Notarize(c3) from peers 1 and 2 waits in a future view and journals nothing.
            for peer in [1u32, 2] {
                let out = states[0].vote(Participant::new(peer), Vote::Notarize(c3.clone()));
                assert!(records(out).is_empty());
            }

            // The install journals Finalized(c2) in section 2 and, on entry to view 3, Echo(c3) and
            // Notarized(c3) in section 3.
            let handover = handed(&schemes, &c2);
            let journal = records(states[0].finalization(Participant::new(1), handover.clone()));
            assert!(journal.contains(&Record::Finalized {
                candidate: c2.clone(),
                signers: handover.certificate.clone(),
            }));
            assert!(
                journal
                    .iter()
                    .any(|r| matches!(r, Record::Echo { candidate, .. } if *candidate == c3))
            );
            assert!(journal.contains(&Record::Vote(Vote::Notarized(c3.clone()))));

            // A torn sync keeps section 3 and loses section 2. The restart holds no floor
            // certificate and reports none, and it restores the own Echo(c3).
            let kept: Vec<EdRecord> = journal
                .into_iter()
                .filter(|r| r.view() == View::new(3))
                .collect();
            let (mut node, out) = restart(&schemes[0], Floor::Genesis(digest(0)), kept).unwrap();
            assert_eq!(node.highest_finalized().view(), View::zero());
            assert!(node.floor_cert.is_none());
            assert!(finalization_reports(&out).is_empty());
            assert!(node.own_votes(View::new(3)).contains(&Vote::Echo(c3)));

            // A second hand-over journals the certificate alone and moves the floor.
            let out = node.finalization(Participant::new(1), handover.clone());
            assert_eq!(
                records(out.clone()),
                vec![Record::Finalized {
                    candidate: c2.clone(),
                    signers: handover.certificate,
                }]
            );
            assert_eq!(finalization_reports(&out).len(), 1);
            assert_eq!(node.highest_finalized(), &c2);
            assert_eq!(node.current_view(), View::new(3));
        }

        #[test]
        fn test_signed_handed_over_floor_releases_fast_latch_and_voter() {
            let (mut states, schemes, _verifier) = ed_cluster(4);
            let q = on_genesis(1, 81);
            let p = Candidate::new(
                Round::new(EPOCH, View::new(2)),
                View::new(1),
                q.id(),
                digest(82),
            );
            let l3 = states[0].leader(View::new(3));
            let v = (l3.get() as usize + 1) % 4;
            let others: Vec<Participant> = (0..4)
                .filter(|&i| i != v)
                .map(Participant::from_usize)
                .collect();
            // Node v leaves view 1 privately on q, then holds fast(p) and certified(p). p does not
            // sit on the genesis floor, so node v waits in view 2.
            for c in [&q, &p] {
                for &peer in &others {
                    let _ = states[v].vote(peer, Vote::Notarize(c.clone()));
                }
                let _ = states[v].certified(c.round, c.payload, true);
            }
            assert_eq!(states[v].current_view(), View::new(2));
            let waiting = states[v].clone();
            let entered = |out: &[Output<PublicKey, Sha256Digest, SignedEd>], view: u64| {
                out.iter()
                    .any(|o| matches!(o, Output::Entered { view: e, .. } if e.get() == view))
            };

            // W statements for q move no signed floor. A handed-over certificate for q alone does,
            // and the node leaves view 2 in that turn.
            let mut s = waiting.clone();
            for &peer in &others[..2] {
                let out = s.statement(peer, Statement::Finalized(q.clone()));
                assert!(!entered(&out, 3));
            }
            assert_eq!(s.highest_finalized().view(), View::zero());
            assert_eq!(s.current_view(), View::new(2));
            let out = s.finalization(others[0], handed(&schemes, &q));
            assert_eq!(s.highest_finalized(), &q);
            assert!(entered(&out, 3), "{out:?}");

            // A voter that entered view 3 on nullified(2) verifies a child of p in the turn that
            // installs the handed-over certificate, with the current view unchanged.
            let mut s = waiting;
            for &peer in &others[..2] {
                let _ = s.vote(peer, Vote::Nullified(Round::new(EPOCH, View::new(2))));
            }
            assert_eq!(s.current_view(), View::new(3));
            let c3 = Candidate::new(
                Round::new(EPOCH, View::new(3)),
                View::new(2),
                p.id(),
                digest(83),
            );
            let out = s.vote(l3, Vote::Notarize(c3.clone()));
            assert!(
                !out.iter().any(|o| matches!(o, Output::Verify { .. })),
                "{out:?}"
            );
            let out = s.finalization(others[0], handed(&schemes, &q));
            assert_eq!(s.highest_finalized(), &q);
            assert_eq!(s.current_view(), View::new(3));
            assert!(
                out.iter().any(
                    |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == c3.id())
                ),
                "{out:?}"
            );
        }

        #[test]
        fn test_signed_last_real_view_decision_enters_terminal_view() {
            let last_real = on_genesis(u64::MAX - 1, 7);
            for handover in [true, false] {
                let (mut states, schemes, verifier) = ed_cluster(4);
                let out = if handover {
                    states[0].finalization(Participant::new(1), handed(&schemes, &last_real))
                } else {
                    let mut out = Vec::new();
                    for peer in [1usize, 2, 3] {
                        out.extend(states[0].vote(
                            Participant::from_usize(peer),
                            Vote::Finalize(last_real.clone(), wire(&schemes[peer], &last_real)),
                        ));
                    }
                    out
                };
                assert_eq!(states[0].highest_finalized(), &last_real);
                assert_eq!(finalization_reports(&out).len(), 1);
                let mut restarted = assert_terminal(&mut states[0], out);
                assert_eq!(restarted.floor_cert, states[0].floor_cert);

                // Both nodes held the last real view at their last tick and answer a peer
                // behind it with its certificate.
                for node in [&mut states[0], &mut restarted] {
                    let answers =
                        sent(&node.have(Participant::new(2), Round::new(EPOCH, View::zero())));
                    assert_eq!(answers.len(), 1);
                    assert_eq!(answers[0].1.proposal, last_real.proposal());
                    assert!(answers[0].1.verify(&mut test_rng(), &verifier, &Sequential));
                    assert!(
                        node.have(Participant::new(3), Round::new(EPOCH, last_real.view()))
                            .is_empty()
                    );
                }
            }
        }

        #[test]
        fn test_signed_every_inner_scheme_through_state_and_batch() {
            fn run<I>(schemes: Vec<Scheme<I::PublicKey, Signed<I>>>)
            where
                I: commonware_cryptography::certificate::Scheme<PublicKey = PublicKey>
                    + for<'a> commonware_cryptography::certificate::Verifier<
                        Subject<'a, Sha256Digest> = FinalizeSubject<'a>,
                        Faults = commonware_utils::N3f1,
                    >,
                I::Certificate: 'static,
            {
                let mut node = start(schemes[0].clone(), Floor::Genesis(digest(0)));
                let verifier = schemes[3].clone();

                // Signatures decoded from wire batches assemble a certificate that verifies.
                let c1 = on_genesis(1, 42);
                let mut reported = Vec::new();
                for p in [1usize, 2, 3] {
                    let sig = schemes[p].finalizer().sign(&c1.id()).unwrap();
                    let bytes = Batch::new(vec![Statement::Finalize(c1.clone(), sig)])
                        .unwrap()
                        .encode();
                    let batch = Batch::<Sha256Digest, Lazy<I::Signature>>::decode_cfg(
                        bytes,
                        &MAX_BATCH_SIZE,
                    )
                    .expect("signed batch decodes");
                    reported.extend(finalization_reports(
                        &node.batch(Participant::from_usize(p), batch),
                    ));
                }
                assert_eq!(reported.len(), 1);
                assert!(reported[0].verify(&mut test_rng(), &verifier, &Sequential));

                // A signature of another signer fails at the quorum attempt.
                let c2 = Candidate::new(
                    Round::new(EPOCH, View::new(2)),
                    View::new(1),
                    c1.id(),
                    digest(43),
                );
                let mut outputs = node.vote(
                    Participant::new(1),
                    Vote::Finalize(c2.clone(), schemes[2].finalizer().sign(&c2.id()).unwrap()),
                );
                for p in [2usize, 3] {
                    outputs.extend(node.vote(
                        Participant::from_usize(p),
                        Vote::Finalize(c2.clone(), schemes[p].finalizer().sign(&c2.id()).unwrap()),
                    ));
                }
                assert_eq!(
                    blocks(&outputs),
                    vec![(Participant::new(1), BlockReason::InvalidSignature)]
                );
            }

            let mut rng = test_rng();
            let fx = crate::simplex::unsigned::scheme::secp256r1::fixture(&mut rng, NS, 4);
            run(fx.schemes.into_iter().map(Scheme::signed).collect());
            let fx = crate::simplex::unsigned::scheme::bls12381_multisig::fixture::<
                commonware_cryptography::bls12381::primitives::variant::MinPk,
                _,
            >(&mut rng, NS, 4);
            run(fx.schemes.into_iter().map(Scheme::signed).collect());
            let fx = crate::simplex::unsigned::scheme::bls12381_threshold::fixture::<
                commonware_cryptography::bls12381::primitives::variant::MinSig,
                _,
            >(&mut rng, NS, 4);
            run(fx.schemes.into_iter().map(Scheme::signed).collect());
        }

        /// Assembles a Counting certificate over `cand` from signers 1 to 5.
        fn counting_finalization(
            schemes: &[CountScheme],
            cand: &Candidate<Sha256Digest>,
        ) -> Finalization<CountScheme, Sha256Digest> {
            let signatures = (1..=5usize).map(|i| {
                (
                    Participant::from_usize(i),
                    schemes[i].finalizer().sign(&cand.id()).unwrap(),
                )
            });
            Finalization {
                proposal: cand.proposal(),
                certificate: Certificate::finalization(
                    cand.parent_id,
                    schemes[0].finalizer().assemble(signatures).unwrap(),
                ),
            }
        }

        #[test]
        fn test_signed_quorum_attempt_over_q_plus_one_claims_blocks_and_decides_in_one_step() {
            let (mut states, schemes, logs, verifier) = counting_cluster(7, true);
            let c = on_genesis(1, 7);
            let other = on_genesis(1, 8);

            // Six claims, one invalid, are stored before one evaluation runs.
            let cs = states[0]
                .views
                .entry(View::new(1))
                .or_default()
                .candidates
                .entry(c.id())
                .or_insert_with(|| CandidateState::new(c.clone()));
            cs.finalize.insert(
                Participant::new(1),
                (wire(&schemes[1], &other), SignatureState::Pending),
            );
            for peer in [2usize, 3, 4, 5, 6] {
                cs.finalize.insert(
                    Participant::from_usize(peer),
                    (wire(&schemes[peer], &c), SignatureState::Pending),
                );
            }

            // One attempt blocks the invalid sender and the verified quorum it leaves assembles
            // in the same step.
            let mut outputs = Vec::new();
            let decided = states[0].certificate_from_signatures(View::new(1), &mut outputs);
            assert_eq!(logs[0].lock().len(), 1);
            assert_eq!(
                blocks(&outputs),
                vec![(Participant::new(1), BlockReason::InvalidSignature)]
            );
            let (cand, cert) = decided.expect("the verified quorum assembles at once");
            assert_eq!(cand, c);
            assert!(verifies(&verifier, &c, &cert));
        }

        #[test]
        fn test_signed_retries_decode_each_signature_once() {
            let c = on_genesis(1, 7);
            let other = on_genesis(1, 8);
            let (mut states, schemes, logs, _verifier) = counting_cluster(7, true);
            let before = decodes();

            // First attempt: five claims, one invalid. Each pending signature is decoded once.
            let _ = states[0].vote(
                Participant::new(1),
                Vote::Finalize(c.clone(), wire(&schemes[1], &other)),
            );
            for peer in [2usize, 3, 4, 5] {
                let _ = states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
                );
            }
            assert_eq!(decodes(), before + 5);

            // Second attempt: one new invalid claim. The four verified signatures are passed again
            // without a new decode.
            let _ = states[0].vote(
                Participant::new(6),
                Vote::Finalize(c.clone(), wire(&schemes[6], &other)),
            );
            assert_eq!(logs[0].lock().len(), 2);
            assert_eq!(decodes(), before + 6);

            // The own signature completes a verified quorum. The assembly decodes nothing again.
            let out = states[0].certified(c.round, c.payload, true);
            assert_eq!(finalized(&out).len(), 1);
            assert_eq!(logs[0].lock().len(), 2);
            assert_eq!(decodes(), before + 6);
        }

        #[test]
        fn test_signed_install_verifies_once_and_only_after_cheap_checks() {
            let (mut states, schemes, _logs, _verifier) = counting_cluster(7, true);
            let checks = || HANDOVERS.with(Cell::get);
            let c1 = on_genesis(1, 7);
            let good = counting_finalization(&schemes, &c1);
            let before = checks();

            // Another epoch drops without a check.
            let mut other_epoch = good.clone();
            other_epoch.proposal.round = Round::new(Epoch::new(2), View::new(1));
            assert!(
                states[0]
                    .finalization(Participant::new(1), other_epoch)
                    .is_empty()
            );

            // A receipt, view 0, the last view, and a parent at or above the view block the
            // sender without a check.
            let receipt = Finalization {
                proposal: c1.proposal(),
                certificate: schemes[0]
                    .receipt([1, 2, 3, 4, 5].map(Participant::new))
                    .unwrap(),
            };
            let mut zero = good.clone();
            zero.proposal.round = Round::new(EPOCH, View::zero());
            let mut last = good.clone();
            last.proposal.round = Round::new(EPOCH, View::new(u64::MAX));
            let mut bad_parent = good.clone();
            bad_parent.proposal.parent = View::new(1);
            for (peer, malformed) in [(1u32, receipt), (2, zero), (3, last), (4, bad_parent)] {
                assert_eq!(
                    blocks(&states[0].finalization(Participant::new(peer), malformed)),
                    vec![(Participant::new(peer), BlockReason::InvalidCertificate)]
                );
            }

            // A blocked sender is dropped without a check.
            assert!(
                states[0]
                    .finalization(Participant::new(1), good.clone())
                    .is_empty()
            );
            assert_eq!(checks(), before);

            // A good install costs one check. The same view again, and a lower view after the
            // floor moved, cost none.
            let _ = states[0].finalization(Participant::new(5), good.clone());
            assert_eq!(states[0].highest_finalized(), &c1);
            assert_eq!(checks(), before + 1);
            assert!(
                states[0]
                    .finalization(Participant::new(5), good.clone())
                    .is_empty()
            );
            let c2 = Candidate::new(
                Round::new(EPOCH, View::new(2)),
                View::new(1),
                c1.id(),
                digest(8),
            );
            let _ =
                states[0].finalization(Participant::new(5), counting_finalization(&schemes, &c2));
            assert_eq!(states[0].highest_finalized(), &c2);
            assert_eq!(checks(), before + 2);
            assert!(states[0].finalization(Participant::new(5), good).is_empty());
            assert_eq!(checks(), before + 2);

            // A tampered certificate above the floor costs one check and blocks the sender.
            let c3 = Candidate::new(
                Round::new(EPOCH, View::new(3)),
                View::new(2),
                c2.id(),
                digest(9),
            );
            let mut tampered = counting_finalization(&schemes, &c3);
            tampered.proposal.payload = digest(70);
            assert_eq!(
                blocks(&states[0].finalization(Participant::new(6), tampered)),
                vec![(Participant::new(6), BlockReason::InvalidCertificate)]
            );
            assert_eq!(checks(), before + 3);
        }
    }
}
