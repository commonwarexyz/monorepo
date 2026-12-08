//! Pure state machine for signature-free Simplex consensus.
//!
//! All protocol rules (R0-R9, CERTIFY, transitive statement finality, durability ordering, per-sender validity, future
//! view bounds, and periodic summaries) live here with no I/O, clocks, async tasks, or
//! randomness. An actor feeds inputs and executes returned [`Output`] values in order, syncing
//! every [`Output::Record`] before any subsequent effect that depends on it.

use crate::{
    Epochable, Viewable,
    simplex::{
        elector::{Elector, Scheduled},
        types::{Activity, Context, Finalization, Notarization, Nullification},
        unsigned::{
            scheme::{Certificate, Finalizer, Never, Scheme, Unsigned},
            types::{
                Batch, Candidate, FINALIZED_STATEMENTS_PER_SENDER, FUTURE_VIEW_BUDGET, Floor, Id,
                MAX_BATCH_SIZE, MAX_ECHO_PER_SENDER, MAX_NOTARIZED_PER_SENDER,
                MAX_NULLIFIED_BITMAP_VIEWS, MAX_SUMMARY_BATCHES_PER_TICK, Message, NullifiedBitmap,
                Record, Statement, Vote, summary_rest_byte_budget,
            },
        },
    },
    types::{Epoch, Participant, Round, TermLength, View},
};
use commonware_codec::{EncodeSize as _, FixedSize, MaxEncodeSize as _};
use commonware_cryptography::{Digest, PublicKey, certificate::Scheme as CertificateScheme};
use commonware_utils::{Faults, N3f1, bitmap::BitMap, ordered::Quorum};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Timer trigger fed to [`State::timeout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeoutReason {
    /// Leader timeout (`t_l`), triggers `Nullify` only while no leader proposal is held.
    Leader,
    /// Advance timeout (`t_a`), triggers `Nullify` whenever unlocked in the current view.
    Advance,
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
    /// Sender sent a `Finalize` vote whose signature failed verification.
    InvalidSignature,
    /// Sender sent a `Finalization` certificate that failed structural or cryptographic checks.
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
}

/// Ordered side effects emitted by [`State`].
///
/// Every [`Output::Record`] precedes the effects (`Broadcast`, `BroadcastBatch`, `Report`,
/// `Entered`, `Pruned`) that depend on it. Callers must persist and sync each record first.
#[derive(Clone, Debug)]
pub enum Output<P: PublicKey, D: Digest, F: Finalizer = Unsigned> {
    /// Append and sync this record to the journal before executing dependent effects.
    Record(Record<D, F::Signature, F::Certificate>),
    /// Broadcast a newly cast live vote to all participants.
    Broadcast(Vote<D, F::Signature>),
    /// Broadcast a pre-built summary batch of already-durable statements to all participants.
    BroadcastBatch(Batch<D, F::Signature>),
    /// Broadcast a periodic `Have(round)` certificate watermark to all participants.
    BroadcastHave(Round),
    /// Unicast a wire message to a single committee participant.
    Send {
        /// Destination participant index.
        to: Participant,
        /// Wire message to send.
        message: Message<P, D, F>,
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
    /// Request application certification of a payload that reached `Q1`, `fast`, or `notarized`.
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

impl<P: PublicKey, D: Digest, F: Finalizer> PartialEq for Output<P, D, F> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Record(a), Self::Record(b)) => a == b,
            (Self::Broadcast(a), Self::Broadcast(b)) => a == b,
            (Self::BroadcastBatch(a), Self::BroadcastBatch(b)) => a == b,
            (Self::BroadcastHave(a), Self::BroadcastHave(b)) => a == b,
            (
                Self::Send {
                    to: ta,
                    message: ma,
                },
                Self::Send {
                    to: tb,
                    message: mb,
                },
            ) => ta == tb && ma == mb,
            (
                Self::Relay {
                    round: ra,
                    payload: pa,
                },
                Self::Relay {
                    round: rb,
                    payload: pb,
                },
            ) => ra == rb && pa == pb,
            (Self::Propose(a), Self::Propose(b)) => a == b,
            (
                Self::Verify {
                    context: ca,
                    candidate_id: ia,
                    payload: pa,
                },
                Self::Verify {
                    context: cb,
                    candidate_id: ib,
                    payload: pb,
                },
            ) => ca == cb && ia == ib && pa == pb,
            (
                Self::Certify {
                    round: ra,
                    payload: pa,
                },
                Self::Certify {
                    round: rb,
                    payload: pb,
                },
            ) => ra == rb && pa == pb,
            (
                Self::Entered {
                    view: va,
                    leader: la,
                },
                Self::Entered {
                    view: vb,
                    leader: lb,
                },
            ) => va == vb && la == lb,
            (Self::Report(a), Self::Report(b)) => a == b,
            (
                Self::Block {
                    sender: sa,
                    reason: ra,
                },
                Self::Block {
                    sender: sb,
                    reason: rb,
                },
            ) => sa == sb && ra == rb,
            (Self::Pruned(a), Self::Pruned(b)) => a == b,
            _ => false,
        }
    }
}

impl<P: PublicKey, D: Digest, F: Finalizer> Eq for Output<P, D, F> {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertifyStatus {
    Pending,
    Certified(bool),
}

/// Per-candidate vote sets and monotone quorum predicates in a single view.
#[derive(Clone, Debug)]
struct CandidateState<D: Digest, F: Finalizer> {
    candidate: Candidate<D>,
    notarize: BTreeSet<Participant>,
    echo: BTreeSet<Participant>,
    notarized_votes: BTreeSet<Participant>,
    finalize: BTreeMap<Participant, F::Signature>,
    is_fast: bool,
    is_notarized: bool,
    notarized_signers: Option<Certificate<Never>>,
    certification_reported: bool,
    is_finalized: bool,
    finalized_signers: Option<Certificate<F::Certificate>>,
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
            finalized_signers: None,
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

    /// `|N(c)| = |Notarized(c) UNION Finalize(c) UNION F(c)|`.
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

    /// Returns whether `Finalized` statements count in `FV(c)` for this finalizer.
    const fn statements_count_in_fv() -> bool {
        !F::TRANSFER.finalizations()
    }

    /// `|FV(c)|`: `|Finalize(c) UNION F(c)|` in pure mode, `|Finalize(c)|` in signed-finalize mode.
    fn fv_count(&self) -> usize {
        if Self::statements_count_in_fv() {
            self.finalize.len()
                + self
                    .statement_supporters
                    .iter()
                    .filter(|p| !self.finalize.contains_key(p))
                    .count()
        } else {
            self.finalize.len()
        }
    }

    /// Distinct senders in `FV(c)`: `Finalize(c) UNION F(c)` in pure mode, `Finalize(c)` in
    /// signed-finalize mode.
    fn fv_senders(&self) -> BTreeSet<Participant> {
        let mut set: BTreeSet<Participant> = self.finalize.keys().copied().collect();
        if Self::statements_count_in_fv() {
            set.extend(self.statement_supporters.iter().copied());
        }
        set
    }

    fn remove_sender_volatile(&mut self, sender: Participant, keep_notarize: bool) {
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
    /// True when `notarize` was restored at replay from `Record::Echo` or `Record::Fast` and
    /// must survive future-view slot eviction.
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
    /// Lock that is never cleared once set. Stores the exact journaled signature.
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
    own: OwnVotes<D, F::Signature>,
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

    /// Returns whether this view holds a total-fact parent candidate: finalized, or notarized
    /// and certified.
    fn has_total_parent(&self) -> bool {
        self.candidates
            .values()
            .any(|cs| cs.is_finalized || (cs.is_notarized && self.certified(&cs.candidate.payload)))
    }

    /// Returns whether this view holds a total exit (nullified, finalized, or notarized and
    /// certified).
    fn has_total_exit(&self) -> bool {
        self.is_nullified || self.has_total_parent()
    }

    /// Returns whether this view satisfies `exit(v)`.
    ///
    /// `is_fast` is only ever set for the current view or restored from `Record::Fast`, so a
    /// certified fast candidate is always a valid exit of its view.
    fn exit(&self) -> bool {
        self.is_nullified
            || self.candidates.values().any(|cs| {
                cs.is_finalized
                    || ((cs.is_notarized || cs.is_fast) && self.certified(&cs.candidate.payload))
            })
    }

    /// Returns the preferred R1 parent candidate in a view strictly above the floor: notarized
    /// and certified, then fast-only while no total exit of this view excludes it.
    fn eligible_parent(&self) -> Option<&Candidate<D>> {
        if let Some(cs) = self
            .candidates
            .values()
            .find(|cs| cs.is_notarized && self.certified(&cs.candidate.payload))
        {
            return Some(&cs.candidate);
        }
        if self.is_nullified {
            return None;
        }
        self.candidates
            .values()
            .find(|cs| cs.is_fast && self.certified(&cs.candidate.payload))
            .map(|cs| &cs.candidate)
    }

    /// Returns whether this view strictly above the floor has an R1-eligible parent candidate.
    fn has_r1_eligible_parent(&self) -> bool {
        self.eligible_parent().is_some()
    }

    /// Checks whether `id` is still eligible as an R1 parent in a view strictly above the floor.
    fn is_r1_parent_eligible(&self, id: &Id) -> bool {
        let Some(cs) = self.candidates.get(id) else {
            return false;
        };
        if cs.is_notarized && self.certified(&cs.candidate.payload) {
            return true;
        }
        cs.is_fast && self.certified(&cs.candidate.payload) && !self.has_total_exit()
    }

    /// Checks whether `id` names an eligible R2 parent candidate in this view (finalized, or
    /// strong and certified). R2 is unaffected by private-parent exclusion.
    fn parent_if_eligible(&self, id: &Id) -> Option<&Candidate<D>> {
        let cs = self.candidates.get(id)?;
        let strong = cs.is_fast || cs.is_notarized;
        (cs.is_finalized || (strong && self.certified(&cs.candidate.payload)))
            .then_some(&cs.candidate)
    }

    /// Returns whether this view is open on a fast exit (caller checks `view == cv - 1 > floor`):
    /// some candidate is fast and certified while no total exit holds.
    fn is_open_fast(&self) -> bool {
        !self.has_total_exit()
            && self
                .candidates
                .values()
                .any(|cs| cs.is_fast && self.certified(&cs.candidate.payload))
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

    /// Compacts a view that is now below `cv`: drops `Notarize`, `Echo`, and `Nullify` sets,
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

impl SummaryCursor {
    /// Linear key matching traversal order across one full cycle of the rotating rest.
    const fn ord_key(self) -> (u8, Option<u64>, usize) {
        match self {
            Self::AboveWStar(None, sub) => (0, None, sub),
            Self::AboveWStar(Some(v), sub) => (0, Some(u64::MAX - v.get()), sub),
            Self::OlderBitmaps(None) => (1, None, 0),
            Self::OlderBitmaps(Some(rem)) => (1, Some(u64::MAX - rem as u64), 0),
            Self::BelowWStar(None, sub) => (2, None, sub),
            Self::BelowWStar(Some(v), sub) => (2, Some(v.get()), sub),
        }
    }

    /// Returns whether a non-empty cyclic step from `self` to `to` crosses or lands on `target`.
    fn crossed(self, to: Self, target: Self) -> bool {
        let kf = self.ord_key();
        let kt = to.ord_key();
        if kf == kt {
            return false;
        }
        let kx = target.ord_key();
        if kf < kt {
            kf < kx && kx <= kt
        } else {
            kf < kx || kx <= kt
        }
    }
}

fn append_nullified_to_bms(epoch: Epoch, bms: &mut Vec<NullifiedBitmap>, view: View) -> bool {
    if let Some(last) = bms.last_mut() {
        if view < last.base() {
            return false;
        }
        if last.try_set_view(view) {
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
///                                      / timeout / summary_tick
///                                                  |
///                                                  v
///                                            +-----------+
///                                            |   State   | ---> Output::Record (sync first)
///                                            +-----------+ ---> Relay / Broadcast / BroadcastBatch
///                                                  |       ---> Propose / Verify / Certify
///                                                  |       ---> Entered / Report / Block / Pruned
///                                                  v
///                               tracked views [highest_finalized, cv] + per-sender K future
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
    configured_floor_candidate: Candidate<D>,
    configured_floor_view: View,
    configured_floor_id: Id,
    configured_floor_cert: Option<Certificate<F::Certificate>>,
    journal_floor_view: View,
    journal_has_cert_at_floor: bool,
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
    floor_has_cert: bool,
    /// Highest-view verified transferable certificate held during this run.
    kept: Option<(Candidate<D>, Certificate<F::Certificate>)>,
    /// View of `kept` sampled at the most recent periodic tick.
    held: View,
    /// Peers already sent a unicast certificate since the most recent periodic tick.
    answered: BTreeSet<Participant>,
    views: BTreeMap<View, ViewState<D, F>>,
    /// Disjoint maximal contiguous runs `start -> end` of nullified views above `highest_finalized`.
    nullified_runs: BTreeMap<View, View>,
    /// Tracked views strictly above `highest_finalized` with a total parent (summary anchor `w*`).
    total_parent_views: BTreeSet<View>,
    /// Tracked views strictly above `highest_finalized` with an R1-eligible parent.
    r1_eligible_parent_views: BTreeSet<View>,
    /// Each peer's up to `max(FUTURE_VIEW_BUDGET, n)` highest tracked views strictly above `cv`.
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
    /// Rotation cursor for the non-priority tail of bounded periodic summaries.
    summary_cursor: SummaryCursor,
    /// Start of the current full rotation pass (advances on full-cycle completion).
    summary_pass_start: SummaryCursor,
    /// Next pass start captured at the end of batch 0 on the first tick of a pass.
    summary_next_pass_start: Option<SummaryCursor>,
    /// Number of rotating statements placed in batch 0 on the first tick of the current pass.
    summary_pass_b0_len: usize,
    /// Within-tick rotation offset for non-bitmap rotating items when a pass wraps with no slack.
    summary_pass_shift: usize,
    pending_propose: Option<(View, Candidate<D>)>,
    pending_verify: Option<(View, Id, Candidate<D>)>,
    verified_rejected: Option<(View, Id)>,
    #[cfg(test)]
    statement_walk_steps: usize,
    #[cfg(test)]
    r2_nullified_scan_steps: usize,
    #[cfg(test)]
    summary_scan_steps: usize,
    #[cfg(test)]
    summary_rest_byte_limit: Option<usize>,
}

impl<P, D, E> State<P, D, E, Unsigned>
where
    P: PublicKey,
    D: Digest,
    E: Elector<Scheme<P, Unsigned>, Mode = Scheduled>,
{
    /// Creates a new pure unsigned state machine rooted at `floor`.
    ///
    /// Feed durable journal records with [`Self::replay`], then call [`Self::end_replay`] to
    /// enter the initial view. Before [`Self::end_replay`], all live inputs emit nothing.
    ///
    /// # Panics
    ///
    /// Panics if the committee is empty, `elector` does not use single-view rotating terms, or
    /// `floor` belongs to a different epoch.
    pub fn new(epoch: Epoch, scheme: Scheme<P, Unsigned>, elector: E, floor: Candidate<D>) -> Self {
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
    /// For the signed-finalize variant, any non-genesis floor must carry a verifiable
    /// [`Certificate::Finalization`], from which the floor candidate is constructed.
    ///
    /// # Panics
    ///
    /// Panics if the committee is empty, a voting participant cannot sign, `elector` does not
    /// use single-view rotating terms, or `floor` fails validation or verification.
    pub fn with_floor(
        epoch: Epoch,
        scheme: Scheme<P, F>,
        elector: E,
        floor: Floor<D, F::FloorAnchor<P, D>>,
    ) -> Self {
        let (floor_candidate, floor_cert) = floor.resolve::<P, F>(epoch, scheme.finalizer());
        Self::from_resolved_floor(epoch, scheme, elector, floor_candidate, floor_cert)
    }

    fn from_resolved_floor(
        epoch: Epoch,
        scheme: Scheme<P, F>,
        elector: E,
        floor: Candidate<D>,
        configured_floor_cert: Option<Certificate<F::Certificate>>,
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
        let me = scheme.me().and_then(|m| m.signer());
        if me.is_some() {
            assert!(
                scheme.finalizer().can_sign(),
                "voting participant scheme must hold signing material"
            );
        }

        let n = scheme.participants().len();
        let quorum = N3f1::quorum(n) as usize;
        let weak_quorum = N3f1::max_faults(n) as usize + 1;
        let configured_floor_view = floor.view();
        let configured_floor_id = floor.id();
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
            configured_floor_candidate: floor.clone(),
            configured_floor_view,
            configured_floor_id,
            floor_has_cert: configured_floor_cert
                .as_ref()
                .is_some_and(Certificate::is_finalization),
            kept: if F::TRANSFER.finalizations() {
                configured_floor_cert
                    .as_ref()
                    .filter(|c| c.is_finalization())
                    .map(|c| (floor.clone(), c.clone()))
            } else {
                None
            },
            held: View::zero(),
            answered: BTreeSet::new(),
            configured_floor_cert,
            journal_floor_view: View::zero(),
            journal_has_cert_at_floor: false,
            replayed_notarizations: BTreeMap::new(),
            replayed_certifications: BTreeSet::new(),
            replayed_nullifications: BTreeMap::new(),
            replayed_finalizations: BTreeMap::new(),
            cv,
            cv_stuck: false,
            tick_seq: 0,
            highest_finalized: floor,
            views: BTreeMap::new(),
            nullified_runs: BTreeMap::new(),
            total_parent_views: BTreeSet::new(),
            r1_eligible_parent_views: BTreeSet::new(),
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
            summary_pass_start: SummaryCursor::AboveWStar(None, 0),
            summary_next_pass_start: None,
            summary_pass_b0_len: 0,
            summary_pass_shift: 0,
            pending_propose: None,
            pending_verify: None,
            verified_rejected: None,
            #[cfg(test)]
            statement_walk_steps: 0,
            #[cfg(test)]
            r2_nullified_scan_steps: 0,
            #[cfg(test)]
            summary_scan_steps: 0,
            #[cfg(test)]
            summary_rest_byte_limit: None,
        }
    }

    /// Returns the engine epoch.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Returns this participant's signer index, or `None` if observing.
    pub const fn me(&self) -> Option<Participant> {
        self.me
    }

    /// Returns this instance's participant index (signer or keyless member), or `None` if
    /// verifier-only.
    pub fn participant_index(&self) -> Option<Participant> {
        self.scheme.me().map(|m| m.index())
    }

    /// Returns the view of the highest verified transferable certificate held (`0` if none).
    pub fn kept_view(&self) -> View {
        self.kept.as_ref().map_or(View::zero(), |(c, _)| c.view())
    }

    /// Returns the highest verified transferable certificate held, if any.
    pub fn kept_certificate(&self) -> Option<(&Candidate<D>, &Certificate<F::Certificate>)> {
        self.kept.as_ref().map(|(c, cert)| (c, cert))
    }

    /// Raises `kept` when `cert` is a transferable finalization strictly above `kept_view()`.
    fn raise_kept(&mut self, candidate: &Candidate<D>, cert: &Certificate<F::Certificate>) {
        if !F::TRANSFER.finalizations() || !cert.is_finalization() {
            return;
        }
        if candidate.view() > self.kept_view() {
            self.kept = Some((candidate.clone(), cert.clone()));
        }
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
    pub const fn quorum(&self) -> usize {
        self.quorum
    }

    /// Returns the weak quorum size `W = f + 1`.
    pub const fn weak_quorum(&self) -> usize {
        self.weak_quorum
    }

    /// Returns the per-peer future-view budget `K = max(FUTURE_VIEW_BUDGET, n)`.
    pub const fn future_view_budget(&self) -> usize {
        if self.n > FUTURE_VIEW_BUDGET {
            self.n
        } else {
            FUTURE_VIEW_BUDGET
        }
    }

    /// Returns all own votes cast in `view`, if `view` is tracked.
    pub fn own_votes(&self, view: View) -> Vec<Vote<D, F::Signature>> {
        if !self.tracks(view) {
            return Vec::new();
        }
        let Some(vs) = self.views.get(&view) else {
            return Vec::new();
        };
        vs.own.all_votes(Round::new(self.epoch, view))
    }

    /// Returns whether `fast(c)` holds for `id` in `view`.
    pub fn is_fast(&self, view: View, id: &Id) -> bool {
        self.views
            .get(&view)
            .and_then(|vs| vs.candidates.get(id))
            .is_some_and(|cs| cs.is_fast)
    }

    /// Returns whether `notarized(c)` holds for `id` in `view`.
    pub fn is_notarized(&self, view: View, id: &Id) -> bool {
        self.views
            .get(&view)
            .and_then(|vs| vs.candidates.get(id))
            .is_some_and(|cs| cs.is_notarized)
    }

    /// Returns whether `nullified(view)` holds.
    pub fn is_nullified(&self, view: View) -> bool {
        self.views.get(&view).is_some_and(|vs| vs.is_nullified)
    }

    /// Returns whether `finalized(c)` holds for `id` in `view`.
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

    /// Returns whether `exit(view)` currently holds.
    pub fn has_exit(&self, view: View) -> bool {
        if view == self.highest_finalized.view() && !view.is_zero() {
            return true;
        }
        self.views.get(&view).is_some_and(ViewState::exit)
    }

    /// Returns the number of tracked view entries currently allocated in memory.
    pub fn tracked_view_count(&self) -> usize {
        self.views.len()
    }

    /// Replays one durable journal [`Record`] during restart recovery.
    ///
    /// Emits nothing. Own votes restore `my_*` flags and count as received from self. Fact
    /// records restore predicates directly because local disk records are trusted receipts.
    pub fn replay(
        &mut self,
        record: Record<D, F::Signature, F::Certificate>,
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
            Record::Finalized { candidate, signers } => {
                if view > self.journal_floor_view {
                    self.journal_floor_view = view;
                }
                if F::TRANSFER.finalizations() {
                    if signers.is_finalization() {
                        if view > self.configured_floor_view {
                            self.replayed_finalizations
                                .entry(view)
                                .or_insert_with(|| (candidate.clone(), signers.clone()));
                        } else if view == self.configured_floor_view
                            && candidate.id() == self.configured_floor_id
                        {
                            self.journal_has_cert_at_floor = true;
                            self.replayed_finalizations
                                .entry(view)
                                .or_insert_with(|| (candidate.clone(), signers.clone()));
                        }
                    }
                } else if view > self.configured_floor_view {
                    self.replayed_finalizations
                        .entry(view)
                        .or_insert_with(|| (candidate.clone(), signers.clone()));
                }
            }
            Record::Floor(_) if view > self.journal_floor_view => {
                self.journal_floor_view = view;
            }
            _ => {}
        }
        if view.is_zero() || !self.tracks(view) {
            return Ok(());
        }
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
                    Vote::Echo(c) => {
                        let id = c.id();
                        vs.own.echo.entry(id).or_insert_with(|| (c.clone(), 0));
                        vs.senders.entry(me).or_default().echo.insert(id);
                        let new_tuple = !vs.candidates.contains_key(&id);
                        vs.candidates
                            .entry(id)
                            .or_insert_with(|| CandidateState::new(c.clone()))
                            .echo
                            .insert(me);
                        if new_tuple {
                            self.register_held_child(&c);
                        }
                    }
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
                            .insert(me, sig);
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
                // Restore triggering Notarize senders so the 3-Echo per-view bound holds across
                // restarts, even if an earlier record in this section already set sv.notarize.
                for sender in triggers.signers().iter() {
                    if self.scheme.participants().key(sender).is_none() {
                        continue;
                    }
                    let sv = vs.senders.entry(sender).or_default();
                    if sv.notarize.is_none() {
                        sv.notarize = Some(id);
                    }
                    if sv.notarize == Some(id) {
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
                let vs = self.views.entry(view).or_default();
                let new_tuple = !vs.candidates.contains_key(&id);
                let cs = vs
                    .candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(candidate.clone()));
                cs.is_notarized = true;
                cs.notarized_signers = Some(signers);
                if new_tuple {
                    self.register_held_child(&candidate);
                }
                self.refresh_parent_views(view);
            }
            Record::Nullified { signers, .. } => {
                let vs = self.views.entry(view).or_default();
                vs.is_nullified = true;
                vs.nullified_signers = Some(signers);
                self.mark_nullified_run(view);
                self.refresh_parent_views(view);
            }
            Record::Finalized { candidate, signers } => {
                let id = candidate.id();
                let is_cert = signers.is_finalization();
                let vs = self.views.entry(view).or_default();
                let new_tuple = !vs.candidates.contains_key(&id);
                let cs = vs
                    .candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(candidate.clone()));
                cs.is_finalized = true;
                if is_cert
                    || !cs
                        .finalized_signers
                        .as_ref()
                        .is_some_and(Certificate::is_finalization)
                {
                    cs.finalized_signers = Some(signers);
                }
                if new_tuple {
                    self.register_held_child(&candidate);
                }
                if view > self.highest_finalized.view() {
                    self.highest_finalized = candidate;
                    self.floor_has_cert = is_cert;
                    self.prune_below(view);
                } else if view == self.highest_finalized.view()
                    && id == self.highest_finalized.id()
                    && is_cert
                {
                    self.floor_has_cert = true;
                }
            }
            Record::Certified {
                payload, success, ..
            } => {
                let vs = self.views.entry(view).or_default();
                vs.certify
                    .insert(payload, CertifyStatus::Certified(success));
                if success {
                    self.refresh_parent_views(view);
                } else {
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
                    self.floor_has_cert = false;
                    self.prune_below(view);
                }
            }
            Record::Fast { candidate, signers } => {
                let id = candidate.id();
                let leader = self.leader(view);
                let vs = self.views.entry(view).or_default();
                let new_tuple = !vs.candidates.contains_key(&id);
                let cs = vs
                    .candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(candidate.clone()));
                cs.is_fast = true;
                // Restore Q1 Notarize senders for the one-vote-per-sender rule, even if an earlier
                // record in this section already set sv.notarize.
                for sender in signers.signers().iter() {
                    if self.scheme.participants().key(sender).is_none() {
                        continue;
                    }
                    let sv = vs.senders.entry(sender).or_default();
                    if sv.notarize.is_none() {
                        sv.notarize = Some(id);
                    }
                    if sv.notarize == Some(id) {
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
                self.refresh_parent_views(view);
            }
        }

        Ok(())
    }

    /// Marks the end of journal replay and activates live execution.
    ///
    /// Persists a higher configured floor (`Record::Floor` in the pure variant, or
    /// `Record::Finalized` carrying its certificate in the signed-finalize variant), re-reports
    /// replayed `Notarization`, `Certification`, and `Nullification` records strictly above the
    /// configured floor, re-reports `Finalized` records strictly above the configured floor in
    /// the pure variant or certified `Finalized` records at or above the configured floor in the
    /// signed-finalize variant (receipts and certificates strictly below a newly raised floor are
    /// not re-reported), prunes below any restored floor, enters `1 + highest restored exit`
    /// (emitting [`Output::Entered`] so callers arm `t_l` and `t_a` afresh), re-requests missing
    /// certifications, and evaluates all rules on restored state.
    pub fn end_replay(&mut self) -> Vec<Output<P, D, F>> {
        if self.started {
            return Vec::new();
        }
        self.started = true;

        let mut highest_exit = self.highest_finalized.view();
        for (&view, vs) in &self.views {
            if view > highest_exit && vs.exit() {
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

        // Persist a configured floor before any other effect so a later restart with a lower
        // floor cannot roll back. In the signed variant, a certified floor is persisted as a
        // Finalized record with its certificate and reported like any other certificate.
        if let Some(cert) = self.configured_floor_cert.clone() {
            if self.configured_floor_view > self.journal_floor_view
                || (self.configured_floor_view == self.journal_floor_view
                    && !self.journal_has_cert_at_floor)
            {
                outputs.push(Output::Record(Record::Finalized {
                    candidate: self.configured_floor_candidate.clone(),
                    signers: cert.clone(),
                }));
                self.journal_floor_view = self.journal_floor_view.max(self.configured_floor_view);
                self.journal_has_cert_at_floor = true;
            }
            replayed_fins
                .entry(self.configured_floor_view)
                .or_insert_with(|| (self.configured_floor_candidate.clone(), cert));
        } else if self.configured_floor_view > self.journal_floor_view {
            outputs.push(Output::Record(Record::Floor(
                self.highest_finalized.clone(),
            )));
            self.journal_floor_view = self.configured_floor_view;
        }

        // Re-report replayed facts in ascending view order.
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
        for v in fact_views {
            for (&(_, id), (candidate, signers)) in replayed_nots.range(
                (v, Id::ZERO)
                    ..=(
                        v,
                        Id::new(commonware_cryptography::sha256::Digest::from([0xFF; 32])),
                    ),
            ) {
                let cert = signers.clone().into_certificate();
                outputs.push(Output::Report(Activity::Notarization(Notarization {
                    proposal: candidate.proposal(),
                    certificate: cert.clone(),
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
                        certificate: cert,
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
                self.raise_kept(candidate, signers);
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
        self.try_cast_floor_finalize(&mut outputs);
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
    /// Stops processing remaining statements in the batch if `sender` triggers [`Output::Block`].
    pub fn batch(
        &mut self,
        sender: Participant,
        batch: Batch<D, F::Signature>,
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
                .any(|o| matches!(o, Output::Block { .. }))
            {
                break;
            }
        }
        outputs
    }

    /// Processes a single [`Statement`] received directly from `sender`.
    pub fn statement(
        &mut self,
        sender: Participant,
        stmt: Statement<D, F::Signature>,
    ) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let mut outputs = Vec::new();
        self.process_statement(sender, stmt, &mut outputs);
        outputs
    }

    /// Convenience wrapper that feeds a [`Vote`] as a [`Statement`].
    pub fn vote(
        &mut self,
        sender: Participant,
        vote: Vote<D, F::Signature>,
    ) -> Vec<Output<P, D, F>> {
        self.statement(sender, Statement::from(vote))
    }

    /// Returns `w*`: the highest view strictly below `cv` in which this node holds a total
    /// parent candidate (finalized, notarized and certified, or the floor). Fast-only views do not
    /// move `w*`.
    fn summary_priority_view(&self) -> View {
        let floor_view = self.highest_finalized.view();
        self.total_parent_views
            .range(..self.cv)
            .next_back()
            .copied()
            .filter(|&v| v > floor_view)
            .unwrap_or(floor_view)
    }

    /// Returns the effective per-tick byte budget for rotating summary statements, or `None`
    /// when `Finalize` carries zero signature bytes (pure unsigned variant).
    fn effective_summary_rest_byte_budget(&self) -> Option<usize> {
        if <F::Signature as FixedSize>::SIZE == 0 {
            return None;
        }
        let min_item = Statement::<D, F::Signature>::MAX_ENCODE_SIZE;
        #[cfg(test)]
        if let Some(limit) = self.summary_rest_byte_limit {
            return Some(limit.max(min_item));
        }
        Some(summary_rest_byte_budget::<D, F::Signature>().max(min_item))
    }

    /// Builds bounded summary batches (at most `MAX_SUMMARY_BATCHES_PER_TICK`) including all
    /// own votes (used for immediate timeout summaries and inspection).
    pub fn build_summary(&mut self) -> Vec<Batch<D, F::Signature>> {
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
        let mut views = Vec::new();
        for (&v, &t) in &self.own_nullified_views {
            #[cfg(test)]
            {
                self.summary_scan_steps += 1;
            }
            if t < cutoff {
                views.push(v);
            }
        }
        let bms = NullifiedBitmap::from_views(self.epoch, &views);
        self.cached_nullified_bms = Some((cutoff, bms.clone()));
        bms
    }

    fn view_value_stmts(
        &self,
        view: View,
        skip_recent: bool,
        tick_seq: u64,
        dst: &mut Vec<Statement<D, F::Signature>>,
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

    fn build_summary_inner(&mut self, skip_recent: bool) -> Vec<Batch<D, F::Signature>> {
        if !self.started || self.me.is_none() {
            return Vec::new();
        }

        let tick_seq = self.tick_seq;
        let include = |cast_tick: u64| !skip_recent || cast_tick < tick_seq;
        let floor_view = self.highest_finalized.view();
        let cv = self.cv;
        let prev_cv = cv.previous().filter(|v| !v.is_zero() && *v >= floor_view);
        let w_star = self.summary_priority_view();
        let include_cv_all = self.cv_stuck;
        let prio_start = w_star.max(floor_view);

        let mut nullified_bms = self.own_nullified_bitmaps(skip_recent);
        let newest_bm = nullified_bms.pop();
        let older_bms = nullified_bms;

        // Fixed priority prefix (always fits within one batch, at most 37 statements):
        // 1. Finalized(c*) for highest finalized candidate (when above genesis).
        // 2. Newest NullifiedBitmap chunk.
        // 3. Own Notarized and Finalize votes of w*.
        // 4. Own votes of cv if stuck (t_l or t_a passed, or restarted into cv).
        // 5. Own votes of cv - 1: Notarize, Echo, Notarized, and Finalize while open on a fast exit, otherwise
        //    own Notarized and Finalize votes when cv - 1 != w*.
        let mut fixed_priority: Vec<Statement<D, F::Signature>> = Vec::new();
        if !floor_view.is_zero() {
            fixed_priority.push(Statement::Finalized(self.highest_finalized.clone()));
        }
        if let Some(bm) = newest_bm {
            fixed_priority.push(Statement::NullifiedBitmap(bm));
        }
        if !w_star.is_zero() && w_star >= floor_view {
            self.view_value_stmts(w_star, skip_recent, tick_seq, &mut fixed_priority);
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
        if let Some(prev) = prev_cv {
            let prev_open =
                prev > floor_view && self.views.get(&prev).is_some_and(ViewState::is_open_fast);
            if prev_open {
                if let Some(vs) = self.views.get(&prev) {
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
                    if let Some((_, c, sig, t)) = &vs.own.finalize
                        && include(*t)
                    {
                        fixed_priority.push(Statement::Finalize(c.clone(), sig.clone()));
                    }
                }
            } else if prev != w_star {
                self.view_value_stmts(prev, skip_recent, tick_seq, &mut fixed_priority);
            }
        }

        // Pull rotating statements incrementally in O(what is sent) using self.summary_cursor:
        // Seg 0: own_value_views >= max(w*, floor), descending.
        // Seg 1: older NullifiedBitmap chunks, newest first.
        // Seg 2: own_value_views in [floor, w*), ascending.
        let mut fixed_overflow: Vec<Statement<D, F::Signature>> = Vec::new();
        let fixed_cap = MAX_BATCH_SIZE - 1;
        if fixed_priority.len() > fixed_cap {
            fixed_overflow = fixed_priority.split_off(fixed_cap);
        }
        let fixed_len = fixed_priority.len();
        let fixed_bm_views: u64 = fixed_priority
            .iter()
            .map(|stmt| match stmt {
                Statement::NullifiedBitmap(bm) => bm.bits().count_ones(),
                _ => 0,
            })
            .sum();

        // Reserve batch capacity for fixed_priority plus any overflow before pulling rotating items.
        let mut batches_closed = 0usize;
        let mut cur_len = fixed_len;
        let mut cur_bm_views = fixed_bm_views;
        for stmt in &fixed_overflow {
            let stmt_bm_views = match stmt {
                Statement::NullifiedBitmap(bm) => bm.bits().count_ones(),
                _ => 0,
            };
            let fits_len = cur_len < MAX_BATCH_SIZE;
            let fits_bm = stmt_bm_views == 0
                || cur_len == 0
                || cur_bm_views.saturating_add(stmt_bm_views) <= MAX_NULLIFIED_BITMAP_VIEWS as u64;
            if !fits_len || !fits_bm {
                if cur_len > 0 {
                    batches_closed += 1;
                    cur_len = 0;
                    cur_bm_views = 0;
                }
                if batches_closed >= MAX_SUMMARY_BATCHES_PER_TICK {
                    break;
                }
            }
            cur_len += 1;
            cur_bm_views = cur_bm_views.saturating_add(stmt_bm_views);
        }

        let mut cursor = self.summary_cursor;
        let mut prev_accepted = self.summary_cursor;
        let mut first_pos: Option<(u8, u64, usize)> = None;
        let mut hit_first_pos = false;
        let mut physical_wrapped = false;
        let mut pass_completed = false;
        let mut extra_after_pass = 0usize;
        let mut covered_next_start = false;
        let mut batch0_end_cursor: Option<SummaryCursor> = None;
        let mut b0_rot_len = 0usize;
        let rest_byte_budget = self.effective_summary_rest_byte_budget();
        let mut rot_bytes = 0usize;
        let mut rot_stmts: Vec<Statement<D, F::Signature>> = Vec::new();
        let mut view_buf: Vec<Statement<D, F::Signature>> = Vec::new();

        while batches_closed < MAX_SUMMARY_BATCHES_PER_TICK {
            let mut fetched = None;
            loop {
                match cursor {
                    SummaryCursor::AboveWStar(bound, sub_idx) => {
                        let next_v = match bound {
                            None => self
                                .own_value_views
                                .range(prio_start..)
                                .next_back()
                                .copied(),
                            Some(b) if b >= prio_start => self
                                .own_value_views
                                .range(prio_start..=b)
                                .next_back()
                                .copied(),
                            Some(_) => None,
                        };
                        let Some(v) = next_v else {
                            cursor = SummaryCursor::OlderBitmaps(None);
                            continue;
                        };
                        #[cfg(test)]
                        {
                            self.summary_scan_steps += 1;
                        }
                        let next_bound = v.previous();
                        if v.is_zero()
                            || v == w_star
                            || (include_cv_all && v == cv)
                            || prev_cv == Some(v)
                        {
                            cursor = match next_bound {
                                Some(nb) if nb >= prio_start => {
                                    SummaryCursor::AboveWStar(Some(nb), 0)
                                }
                                _ => SummaryCursor::OlderBitmaps(None),
                            };
                            continue;
                        }
                        view_buf.clear();
                        self.view_value_stmts(v, skip_recent, tick_seq, &mut view_buf);
                        if sub_idx < view_buf.len() {
                            let pos = (0u8, v.get(), sub_idx);
                            let before = SummaryCursor::AboveWStar(Some(v), sub_idx);
                            let after = if sub_idx + 1 < view_buf.len() {
                                SummaryCursor::AboveWStar(Some(v), sub_idx + 1)
                            } else {
                                match next_bound {
                                    Some(nb) if nb >= prio_start => {
                                        SummaryCursor::AboveWStar(Some(nb), 0)
                                    }
                                    _ => SummaryCursor::OlderBitmaps(None),
                                }
                            };
                            fetched = Some((view_buf.swap_remove(sub_idx), pos, before, after));
                            break;
                        }
                        cursor = match next_bound {
                            Some(nb) if nb >= prio_start => SummaryCursor::AboveWStar(Some(nb), 0),
                            _ => SummaryCursor::OlderBitmaps(None),
                        };
                    }
                    SummaryCursor::OlderBitmaps(rem_opt) => {
                        let rem = rem_opt.unwrap_or(older_bms.len()).min(older_bms.len());
                        if rem == 0 {
                            cursor = SummaryCursor::BelowWStar(None, 0);
                            continue;
                        }
                        let idx = rem - 1;
                        let pos = (1u8, idx as u64, 0);
                        let before = SummaryCursor::OlderBitmaps(Some(rem));
                        let after = if idx > 0 {
                            SummaryCursor::OlderBitmaps(Some(idx))
                        } else {
                            SummaryCursor::BelowWStar(None, 0)
                        };
                        fetched = Some((
                            Statement::NullifiedBitmap(older_bms[idx].clone()),
                            pos,
                            before,
                            after,
                        ));
                        break;
                    }
                    SummaryCursor::BelowWStar(bound, sub_idx) => {
                        let next_v = if w_star <= floor_view {
                            None
                        } else {
                            match bound {
                                None => self
                                    .own_value_views
                                    .range(floor_view..w_star)
                                    .next()
                                    .copied(),
                                Some(b) if b < w_star => self
                                    .own_value_views
                                    .range(b.max(floor_view)..w_star)
                                    .next()
                                    .copied(),
                                Some(_) => None,
                            }
                        };
                        let Some(v) = next_v else {
                            if physical_wrapped {
                                break;
                            }
                            physical_wrapped = true;
                            cursor = SummaryCursor::AboveWStar(None, 0);
                            continue;
                        };
                        #[cfg(test)]
                        {
                            self.summary_scan_steps += 1;
                        }
                        let next_bound = v.get().checked_add(1).map(View::new);
                        if v.is_zero() || (include_cv_all && v == cv) || prev_cv == Some(v) {
                            cursor = match next_bound {
                                Some(nb) if nb < w_star => SummaryCursor::BelowWStar(Some(nb), 0),
                                _ => {
                                    if physical_wrapped {
                                        break;
                                    }
                                    physical_wrapped = true;
                                    SummaryCursor::AboveWStar(None, 0)
                                }
                            };
                            continue;
                        }
                        view_buf.clear();
                        self.view_value_stmts(v, skip_recent, tick_seq, &mut view_buf);
                        if sub_idx < view_buf.len() {
                            let pos = (2u8, v.get(), sub_idx);
                            let before = SummaryCursor::BelowWStar(Some(v), sub_idx);
                            let after = if sub_idx + 1 < view_buf.len() {
                                SummaryCursor::BelowWStar(Some(v), sub_idx + 1)
                            } else {
                                match next_bound {
                                    Some(nb) if nb < w_star => {
                                        SummaryCursor::BelowWStar(Some(nb), 0)
                                    }
                                    _ => SummaryCursor::AboveWStar(None, 0),
                                }
                            };
                            fetched = Some((view_buf.swap_remove(sub_idx), pos, before, after));
                            break;
                        }
                        cursor = match next_bound {
                            Some(nb) if nb < w_star => SummaryCursor::BelowWStar(Some(nb), 0),
                            _ => {
                                if physical_wrapped {
                                    break;
                                }
                                physical_wrapped = true;
                                SummaryCursor::AboveWStar(None, 0)
                            }
                        };
                    }
                }
            }
            let Some((stmt, pos, cursor_before, cursor_after)) = fetched else {
                break;
            };
            if let Some(fp) = first_pos {
                if pos == fp {
                    hit_first_pos = true;
                    break;
                }
            } else {
                first_pos = Some(pos);
            }

            // Enforce the per-tick rotating byte cap when Finalize carries a signature.
            let stmt_bytes = if rest_byte_budget.is_some() {
                stmt.encode_size()
            } else {
                0
            };
            if let Some(budget) = rest_byte_budget
                && rot_bytes.saturating_add(stmt_bytes) > budget
            {
                debug_assert!(!rot_stmts.is_empty());
                if batches_closed == 0 && batch0_end_cursor.is_none() {
                    batch0_end_cursor = Some(cursor_before);
                }
                if !pass_completed
                    && !rot_stmts.is_empty()
                    && prev_accepted.crossed(cursor_before, self.summary_pass_start)
                {
                    pass_completed = true;
                }
                cursor = cursor_before;
                break;
            }

            let stmt_bm_views = match &stmt {
                Statement::NullifiedBitmap(bm) => bm.bits().count_ones(),
                _ => 0,
            };
            let fits_len = cur_len < MAX_BATCH_SIZE;
            let fits_bm = stmt_bm_views == 0
                || cur_len == 0
                || cur_bm_views.saturating_add(stmt_bm_views) <= MAX_NULLIFIED_BITMAP_VIEWS as u64;
            if !fits_len || !fits_bm {
                if batches_closed == 0 && batch0_end_cursor.is_none() {
                    // Snapshot batch 0's end for the half-quota pass shift.
                    batch0_end_cursor = Some(if b0_rot_len > 0 {
                        cursor_before
                    } else {
                        cursor_after
                    });
                }
                if cur_len > 0 {
                    batches_closed += 1;
                    cur_len = 0;
                    cur_bm_views = 0;
                }
                if batches_closed >= MAX_SUMMARY_BATCHES_PER_TICK {
                    // Empty space between prev_accepted and cursor_before may cross pass_start.
                    if !pass_completed
                        && !rot_stmts.is_empty()
                        && prev_accepted.crossed(cursor_before, self.summary_pass_start)
                    {
                        pass_completed = true;
                    }
                    // Leave cursor at the rejected item so the next tick starts on it.
                    cursor = cursor_before;
                    break;
                }
            }
            if batches_closed == 0 {
                b0_rot_len += 1;
            }
            cur_len += 1;
            cur_bm_views = cur_bm_views.saturating_add(stmt_bm_views);
            rot_bytes = rot_bytes.saturating_add(stmt_bytes);
            rot_stmts.push(stmt);

            // Detect full-cycle completion against summary_pass_start only on accepted items.
            if pass_completed {
                extra_after_pass += 1;
                if let Some(next_start) = self.summary_next_pass_start
                    && prev_accepted.crossed(cursor_after, next_start)
                {
                    covered_next_start = true;
                }
            } else if prev_accepted.crossed(cursor_after, self.summary_pass_start) {
                pass_completed = true;
                if prev_accepted.crossed(cursor_before, self.summary_pass_start) {
                    extra_after_pass += 1;
                }
                if let Some(next_start) = self.summary_next_pass_start
                    && self.summary_pass_start.crossed(cursor_after, next_start)
                {
                    covered_next_start = true;
                }
            }
            prev_accepted = cursor_after;
            cursor = cursor_after;
        }

        // Apply within-tick rotation to non-bitmap rotating items when active, keeping every
        // NullifiedBitmap at its original slot so batch counts and bitmap budgets stay exact.
        if self.summary_pass_shift > 0 && rot_stmts.len() > 1 {
            let non_bm_indices: Vec<usize> = rot_stmts
                .iter()
                .enumerate()
                .filter_map(|(i, s)| (!matches!(s, Statement::NullifiedBitmap(_))).then_some(i))
                .collect();
            if non_bm_indices.len() > 1 {
                let shift = self.summary_pass_shift % non_bm_indices.len();
                if shift > 0 {
                    let mut slots: Vec<Option<Statement<D, F::Signature>>> =
                        rot_stmts.into_iter().map(Some).collect();
                    let mut vals: Vec<Statement<D, F::Signature>> = non_bm_indices
                        .iter()
                        .map(|&i| slots[i].take().expect("slot populated"))
                        .collect();
                    vals.rotate_left(shift);
                    for (i, stmt) in non_bm_indices.into_iter().zip(vals) {
                        slots[i] = Some(stmt);
                    }
                    rot_stmts = slots
                        .into_iter()
                        .map(|s| s.expect("slot restored"))
                        .collect();
                }
            }
        }

        let rot_len = rot_stmts.len();
        let mut batches: Vec<Vec<Statement<D, F::Signature>>> =
            Vec::with_capacity(MAX_SUMMARY_BATCHES_PER_TICK);
        let mut cur_batch: Vec<Statement<D, F::Signature>> = Vec::new();
        let mut pack_bm_views = 0u64;
        for stmt in fixed_priority
            .into_iter()
            .chain(fixed_overflow)
            .chain(rot_stmts)
        {
            let stmt_bm_views = match &stmt {
                Statement::NullifiedBitmap(bm) => bm.bits().count_ones(),
                _ => 0,
            };
            let fits_len = cur_batch.len() < MAX_BATCH_SIZE;
            let fits_bm = stmt_bm_views == 0
                || cur_batch.is_empty()
                || pack_bm_views.saturating_add(stmt_bm_views) <= MAX_NULLIFIED_BITMAP_VIEWS as u64;
            if !fits_len || !fits_bm {
                if !cur_batch.is_empty() {
                    batches.push(std::mem::take(&mut cur_batch));
                    pack_bm_views = 0;
                }
                if batches.len() >= MAX_SUMMARY_BATCHES_PER_TICK {
                    break;
                }
            }
            pack_bm_views = pack_bm_views.saturating_add(stmt_bm_views);
            cur_batch.push(stmt);
        }
        if !cur_batch.is_empty() && batches.len() < MAX_SUMMARY_BATCHES_PER_TICK {
            batches.push(cur_batch);
        }

        if rot_len == 0 || batch0_end_cursor.is_none() {
            // All rotating statements fit inside batch 0 (or rest is empty).
            self.summary_cursor = SummaryCursor::AboveWStar(None, 0);
            self.summary_pass_start = SummaryCursor::AboveWStar(None, 0);
            self.summary_next_pass_start = None;
            self.summary_pass_b0_len = 0;
            self.summary_pass_shift = 0;
        } else {
            if self.summary_next_pass_start.is_none() {
                self.summary_next_pass_start = batch0_end_cursor;
                self.summary_pass_b0_len = b0_rot_len.max(1);
            }
            if hit_first_pos {
                // Entire rotating rest fit in one tick: shift pass start by batch 0's tail.
                let next_start = self
                    .summary_next_pass_start
                    .take()
                    .unwrap_or(SummaryCursor::AboveWStar(None, 0));
                self.summary_pass_start = next_start;
                self.summary_cursor = next_start;
                self.summary_pass_b0_len = 0;
                self.summary_pass_shift = 0;
            } else if pass_completed {
                let next_start = self
                    .summary_next_pass_start
                    .take()
                    .unwrap_or(SummaryCursor::AboveWStar(None, 0));
                let b0_needed = self.summary_pass_b0_len.max(1);
                if covered_next_start && extra_after_pass >= b0_needed {
                    // Wrap tick already covered [pass_start, next_start), so rewinding to
                    // next_start skips nothing while advancing batch 0 by its tail.
                    self.summary_pass_start = next_start;
                    self.summary_cursor = next_start;
                    self.summary_pass_shift = 0;
                } else {
                    // Wrap tick stopped before next_start. Keep cursor where it left off so
                    // nothing is skipped, and shift non-bitmap items inside each tick of the
                    // next pass so batch 0 still covers every item.
                    let step = b0_needed.saturating_sub(extra_after_pass).max(1);
                    self.summary_pass_start = cursor;
                    self.summary_cursor = cursor;
                    self.summary_pass_shift = (self.summary_pass_shift + step) % rot_len;
                }
                self.summary_pass_b0_len = 0;
            } else {
                // Mid-pass: advance by all emitted batches so full-quota receivers rotate at full speed.
                self.summary_cursor = cursor;
            }
        }

        batches
            .into_iter()
            .map(|chunk| Batch::new(chunk).expect("chunk is non-empty"))
            .collect()
    }

    /// Periodic summary tick (`t_s`): broadcasts up to `B` summary batches, omitting own votes
    /// cast since the previous tick, and under signed-finalize broadcasts `Have(w)` while
    /// snapshotting `held := w` and clearing `answered`.
    pub fn summary_tick(&mut self) -> Vec<Output<P, D, F>> {
        if !self.started {
            return Vec::new();
        }
        let batches = self.build_summary_inner(true);
        self.advance_tick_seq();
        let mut outputs: Vec<Output<P, D, F>> =
            batches.into_iter().map(Output::BroadcastBatch).collect();
        if F::TRANSFER.finalizations() && self.scheme.me().is_some() {
            let w = self.kept_view();
            self.held = w;
            self.answered.clear();
            outputs.push(Output::BroadcastHave(Round::new(self.epoch, w)));
        }
        outputs
    }

    /// Dispatches a decoded wire [`Message`] received from `sender`.
    pub fn message(
        &mut self,
        sender: Participant,
        message: Message<P, D, F>,
    ) -> Vec<Output<P, D, F>> {
        match message {
            Message::Batch(batch) => self.batch(sender, batch),
            Message::Have(round) => self.have(sender, round),
            Message::Finalization(fin) => self.finalization(sender, fin),
        }
    }

    /// Processes a peer's periodic `Have(round)` certificate advertisement.
    pub fn have(&mut self, sender: Participant, round: Round) -> Vec<Output<P, D, F>> {
        if !self.started || !F::TRANSFER.finalizations() {
            return Vec::new();
        }
        if self.scheme.me().is_none() {
            return Vec::new();
        }
        if self.scheme.participants().key(sender).is_none() {
            return vec![Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            }];
        }
        if self.participant_index() == Some(sender) {
            return Vec::new();
        }
        if round.epoch() != self.epoch {
            return Vec::new();
        }
        if round.view() >= self.held {
            return Vec::new();
        }
        if !self.answered.insert(sender) {
            return Vec::new();
        }
        let Some((candidate, cert)) = &self.kept else {
            debug_assert!(false, "held > 0 requires kept certificate");
            return Vec::new();
        };
        vec![Output::Send {
            to: sender,
            message: Message::Finalization(Finalization {
                proposal: candidate.proposal(),
                certificate: cert.clone(),
            }),
        }]
    }

    /// Processes a peer-supplied transferable [`Finalization`] certificate.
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
        if self.participant_index() == Some(sender) {
            return Vec::new();
        }

        // Wrong epoch drops silently before structural validation.
        let proposal = &finalization.proposal;
        if proposal.epoch() != self.epoch {
            return Vec::new();
        }

        // Structural rejects block the sender without verification.
        let view = proposal.view();
        let Certificate::Finalization {
            parent_id,
            certificate: inner,
        } = &finalization.certificate
        else {
            return vec![Output::Block {
                sender,
                reason: BlockReason::InvalidCertificate,
            }];
        };
        if view.is_zero() || view.get() == u64::MAX || proposal.parent >= view {
            return vec![Output::Block {
                sender,
                reason: BlockReason::InvalidCertificate,
            }];
        }

        // At or below kept watermark w drops unverified.
        if view <= self.kept_view() {
            return Vec::new();
        }

        // Conflicting candidate at the floor view drops unverified.
        let candidate = Candidate::new(
            proposal.round,
            proposal.parent,
            *parent_id,
            proposal.payload,
        );
        let id = candidate.id();
        let floor_view = self.highest_finalized.view();
        if view == floor_view && id != self.highest_finalized.id() {
            return Vec::new();
        }

        // Verify cryptographically through the fallible handover entry point.
        if !self
            .scheme
            .finalizer()
            .verify_handover_certificate(&id, inner)
        {
            return vec![Output::Block {
                sender,
                reason: BlockReason::InvalidCertificate,
            }];
        }

        let mut outputs = Vec::new();
        self.install_verified_certificate(candidate, finalization.certificate, &mut outputs);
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
        if self
            .views
            .get(&view)
            .is_some_and(|vs| vs.own.finalize.is_some())
        {
            return outputs;
        }

        // If the captured parent is no longer eligible for R1 (the floor moved past it or to a
        // different candidate in the same view, or the private-parent rule excluded it), spend
        // this proposal opportunity as a failed build without calling propose a second time.
        let floor_view = self.highest_finalized.view();
        let parent_valid = if parent.view() < floor_view {
            false
        } else if parent.view() == floor_view {
            parent.id() == self.highest_finalized.id()
        } else {
            self.views
                .get(&parent.view())
                .is_some_and(|vs| vs.is_r1_parent_eligible(&parent.id()))
        };
        if !parent_valid {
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
        let floor_view = self.highest_finalized.view();
        if view < floor_view || view.get() == u64::MAX {
            return outputs;
        }
        if view == floor_view {
            if view.is_zero() || payload != self.highest_finalized.payload {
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
                self.try_cast_floor_finalize(&mut outputs);
            } else {
                self.refresh_own_value_view(view);
            }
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
            for cs in vs.candidates.values_mut() {
                if cs.candidate.payload == payload
                    && cs.is_notarized
                    && !cs.certification_reported
                    && let Some(signers) = cs.notarized_signers.clone()
                {
                    cs.certification_reported = true;
                    outputs.push(Output::Report(Activity::Certification(Notarization {
                        proposal: cs.candidate.proposal(),
                        certificate: signers.into_certificate(),
                    })));
                }
            }
            self.refresh_parent_views(view);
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
            TimeoutReason::Advance => true,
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
        stmt: Statement<D, F::Signature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        if self.scheme.participants().key(sender).is_none() {
            outputs.push(Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            });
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
        let keep_start = above_cv.len().saturating_sub(self.future_view_budget());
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
    /// Tracks the highest walked candidate meeting finality (`|F| >= W` or `|FV| >= Q`) in
    /// `best` and queues any walked view in `dirty_views` where adding `sender` to `N` made
    /// `|N| >= W` while own `Notarized` is owed or made `|N| >= Q` while `notarized` is unset.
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
                if cs.statement_supporters.len() >= self.weak_quorum
                    || (CandidateState::<D, F>::statements_count_in_fv()
                        && cs.fv_count() >= self.quorum)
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
                if entry.supporters.len() >= self.weak_quorum {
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
        let (cand, stmt_supporters, fv_senders) = match (
            self.views.get(&view).and_then(|vs| vs.candidates.get(&id)),
            self.finalized_stmt_index.get(&(view, id)),
        ) {
            (Some(cs), entry) => {
                if let Some(entry) = entry {
                    debug_assert_eq!(cs.statement_supporters, entry.supporters);
                }
                (
                    cs.candidate.clone(),
                    cs.statement_supporters.clone(),
                    cs.fv_senders(),
                )
            }
            (None, Some(entry)) => (
                entry.candidate.clone(),
                entry.supporters.clone(),
                if CandidateState::<D, F>::statements_count_in_fv() {
                    entry.supporters.clone()
                } else {
                    BTreeSet::new()
                },
            ),
            (None, None) => return false,
        };
        let count_statements_in_fv = CandidateState::<D, F>::statements_count_in_fv();
        let adopt_by_fv = count_statements_in_fv && fv_senders.len() >= self.quorum;
        if stmt_supporters.len() >= self.weak_quorum || adopt_by_fv {
            let receipt = if count_statements_in_fv {
                fv_senders
            } else {
                stmt_supporters
            };
            self.adopt_statement_finality(cand, receipt, outputs);
            return true;
        }
        false
    }

    /// R8 via statement propagation: adopts `|F(c)| >= W` (both variants) or `|FV(c)| >= Q`
    /// (pure variant only), writing `Record::Finalized` with a local receipt directly (without
    /// latching `Record::Notarized`), reporting in pure mode only, pruning, and checking floor R7.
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
            cs.finalized_signers = Some(signers.clone());
        }
        outputs.push(Output::Record(Record::Finalized {
            candidate: candidate.clone(),
            signers: signers.clone(),
        }));
        if !F::TRANSFER.finalizations() {
            outputs.push(Output::Report(Activity::Finalization(Finalization {
                proposal: candidate.proposal(),
                certificate: signers,
            })));
        }
        self.highest_finalized = candidate;
        self.floor_has_cert = false;
        self.prune_below(view);
        outputs.push(Output::Pruned(view));
        self.try_cast_floor_finalize(outputs);
    }

    fn process_vote(
        &mut self,
        sender: Participant,
        vote: Vote<D, F::Signature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let view = vote.view();
        if view.get() == u64::MAX {
            return;
        }
        // Drop incoming peer votes strictly below highest_finalized (and view 0). At the floor
        // view itself, count Notarized and Finalize votes for the floor candidate so R4 casts own
        // Notarized(c) on W and, under Signed without a floor certificate, Q valid Finalize votes
        // upgrade the floor to a certificate.
        if view <= self.highest_finalized.view() {
            if !view.is_zero()
                && view == self.highest_finalized.view()
                && matches!(vote, Vote::Notarized(_) | Vote::Finalize(_, _))
            {
                self.process_floor_vote(sender, vote, outputs);
            }
            return;
        }

        // Below cv: count only N(c), Nullified, Finalize, and Finalized.
        // Drop Notarize, Echo, and Nullify.
        if view < self.cv {
            match &vote {
                Vote::Notarize(_) | Vote::Echo(_) | Vote::Nullify(_) => return,
                Vote::Notarized(_) | Vote::Nullified(_) | Vote::Finalize(_, _) => {}
            }
        }

        // Above cv, check per-sender future-view budget K without mutating state yet so an
        // invalid Finalize signature never evicts an existing view or has any side effect.
        // When Finalize carries a signature, it never evicts an existing future-view slot.
        let is_peer_future = view > self.cv && Some(sender) != self.me;
        let allow_future_evict =
            !matches!(vote, Vote::Finalize(_, _)) || <F::Signature as FixedSize>::SIZE == 0;
        if is_peer_future && !self.can_admit_future_view(sender, view, allow_future_evict) {
            return;
        }

        // For Finalize, skip verification on duplicates and verify before any state mutation, eviction, counting, or equivocation verdict.
        if let Vote::Finalize(c, sig) = &vote {
            let id = c.id();
            if self
                .views
                .get(&view)
                .and_then(|vs| vs.senders.get(&sender))
                .and_then(|sv| sv.finalize)
                == Some(id)
            {
                return;
            }
            if !self.scheme.finalizer().verify(sender, &id, sig) {
                outputs.push(Output::Block {
                    sender,
                    reason: BlockReason::InvalidSignature,
                });
                return;
            }
        }

        if is_peer_future {
            let admitted = self.admit_future_view(sender, view, allow_future_evict);
            debug_assert!(admitted);
        }

        let new_cand_id = vote.candidate().map(Candidate::id);
        let (inserted, new_tuple) = self.insert_peer_vote(sender, vote, outputs);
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

    /// Counts a peer's `Notarized` or `Finalize` vote for the current floor candidate.
    ///
    /// Preserves per-sender bounds and verifies `Finalize` signatures before updating vote sets.
    /// Fires R4 once `|N(c)| >= W` when own `Notarized(c)` has not been cast, and under `Signed`
    /// without a floor certificate assembles, journals, and reports the certificate once `Q` valid
    /// `Finalize` votes exist.
    fn process_floor_vote(
        &mut self,
        sender: Participant,
        vote: Vote<D, F::Signature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let view = vote.view();
        let (c, sig_opt) = match vote {
            Vote::Notarized(c) => (c, None),
            Vote::Finalize(c, sig) => (c, Some(sig)),
            _ => return,
        };
        if c != self.highest_finalized {
            return;
        }
        let id = c.id();
        let need_r4 = self.me.is_some()
            && !self
                .views
                .get(&view)
                .is_some_and(|vs| vs.own.notarized.contains_key(&id));
        let need_floor_cert = F::TRANSFER.finalizations() && !self.floor_has_cert;
        if !need_r4 && !(sig_opt.is_some() && need_floor_cert) {
            return;
        }

        if let Some(sig) = sig_opt {
            if self
                .views
                .get(&view)
                .and_then(|vs| vs.senders.get(&sender))
                .and_then(|sv| sv.finalize)
                == Some(id)
            {
                return;
            }
            if !self.scheme.finalizer().verify(sender, &id, &sig) {
                outputs.push(Output::Block {
                    sender,
                    reason: BlockReason::InvalidSignature,
                });
                return;
            }
            let vs = self.views.entry(view).or_default();
            let sv = vs.senders.entry(sender).or_default();
            if let Some(prev) = sv.finalize {
                if prev == id {
                    return;
                }
                outputs.push(Output::Block {
                    sender,
                    reason: BlockReason::ConflictingFinalize,
                });
                return;
            }
            if sv.nullify {
                outputs.push(Output::Block {
                    sender,
                    reason: BlockReason::NullifyFinalize,
                });
                return;
            }
            sv.finalize = Some(id);
            let cs = vs.candidates.entry(id).or_insert_with(|| {
                let mut cs = CandidateState::new(c.clone());
                cs.is_finalized = true;
                cs
            });
            cs.finalize.entry(sender).or_insert(sig);
        } else {
            let vs = self.views.entry(view).or_default();
            let sv = vs.senders.entry(sender).or_default();
            if sv.notarized.contains(&id) || sv.notarized.len() >= MAX_NOTARIZED_PER_SENDER {
                return;
            }
            sv.notarized.insert(id);
            let cs = vs.candidates.entry(id).or_insert_with(|| {
                let mut cs = CandidateState::new(c.clone());
                cs.is_finalized = true;
                cs
            });
            cs.notarized_votes.insert(sender);
        }

        if need_r4
            && self
                .views
                .get(&view)
                .and_then(|vs| vs.candidates.get(&id))
                .is_some_and(|cs| cs.n_count() >= self.weak_quorum)
        {
            self.cast_own_vote(Vote::Notarized(c), outputs);
        }

        if need_floor_cert {
            self.try_upgrade_floor_cert(outputs);
        }
    }

    /// Assembles, journals, and reports a transferable finalization certificate for the current
    /// statement-derived floor once `Q` verified `Finalize` votes are held.
    fn try_upgrade_floor_cert(&mut self, outputs: &mut Vec<Output<P, D, F>>) {
        if !F::TRANSFER.finalizations() || self.floor_has_cert {
            return;
        }
        let view = self.highest_finalized.view();
        if view.is_zero() {
            return;
        }
        let id = self.highest_finalized.id();
        let parent_id = self.highest_finalized.parent_id;
        let cert = self
            .views
            .get(&view)
            .and_then(|vs| vs.candidates.get(&id))
            .filter(|cs| cs.finalize.len() >= self.quorum)
            .map(|cs| {
                let inner = self
                    .scheme
                    .finalizer()
                    .assemble(cs.finalize.iter().map(|(&p, s)| (p, s.clone())))
                    .expect("quorum of verified Finalize signatures must assemble");
                Certificate::finalization(parent_id, inner)
            });
        if let Some(cert) = cert {
            let floor = self.highest_finalized.clone();
            self.install_equal_floor_cert(floor, cert, outputs);
        }
    }

    /// Upgrades the current statement-derived floor with a verified transferable certificate
    /// without advancing or pruning the floor.
    fn install_equal_floor_cert(
        &mut self,
        floor: Candidate<D>,
        cert: Certificate<F::Certificate>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        let view = floor.view();
        let id = floor.id();
        let vs = self.views.entry(view).or_default();
        let cs = vs
            .candidates
            .entry(id)
            .or_insert_with(|| CandidateState::new(floor.clone()));
        cs.is_finalized = true;
        cs.finalized_signers = Some(cert.clone());
        self.floor_has_cert = true;
        self.raise_kept(&floor, &cert);
        outputs.push(Output::Record(Record::Finalized {
            candidate: floor.clone(),
            signers: cert.clone(),
        }));
        outputs.push(Output::Report(Activity::Finalization(Finalization {
            proposal: floor.proposal(),
            certificate: cert,
        })));
    }

    /// Installs a verified peer-supplied finalization certificate.
    ///
    /// Raises `kept` and applies the floor-relative transition:
    /// - strictly above floor: journals, reports, advances floor, prunes below, checks floor R7,
    ///   settles view exits, and re-runs current-view R1/R2 while preserving any existing locks,
    ///   own votes, and pending certification in that view.
    /// - equal to floor candidate: upgrades the floor with its certificate without moving it.
    /// - strictly below floor: reports only without journaling or changing vote state.
    fn install_verified_certificate(
        &mut self,
        candidate: Candidate<D>,
        cert: Certificate<F::Certificate>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) {
        debug_assert!(cert.is_finalization());
        let view = candidate.view();
        let floor_view = self.highest_finalized.view();
        self.raise_kept(&candidate, &cert);

        if view > floor_view {
            let id = candidate.id();
            let vs = self.views.entry(view).or_default();
            let cs = vs
                .candidates
                .entry(id)
                .or_insert_with(|| CandidateState::new(candidate.clone()));
            cs.is_finalized = true;
            cs.finalized_signers = Some(cert.clone());
            outputs.push(Output::Record(Record::Finalized {
                candidate: candidate.clone(),
                signers: cert.clone(),
            }));
            outputs.push(Output::Report(Activity::Finalization(Finalization {
                proposal: candidate.proposal(),
                certificate: cert,
            })));
            self.highest_finalized = candidate;
            self.floor_has_cert = true;
            self.prune_below(view);
            outputs.push(Output::Pruned(view));
            self.try_cast_floor_finalize(outputs);
            let _ = self.advance_views_and_settle(outputs);
            self.evaluate_current_view(outputs);
        } else if view == floor_view {
            debug_assert_eq!(candidate.id(), self.highest_finalized.id());
            debug_assert!(!self.floor_has_cert);
            self.install_equal_floor_cert(candidate, cert, outputs);
        } else {
            outputs.push(Output::Report(Activity::Finalization(Finalization {
                proposal: candidate.proposal(),
                certificate: cert,
            })));
        }
    }

    /// Casts own `Finalize` for the current floor candidate when certified and R7 guards hold.
    ///
    /// Keeps R7 alive at the floor view when peer finality arrives before the local `certify`
    /// answer, or when certification already succeeded before the floor moved to that candidate.
    /// Under `Signed`, also checks whether the new own `Finalize` completes a floor certificate
    /// upgrade.
    fn try_cast_floor_finalize(&mut self, outputs: &mut Vec<Output<P, D, F>>) {
        if self.me.is_none() {
            return;
        }
        let view = self.highest_finalized.view();
        if view.is_zero() {
            return;
        }
        let id = self.highest_finalized.id();
        let can_finalize = self.views.get(&view).is_some_and(|vs| {
            vs.certified(&self.highest_finalized.payload)
                && vs.own.finalize.is_none()
                && vs.own.nullify.is_none()
                && vs.own.nullified.is_none()
                && vs
                    .own
                    .notarize
                    .as_ref()
                    .is_none_or(|(nid, _, _)| *nid == id)
                && vs.own.echo.keys().all(|eid| *eid == id)
                && vs.own.notarized.keys().all(|nid| *nid == id)
        });
        if !can_finalize {
            return;
        }
        let need_notarized = !self
            .views
            .get(&view)
            .is_some_and(|vs| vs.own.notarized.contains_key(&id));
        let floor = self.highest_finalized.clone();
        if need_notarized {
            self.cast_own_vote(Vote::Notarized(floor.clone()), outputs);
        }
        let sig = self
            .scheme
            .finalizer()
            .sign(&id)
            .expect("signer scheme must sign own Finalize vote");
        self.cast_own_vote(Vote::Finalize(floor, sig), outputs);
        self.try_upgrade_floor_cert(outputs);
    }

    /// Read-only check for whether `view > self.cv` fits `sender`'s future-view budget `K`.
    fn can_admit_future_view(&self, sender: Participant, view: View, allow_evict: bool) -> bool {
        let Some(entry) = self.future_views.get(&sender) else {
            return true;
        };
        if entry.contains(&view) || entry.len() < self.future_view_budget() {
            return true;
        }
        if !allow_evict {
            return false;
        }
        let min_view = *entry.first().expect("budget is non-empty");
        view >= min_view
    }

    /// Admits `view > self.cv` into `sender`'s bounded future-view budget `K`.
    fn admit_future_view(&mut self, sender: Participant, view: View, allow_evict: bool) -> bool {
        let budget = self.future_view_budget();
        let entry = self.future_views.entry(sender).or_default();
        if entry.contains(&view) {
            return true;
        }
        if entry.len() < budget {
            entry.insert(view);
            return true;
        }
        if !allow_evict {
            return false;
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
    /// Journal-backed `Notarize` reservations restored from `Record::Echo` or `Record::Fast`
    /// (along with their `cs.notarize` membership and derived `leader_proposal`) are preserved.
    fn evict_sender_from_future_view(&mut self, sender: Participant, view: View) {
        let leader = self.leader(view);
        let mut remove_view = false;
        let mut removed = Vec::new();
        if let Some(vs) = self.views.get_mut(&view) {
            let durable_notarize = if let Some(sv) = vs.senders.get_mut(&sender) {
                if sv.notarize_durable {
                    sv.finalize = None;
                    sv.nullify = false;
                    sv.nullified = false;
                    sv.echo.clear();
                    sv.notarized.clear();
                    sv.notarize
                } else {
                    vs.senders.remove(&sender);
                    None
                }
            } else {
                None
            };
            vs.nullify.remove(&sender);
            vs.nullified_votes.remove(&sender);
            if sender == leader
                && durable_notarize.is_none_or(|did| {
                    vs.leader_proposal
                        .as_ref()
                        .is_none_or(|(lid, _)| *lid != did)
                })
            {
                vs.leader_proposal = None;
                vs.leader_static_failed = false;
            }
            vs.candidates.retain(|&id, cs| {
                cs.remove_sender_volatile(sender, durable_notarize == Some(id));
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
    /// Returns `(inserted, new_candidate_tuple)`. Excess `Echo` (> 3) and `Notarized` (> 8)
    /// candidates per sender per view are dropped silently without blocking.
    fn insert_peer_vote(
        &mut self,
        sender: Participant,
        vote: Vote<D, F::Signature>,
        outputs: &mut Vec<Output<P, D, F>>,
    ) -> (bool, bool) {
        let view = vote.view();
        let leader = self.leader(view);
        let vs = self.views.entry(view).or_default();

        match vote {
            Vote::Notarize(c) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if let Some(prev) = sv.notarize {
                    if prev == id {
                        return (false, false);
                    }
                    outputs.push(Output::Block {
                        sender,
                        reason: BlockReason::ConflictingNotarize,
                    });
                    return (false, false);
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
                (true, new_tuple)
            }
            Vote::Echo(c) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if sv.echo.contains(&id) || sv.echo.len() >= MAX_ECHO_PER_SENDER {
                    return (false, false);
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
                (true, new_tuple)
            }
            Vote::Notarized(c) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if sv.notarized.contains(&id) || sv.notarized.len() >= MAX_NOTARIZED_PER_SENDER {
                    return (false, false);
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
                (true, new_tuple)
            }
            Vote::Nullify(_) => {
                let sv = vs.senders.entry(sender).or_default();
                if sv.nullify {
                    return (false, false);
                }
                if sv.finalize.is_some() {
                    outputs.push(Output::Block {
                        sender,
                        reason: BlockReason::NullifyFinalize,
                    });
                    return (false, false);
                }
                sv.nullify = true;
                vs.nullify.insert(sender);
                (true, false)
            }
            Vote::Nullified(_) => {
                let sv = vs.senders.entry(sender).or_default();
                if sv.nullified {
                    return (false, false);
                }
                sv.nullified = true;
                vs.nullified_votes.insert(sender);
                (true, false)
            }
            Vote::Finalize(c, sig) => {
                let id = c.id();
                let sv = vs.senders.entry(sender).or_default();
                if let Some(prev) = sv.finalize {
                    if prev == id {
                        return (false, false);
                    }
                    outputs.push(Output::Block {
                        sender,
                        reason: BlockReason::ConflictingFinalize,
                    });
                    return (false, false);
                }
                if sv.nullify {
                    outputs.push(Output::Block {
                        sender,
                        reason: BlockReason::NullifyFinalize,
                    });
                    return (false, false);
                }
                sv.finalize = Some(id);
                let new_tuple = !vs.candidates.contains_key(&id);
                vs.candidates
                    .entry(id)
                    .or_insert_with(|| CandidateState::new(c.clone()))
                    .finalize
                    .entry(sender)
                    .or_insert(sig);
                if new_tuple {
                    self.register_held_child(&c);
                }
                (true, new_tuple)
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
        vote: Vote<D, F::Signature>,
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
        let is_value = matches!(vote, Vote::Notarized(_) | Vote::Finalize(_, _));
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
                    .insert(me, sig);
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

    /// R5 NULLIFY: runs only for a local timeout trigger in `view == self.cv`.
    fn trigger_timeout_nullify(&mut self, view: View, outputs: &mut Vec<Output<P, D, F>>) {
        if view != self.cv || self.me.is_none() {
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
            let mut new_echoes: Vec<(Candidate<D>, Certificate<Never>)> = Vec::new();
            let mut new_votes: Vec<Vote<D, F::Signature>> = Vec::new();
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
                            let triggers =
                                Certificate::new(self.n as u32, cs.notarize.iter().copied())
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

            // FAST [current view only]: latch fast(c) once Q1(c) holds, after R3/R4 fixpoint
            // and before R7.
            if is_cv {
                let newly_fast: Vec<(Id, Candidate<D>, Certificate<Never>)> = {
                    let vs = self.views.get(&view).expect("view exists");
                    vs.candidates
                        .iter()
                        .filter_map(|(&id, cs)| {
                            if !cs.is_fast && cs.q1(self.quorum) {
                                let signers = self
                                    .scheme
                                    .receipt_never(cs.notarize.iter().copied())
                                    .expect("quorum of distinct in-range senders");
                                Some((id, cs.candidate.clone(), signers))
                            } else {
                                None
                            }
                        })
                        .collect()
                };
                if !newly_fast.is_empty() {
                    let mut any_certified = false;
                    {
                        let vs = self.views.get_mut(&view).expect("view exists");
                        for (id, candidate, signers) in newly_fast {
                            let cs = vs.candidates.get_mut(&id).expect("candidate exists");
                            cs.is_fast = true;
                            if vs.certified(&candidate.payload) {
                                any_certified = true;
                            }
                            outputs.push(Output::Record(Record::Fast { candidate, signers }));
                        }
                    }
                    if any_certified {
                        self.refresh_parent_views(view);
                    }
                    continue;
                }
            }

            // R7 FINALIZE [any tracked view at or below cv].
            // Trigger: strong(c) AND certified(c), with my_notarize in {none, c}.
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
                    let id = c.id();
                    let sig = self
                        .scheme
                        .finalizer()
                        .sign(&id)
                        .expect("signer scheme must sign Finalize candidate id");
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
                let report_cert = signers.into_certificate();
                outputs.push(Output::Report(Activity::Notarization(Notarization {
                    proposal: candidate.proposal(),
                    certificate: report_cert.clone(),
                })));
                if is_cert {
                    if !cs.certification_reported {
                        cs.certification_reported = true;
                        outputs.push(Output::Report(Activity::Certification(Notarization {
                            proposal: candidate.proposal(),
                            certificate: report_cert,
                        })));
                    }
                    self.refresh_parent_views(view);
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
                self.refresh_parent_views(view);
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

            // R8 DECIDE (FV quorum): |FV(c)| >= Q (signed Finalize votes only under Signed).
            let newly_finalized: Option<(Id, Candidate<D>, Certificate<F::Certificate>)> = {
                let vs = self.views.get(&view).expect("view exists");
                vs.candidates.iter().find_map(|(&id, cs)| {
                    if !cs.is_finalized && cs.fv_count() >= self.quorum {
                        let cert = if F::TRANSFER.finalizations() {
                            let inner = self
                                .scheme
                                .finalizer()
                                .assemble(cs.finalize.iter().map(|(&p, sig)| (p, sig.clone())))
                                .expect("quorum of verified Finalize signatures must assemble");
                            Certificate::finalization(cs.candidate.parent_id, inner)
                        } else {
                            self.scheme
                                .receipt(cs.fv_senders())
                                .expect("quorum of distinct in-range senders")
                        };
                        Some((id, cs.candidate.clone(), cert))
                    } else {
                        None
                    }
                })
            };
            if let Some((id, candidate, signers)) = newly_finalized {
                let is_cert = signers.is_finalization();
                if is_cert {
                    self.raise_kept(&candidate, &signers);
                }
                let vs = self.views.get_mut(&view).expect("view exists");
                let cs = vs.candidates.get_mut(&id).expect("candidate exists");
                cs.is_finalized = true;
                cs.finalized_signers = Some(signers.clone());
                outputs.push(Output::Record(Record::Finalized {
                    candidate: candidate.clone(),
                    signers: signers.clone(),
                }));
                outputs.push(Output::Report(Activity::Finalization(Finalization {
                    proposal: candidate.proposal(),
                    certificate: signers,
                })));
                if view > self.highest_finalized.view() {
                    self.highest_finalized = candidate;
                    self.floor_has_cert = is_cert;
                    self.prune_below(view);
                    outputs.push(Output::Pruned(view));
                    self.try_cast_floor_finalize(outputs);
                }
                break;
            }

            // Step 3: CERTIFY once per (round, payload) when Q1, fast, or notarized first holds.
            let to_certify: Vec<D> = {
                let vs = self.views.get(&view).expect("view exists");
                vs.candidates
                    .values()
                    .filter_map(|cs| {
                        if (cs.q1(self.quorum) || cs.is_fast || cs.is_notarized)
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
            if vs.exit() {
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

        // Views <= cv are no longer future views, freeing per-sender future-view slots.
        for views in self.future_views.values_mut() {
            views.retain(|v| *v > new_cv);
        }

        // Run the fixpoint (including R7) for every view in [old_cv, new_cv) before compacting.
        let jumped: Vec<View> = self.views.range(old_cv..new_cv).map(|(&v, _)| v).collect();
        for view in jumped {
            self.evaluate_view_fixpoint(view, outputs);
        }

        // Compact views that are now strictly below cv.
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

    /// Evaluates R1 (if leader of `cv`) or R2 (if follower with a leader proposal in `cv`).
    fn evaluate_current_view(&mut self, outputs: &mut Vec<Output<P, D, F>>) {
        let Some(me) = self.me else {
            return;
        };
        let view = self.cv;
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
        if self
            .views
            .get(&view)
            .is_some_and(|vs| vs.own.finalize.is_some())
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
        let target_w = self
            .r1_eligible_parent_views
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
        // Once certification has been requested in this process or restored from a journaled
        // Certified record for this view, do not request verify for the view (returning before
        // static proposal checks, so an invalid proposal falls back to t_a). The node participates
        // through Echo, Notarized, and Finalize instead.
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
                .and_then(|vs| vs.parent_if_eligible(&cand.parent_id))
                .cloned()
        };
        let Some(parent) = parent else {
            return;
        };

        #[cfg(test)]
        {
            self.r2_nullified_scan_steps += 1;
        }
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

    /// Recomputes `total_parent_views` (summary anchor) and `r1_eligible_parent_views` for `view`.
    fn refresh_parent_views(&mut self, view: View) {
        if view <= self.highest_finalized.view() {
            self.total_parent_views.remove(&view);
            self.r1_eligible_parent_views.remove(&view);
            return;
        }
        let (has_total, has_r1) = self.views.get(&view).map_or((false, false), |vs| {
            (vs.has_total_parent(), vs.has_r1_eligible_parent())
        });
        if has_total {
            self.total_parent_views.insert(view);
        } else {
            self.total_parent_views.remove(&view);
        }
        if has_r1 {
            self.r1_eligible_parent_views.insert(view);
        } else {
            self.r1_eligible_parent_views.remove(&view);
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
        self.total_parent_views.retain(|v| *v > floor_view);
        self.r1_eligible_parent_views.retain(|v| *v > floor_view);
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
        let budget = self.future_view_budget();
        for views in self.future_views.values() {
            assert!(views.len() <= budget, "future_views exceeded budget");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex::{
        elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
        unsigned::scheme::{Signature, fixture},
    };
    use commonware_cryptography::{ed25519::PublicKey, sha256::Digest as Sha256Digest};
    use commonware_utils::test_rng;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    type TestState = State<PublicKey, Sha256Digest, RoundRobinElector<Scheme<PublicKey>>>;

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
                .timeout(View::new(1), TimeoutReason::Advance)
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
        let entered = out
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)))
            .expect("fast exit enters view 2 upon certification");
        let rec_cert = out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Certified { .. })))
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

        // Finality-driven view entry at a lagging peer still records Finalized before Entered.
        let f3_idx = (l_idx + 3) % 4;
        assert_eq!(states[f3_idx].current_view(), View::new(1));
        let _ = states[f3_idx].vote(leader1, finalize_vote.clone());
        let _ = states[f3_idx].vote(Participant::from_usize(f_idx), finalize_vote.clone());
        let fin_enter = states[f3_idx].vote(Participant::from_usize(f2_idx), finalize_vote);
        let f_rec = fin_enter
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Finalized { .. })))
            .unwrap();
        let f_rep = fin_enter
            .iter()
            .position(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            .unwrap();
        let f_pruned = fin_enter
            .iter()
            .position(|o| matches!(o, Output::Pruned(v) if *v == View::new(1)))
            .unwrap();
        let f_entered = fin_enter
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)))
            .unwrap();
        assert!(f_rec < f_rep && f_rec < f_pruned && f_rec < f_entered);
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
    fn test_floor_view_r4_notarized_and_restart() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(7, epoch); // Q = 5, W = 3
        let round5 = Round::new(epoch, View::new(5));
        let p = Candidate::new(round5, View::zero(), genesis.id(), digest(55));
        let mut journal = Vec::new();

        // Adopt floor p in view 5 from W = 3 Finalized statements with no own vote in view 5.
        for peer in [1u32, 2, 3] {
            let out = states[0].statement(Participant::new(peer), Statement::Finalized(p.clone()));
            for o in out {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }
        }
        assert_eq!(states[0].highest_finalized(), &p);
        assert_eq!(states[0].current_view(), View::new(6));
        assert!(states[0].own_votes(View::new(5)).is_empty());

        // Fewer than W = 3 distinct N(p) senders emit nothing (same sender's Notarized + Finalize
        // counts once).
        assert!(
            states[0]
                .vote(Participant::new(1), Vote::Notarized(p.clone()))
                .is_empty()
        );
        assert!(
            states[0]
                .vote(Participant::new(1), Vote::Finalize(p.clone(), Signature))
                .is_empty()
        );
        assert!(
            states[0]
                .vote(Participant::new(2), Vote::Finalize(p.clone(), Signature))
                .is_empty()
        );
        assert!(states[0].own_votes(View::new(5)).is_empty());

        // W-th distinct sender (peer 3) triggers R4: journal before broadcast, exactly once.
        let out_w = states[0].vote(Participant::new(3), Vote::Notarized(p.clone()));
        let expected_vote = Vote::Notarized(p.clone());
        assert!(
            record_precedes_broadcast(&out_w, &expected_vote),
            "floor R4 must journal Record::Vote(Notarized(p)) before Broadcast: {out_w:?}"
        );
        let bcast_count = out_w
            .iter()
            .filter(|o| matches!(o, Output::Broadcast(v) if *v == expected_vote))
            .count();
        assert_eq!(bcast_count, 1);
        assert!(
            !out_w.iter().any(|o| matches!(
                o,
                Output::Report(_)
                    | Output::Pruned(_)
                    | Output::Entered { .. }
                    | Output::Certify { .. }
            )),
            "floor R4 must not emit extra floor side effects: {out_w:?}"
        );
        for o in out_w {
            if let Output::Record(r) = o {
                journal.push(r);
            }
        }
        assert_eq!(
            states[0].own_votes(View::new(5)),
            vec![expected_vote.clone()]
        );
        states[0].assert_statement_finality_bounds();

        // Summaries restate own Notarized(p) for the floor view.
        let summary_now = states[0].build_summary();
        assert!(
            summary_now
                .iter()
                .flat_map(|b| b.statements())
                .any(|s| matches!(s, Statement::Notarized(c) if *c == p)),
            "build_summary must restate own Notarized(p) at floor"
        );
        // First tick skips recent live vote and advances tick_seq. Next tick restates it.
        let _ = states[0].summary_tick();
        let tick2 = states[0].summary_tick();
        assert!(
            tick2.iter().any(|o| matches!(
                o,
                Output::BroadcastBatch(b)
                    if b.statements()
                        .iter()
                        .any(|s| matches!(s, Statement::Notarized(c) if *c == p))
            )),
            "periodic summary_tick must restate own Notarized(p) at floor"
        );

        // Further peer votes for p at view 5 do not cast a second Notarized(p).
        assert!(
            states[0]
                .vote(Participant::new(4), Vote::Notarized(p.clone()))
                .is_empty()
        );
        assert!(
            states[0]
                .vote(Participant::new(5), Vote::Finalize(p.clone(), Signature))
                .is_empty()
        );

        // Restart replays the journaled own Notarized(p), restates it, and does not send a second one.
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for rec in journal {
            restarted.replay(rec).unwrap();
        }
        let _ = restarted.end_replay();
        assert_eq!(restarted.highest_finalized(), &p);
        assert_eq!(restarted.current_view(), View::new(6));
        assert_eq!(restarted.own_votes(View::new(5)), vec![expected_vote]);
        let restart_tick = restarted.summary_tick();
        assert!(
            restart_tick.iter().any(|o| matches!(
                o,
                Output::BroadcastBatch(b)
                    if b.statements()
                        .iter()
                        .any(|s| matches!(s, Statement::Notarized(c) if *c == p))
            )),
            "restarted node must restate replayed own Notarized(p) at floor"
        );
        for peer in [1u32, 2, 3, 4] {
            assert!(
                restarted
                    .vote(Participant::new(peer), Vote::Notarized(p.clone()))
                    .is_empty(),
                "restarted node must not emit a second Notarized(p)"
            );
            assert!(
                restarted
                    .vote(Participant::new(peer), Vote::Finalize(p.clone(), Signature))
                    .is_empty(),
                "restarted node must not emit a second Notarized(p) on Finalize"
            );
        }
        restarted.assert_statement_finality_bounds();
    }

    #[test]
    fn test_floor_view_r7_finalize_and_guards_and_restart() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(71));
        let c_other = Candidate::new(round1, View::zero(), genesis.id(), digest(72));

        // 1. Node 0 receives Q = 3 peer Finalize(c1) votes BEFORE its own certify answers.
        // Its floor moves to c1 (cv = 2) with no own Finalize(c1).
        let mut journal = Vec::new();
        for peer in [1u32, 2, 3] {
            for o in states[0].vote(
                Participant::new(peer),
                Vote::Finalize(c1.clone(), Signature),
            ) {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }
        }
        assert_eq!(states[0].highest_finalized(), &c1);
        assert_eq!(states[0].current_view(), View::new(2));
        assert!(
            !states[0]
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Finalize(_, _)))
        );

        // Wrong payload at the floor view or a view strictly below the floor emits nothing.
        assert!(
            states[0]
                .certified(round1, c_other.payload, true)
                .is_empty()
        );

        // When certified(c1, true) arrives, R7 at the floor view journals and broadcasts own
        // Finalize(c1) exactly once, and summaries restate it.
        let out_cert = states[0].certified(round1, c1.payload, true);
        let expected_fin = Vote::Finalize(c1.clone(), Signature);
        assert!(
            record_precedes_broadcast(&out_cert, &expected_fin),
            "floor R7 must journal Record::Vote(Finalize(c1)) before Broadcast: {out_cert:?}"
        );
        let fin_bcasts = out_cert
            .iter()
            .filter(|o| matches!(o, Output::Broadcast(v) if *v == expected_fin))
            .count();
        assert_eq!(fin_bcasts, 1);
        for o in out_cert {
            if let Output::Record(r) = o {
                journal.push(r);
            }
        }
        assert!(states[0].own_votes(View::new(1)).contains(&expected_fin));

        // Repeated certified(c1, true) does not emit a second Finalize(c1).
        assert!(states[0].certified(round1, c1.payload, true).is_empty());

        // Summaries restate own Finalize(c1) at the floor view.
        assert!(
            states[0]
                .build_summary()
                .iter()
                .flat_map(|b| b.statements())
                .any(|s| matches!(s, Statement::Finalize(c, _) if *c == c1)),
            "build_summary must restate own Finalize(c1) at the floor view"
        );
        let _ = states[0].summary_tick();
        let tick2 = states[0].summary_tick();
        assert!(
            tick2.iter().any(|o| matches!(
                o,
                Output::BroadcastBatch(b)
                    if b.statements()
                        .iter()
                        .any(|s| matches!(s, Statement::Finalize(c, _) if *c == c1))
            )),
            "periodic summary_tick must restate own Finalize(c1) at the floor view"
        );

        // Restart replays own Finalize(c1), restates it, and never sends a second one.
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        for rec in journal {
            restarted.replay(rec).unwrap();
        }
        let end_out = restarted.end_replay();
        assert!(
            !has_broadcast(&end_out, &expected_fin),
            "replay must not broadcast a second Finalize(c1)"
        );
        assert!(restarted.own_votes(View::new(1)).contains(&expected_fin));
        assert!(restarted.certified(round1, c1.payload, true).is_empty());

        // 2a. Statement-route floor adoption when already certified: node 0 already certified c1,
        // then adopts floor c1 from W Finalized statements. Adopting the floor must immediately
        // journal and broadcast own Finalize(c1).
        let (mut states_stmt, _) = make_started_cluster(4, epoch);
        let _ = states_stmt[0].certified(round1, c1.payload, true);
        assert!(
            !states_stmt[0]
                .own_votes(View::new(1))
                .contains(&expected_fin)
        );
        let _ = states_stmt[0].statement(Participant::new(1), Statement::Finalized(c1.clone()));
        let stmt_adopt_out =
            states_stmt[0].statement(Participant::new(2), Statement::Finalized(c1.clone()));
        assert_eq!(states_stmt[0].highest_finalized(), &c1);
        assert!(
            record_precedes_broadcast(&stmt_adopt_out, &expected_fin),
            "adopting already-certified statement floor must cast own Finalize(c1): {stmt_adopt_out:?}"
        );

        // 2b. Restart with restored Record::Finalized(c1) and Record::Certified(c1, true)
        // (crash cut before Record::Vote(Finalize)): end_replay casts own Finalize(c1) once
        // without emitting a spurious Certify request.
        let mut crash_cut = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis,
        );
        let fin_cert = Certificate::new(4, [1u32, 2, 3].into_iter().map(Participant::new)).unwrap();
        crash_cut
            .replay(Record::Finalized {
                candidate: c1.clone(),
                signers: fin_cert,
            })
            .unwrap();
        crash_cut
            .replay(Record::Certified {
                round: round1,
                payload: c1.payload,
                success: true,
            })
            .unwrap();
        let cut_out = crash_cut.end_replay();
        assert!(
            record_precedes_broadcast(&cut_out, &expected_fin),
            "end_replay with certified floor must cast own Finalize(c1): {cut_out:?}"
        );
        assert!(
            !cut_out.iter().any(|o| matches!(o, Output::Certify { .. })),
            "end_replay must not re-request Certify for certified floor: {cut_out:?}"
        );

        // 3. R7 guards at the floor view: any violated guard blocks own Finalize(c1).
        // (a) Own Nullify(1) cast before floor adoption.
        let (mut s_nullify, _) = make_started_cluster(4, epoch);
        let _ = s_nullify[0].timeout(View::new(1), TimeoutReason::Advance);
        for peer in [1u32, 2, 3] {
            let _ = s_nullify[0].vote(
                Participant::new(peer),
                Vote::Finalize(c1.clone(), Signature),
            );
        }
        assert!(!has_broadcast(
            &s_nullify[0].certified(round1, c1.payload, true),
            &expected_fin
        ));

        // (b) Own Nullified(1) cast before floor adoption.
        let (mut s_nullified, _) = make_started_cluster(4, epoch);
        let _ = s_nullified[0].vote(Participant::new(1), Vote::Nullified(round1));
        let _ = s_nullified[0].vote(Participant::new(2), Vote::Nullified(round1));
        for peer in [1u32, 2, 3] {
            let _ = s_nullified[0].vote(
                Participant::new(peer),
                Vote::Finalize(c1.clone(), Signature),
            );
        }
        assert!(!has_broadcast(
            &s_nullified[0].certified(round1, c1.payload, true),
            &expected_fin
        ));

        // (c) Own Notarize(c_other) for c_other != c1.
        let (mut s_notarize, _) = make_started_cluster(4, epoch);
        let l1 = s_notarize[0].leader(View::new(1));
        let f_idx = ((l1.get() as usize) + 1) % 4;
        let _ = s_notarize[f_idx].vote(l1, Vote::Notarize(c_other.clone()));
        let _ = s_notarize[f_idx].verified(View::new(1), c_other.id(), true);
        for peer in (0..4u32).filter(|p| *p as usize != f_idx) {
            let _ = s_notarize[f_idx].vote(
                Participant::new(peer),
                Vote::Finalize(c1.clone(), Signature),
            );
        }
        assert!(!has_broadcast(
            &s_notarize[f_idx].certified(round1, c1.payload, true),
            &expected_fin
        ));

        // (d) Own Echo(c_other) for c_other != c1.
        let (mut s_echo, _) = make_started_cluster(4, epoch);
        let _ = s_echo[0].vote(Participant::new(1), Vote::Notarize(c_other.clone()));
        let _ = s_echo[0].vote(Participant::new(2), Vote::Notarize(c_other.clone()));
        assert!(
            s_echo[0]
                .own_votes(View::new(1))
                .contains(&Vote::Echo(c_other.clone()))
        );
        for peer in [1u32, 2, 3] {
            let _ = s_echo[0].vote(
                Participant::new(peer),
                Vote::Finalize(c1.clone(), Signature),
            );
        }
        assert!(!has_broadcast(
            &s_echo[0].certified(round1, c1.payload, true),
            &expected_fin
        ));

        // (e) Own Notarized(c_other) for c_other != c1.
        let (mut s_notarized, _) = make_started_cluster(4, epoch);
        let _ = s_notarized[0].vote(Participant::new(1), Vote::Notarized(c_other.clone()));
        let _ = s_notarized[0].vote(Participant::new(2), Vote::Notarized(c_other.clone()));
        assert!(
            s_notarized[0]
                .own_votes(View::new(1))
                .contains(&Vote::Notarized(c_other))
        );
        for peer in [1u32, 2, 3] {
            let _ = s_notarized[0].vote(
                Participant::new(peer),
                Vote::Finalize(c1.clone(), Signature),
            );
        }
        assert!(!has_broadcast(
            &s_notarized[0].certified(round1, c1.payload, true),
            &expected_fin
        ));
    }

    #[test]
    fn test_floor_view_r7_casts_notarized_before_finalize_and_restart() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(74));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(75));
        let expected_not2 = Vote::Notarized(c2.clone());
        let expected_fin2 = Vote::Finalize(c2.clone(), Signature);

        // Case A (certify answered BEFORE statement-floor adoption):
        // Node 0 stays in cv = 1, buffers Q = 3 peer Notarize(c2) for future view 2 (triggering
        // Output::Certify(2, c2) with no own Notarized(c2)), receives certified(2, c2, true),
        // then adopts floor c2 from W = 2 Finalized(c2) statements.
        let mut journal = Vec::new();
        let mut cert_requested = false;
        for peer in [1u32, 2, 3] {
            for o in states[0].vote(Participant::new(peer), Vote::Notarize(c2.clone())) {
                if matches!(o, Output::Certify { round, payload } if round == round2 && payload == c2.payload)
                {
                    cert_requested = true;
                }
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }
        }
        assert!(cert_requested);
        assert_eq!(states[0].current_view(), View::new(1));
        assert!(states[0].own_votes(View::new(2)).is_empty());

        for o in states[0].certified(round2, c2.payload, true) {
            if let Output::Record(r) = o {
                journal.push(r);
            }
        }
        assert_eq!(states[0].current_view(), View::new(1));
        assert!(states[0].own_votes(View::new(2)).is_empty());

        for o in states[0].statement(Participant::new(1), Statement::Finalized(c2.clone())) {
            if let Output::Record(r) = o {
                journal.push(r);
            }
        }
        let adopt_out = states[0].statement(Participant::new(2), Statement::Finalized(c2.clone()));
        assert_eq!(states[0].highest_finalized(), &c2);

        let rec_not = adopt_out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_not2))
            .unwrap_or_else(|| {
                panic!("floor R7 must journal own Notarized(c2) before Finalize(c2): {adopt_out:?}")
            });
        let bcast_not = adopt_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(v) if *v == expected_not2))
            .expect("floor R7 must broadcast own Notarized(c2)");
        let rec_fin = adopt_out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_fin2))
            .expect("floor R7 must journal own Finalize(c2)");
        let bcast_fin = adopt_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(v) if *v == expected_fin2))
            .expect("floor R7 must broadcast own Finalize(c2)");
        assert!(rec_not < bcast_not);
        assert!(rec_fin < bcast_fin);
        assert!(
            rec_not < rec_fin,
            "Notarized(c2) record must precede Finalize(c2) record"
        );
        assert!(
            bcast_not < bcast_fin,
            "Notarized(c2) broadcast must precede Finalize(c2) broadcast"
        );
        for o in adopt_out {
            if let Output::Record(r) = o {
                journal.push(r);
            }
        }

        // Full replay sends neither vote again.
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        for rec in &journal {
            restarted.replay(rec.clone()).unwrap();
        }
        let end_out = restarted.end_replay();
        assert!(!has_broadcast(&end_out, &expected_not2));
        assert!(!has_broadcast(&end_out, &expected_fin2));
        assert!(restarted.own_votes(View::new(2)).contains(&expected_not2));
        assert!(restarted.own_votes(View::new(2)).contains(&expected_fin2));

        // Crash cut keeping Finalized + Certified + Vote(Notarized) (lost Vote(Finalize)):
        // end_replay casts only Finalize(c2), not a second Notarized(c2).
        let cut_after_not = journal
            .iter()
            .position(|r| matches!(r, Record::Vote(v) if *v == expected_fin2))
            .unwrap();
        let mut cut1 = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        for rec in &journal[..cut_after_not] {
            cut1.replay(rec.clone()).unwrap();
        }
        let cut1_out = cut1.end_replay();
        assert!(!has_broadcast(&cut1_out, &expected_not2));
        assert!(record_precedes_broadcast(&cut1_out, &expected_fin2));

        // Crash cut keeping Finalized + Certified (lost both votes): end_replay casts
        // Notarized(c2) before Finalize(c2).
        let cut_before_not = journal
            .iter()
            .position(|r| matches!(r, Record::Vote(v) if *v == expected_not2))
            .unwrap();
        let mut cut2 = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        for rec in &journal[..cut_before_not] {
            cut2.replay(rec.clone()).unwrap();
        }
        let cut2_out = cut2.end_replay();
        let c2_rec_not = cut2_out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_not2))
            .expect("replay floor R7 must journal Notarized(c2) before Finalize(c2)");
        let c2_rec_fin = cut2_out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_fin2))
            .expect("replay floor R7 must journal Finalize(c2)");
        assert!(c2_rec_not < c2_rec_fin);

        // Case B (certify answered AFTER statement-floor adoption):
        let (mut states_b, _) = make_started_cluster(4, epoch);
        let mut journal_b = Vec::new();
        for peer in [1u32, 2, 3] {
            for o in states_b[0].vote(Participant::new(peer), Vote::Notarize(c2.clone())) {
                if let Output::Record(r) = o {
                    journal_b.push(r);
                }
            }
        }
        for peer in [1u32, 2] {
            for o in states_b[0].statement(Participant::new(peer), Statement::Finalized(c2.clone()))
            {
                if let Output::Record(r) = o {
                    journal_b.push(r);
                }
            }
        }
        assert_eq!(states_b[0].highest_finalized(), &c2);
        assert!(states_b[0].own_votes(View::new(2)).is_empty());

        let cert_out = states_b[0].certified(round2, c2.payload, true);
        let b_rec_not = cert_out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_not2))
            .expect("late floor certify must journal own Notarized(c2) before Finalize(c2)");
        let b_bcast_not = cert_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(v) if *v == expected_not2))
            .expect("late floor certify must broadcast own Notarized(c2)");
        let b_rec_fin = cert_out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_fin2))
            .expect("late floor certify must journal own Finalize(c2)");
        let b_bcast_fin = cert_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(v) if *v == expected_fin2))
            .expect("late floor certify must broadcast own Finalize(c2)");
        assert!(b_rec_not < b_bcast_not);
        assert!(b_rec_fin < b_bcast_fin);
        assert!(b_rec_not < b_rec_fin);
        assert!(b_bcast_not < b_bcast_fin);
        for o in cert_out {
            if let Output::Record(r) = o {
                journal_b.push(r);
            }
        }

        let mut restarted_b = State::new(
            epoch,
            states_b[0].scheme.clone(),
            states_b[0].elector.clone(),
            genesis,
        );
        for rec in journal_b {
            restarted_b.replay(rec).unwrap();
        }
        let end_b = restarted_b.end_replay();
        assert!(!has_broadcast(&end_b, &expected_not2));
        assert!(!has_broadcast(&end_b, &expected_fin2));
    }

    #[test]
    fn test_fast_exit_floor_r7_notarized_order_and_no_duplicate() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let round3 = Round::new(epoch, View::new(3));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(91));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(92));
        let c3 = Candidate::new(round3, View::new(2), c2.id(), digest(93));

        // Case A: Node 0 latches fast(c1) in cv = 1 (casting own Notarized(c1) before Fast),
        // then adopts statement floor c1 before certify(1) answers. When certify(1, c1, true)
        // arrives at the floor, R7 casts only Finalize(c1) and does not duplicate Notarized(c1).
        let mut journal_a = Vec::new();
        for peer in [1u32, 2, 3] {
            for o in states[0].vote(Participant::new(peer), Vote::Notarize(c1.clone())) {
                if let Output::Record(r) = o {
                    journal_a.push(r);
                }
            }
        }
        assert!(states[0].is_fast(View::new(1), &c1.id()));
        assert!(
            states[0]
                .own_votes(View::new(1))
                .contains(&Vote::Notarized(c1.clone()))
        );
        assert_eq!(states[0].current_view(), View::new(1));

        for peer in [1u32, 2] {
            for o in states[0].statement(Participant::new(peer), Statement::Finalized(c1.clone())) {
                if let Output::Record(r) = o {
                    journal_a.push(r);
                }
            }
        }
        assert_eq!(states[0].highest_finalized(), &c1);
        assert_eq!(states[0].current_view(), View::new(2));

        let late_cert = states[0].certified(round1, c1.payload, true);
        assert!(
            !has_broadcast(&late_cert, &Vote::Notarized(c1.clone())),
            "floor R7 must not duplicate already-cast Notarized(c1): {late_cert:?}"
        );
        assert!(record_precedes_broadcast(
            &late_cert,
            &Vote::Finalize(c1.clone(), Signature)
        ));
        for o in late_cert {
            if let Output::Record(r) = o {
                journal_a.push(r);
            }
        }
        let mut re_a = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis,
        );
        for rec in journal_a {
            re_a.replay(rec).unwrap();
        }
        let end_a = re_a.end_replay();
        assert!(!has_broadcast(&end_a, &Vote::Notarized(c1.clone())));
        assert!(!has_broadcast(
            &end_a,
            &Vote::Finalize(c1.clone(), Signature)
        ));

        // Case B: Node 0 leaves view 1 via fast(c1) + certify(c1) into cv = 2 (with c1 not
        // finalized), buffers future Q1(c3) in view 3, and adopts statement floor c3. Both
        // certify-before-adoption and certify-after-adoption must journal and broadcast own
        // Notarized(c3) strictly before Finalize(c3), and replay must send neither again.
        let expected_not3 = Vote::Notarized(c3.clone());
        let expected_fin3 = Vote::Finalize(c3.clone(), Signature);
        for cert_before_adopt in [true, false] {
            let (mut s, g) = make_started_cluster(4, epoch);
            let mut j = Vec::new();
            for peer in [1u32, 2, 3] {
                for o in s[0].vote(Participant::new(peer), Vote::Notarize(c1.clone())) {
                    if let Output::Record(r) = o {
                        j.push(r);
                    }
                }
            }
            for o in s[0].certified(round1, c1.payload, true) {
                if let Output::Record(r) = o {
                    j.push(r);
                }
            }
            assert_eq!(s[0].current_view(), View::new(2));
            assert_eq!(s[0].highest_finalized(), &g);

            for peer in [1u32, 2, 3] {
                for o in s[0].vote(Participant::new(peer), Vote::Notarize(c3.clone())) {
                    if let Output::Record(r) = o {
                        j.push(r);
                    }
                }
            }
            assert_eq!(s[0].current_view(), View::new(2));
            assert!(s[0].own_votes(View::new(3)).is_empty());

            let out = if cert_before_adopt {
                for o in s[0].certified(round3, c3.payload, true) {
                    if let Output::Record(r) = o {
                        j.push(r);
                    }
                }
                for o in s[0].statement(Participant::new(1), Statement::Finalized(c3.clone())) {
                    if let Output::Record(r) = o {
                        j.push(r);
                    }
                }
                s[0].statement(Participant::new(2), Statement::Finalized(c3.clone()))
            } else {
                for peer in [1u32, 2] {
                    for o in
                        s[0].statement(Participant::new(peer), Statement::Finalized(c3.clone()))
                    {
                        if let Output::Record(r) = o {
                            j.push(r);
                        }
                    }
                }
                s[0].certified(round3, c3.payload, true)
            };
            assert_eq!(s[0].highest_finalized(), &c3);
            let rec_not = out
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_not3))
                .expect("fast-exit floor R7 must journal Notarized(c3) before Finalize(c3)");
            let bcast_not = out
                .iter()
                .position(|o| matches!(o, Output::Broadcast(v) if *v == expected_not3))
                .expect("fast-exit floor R7 must broadcast Notarized(c3)");
            let rec_fin = out
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_fin3))
                .expect("fast-exit floor R7 must journal Finalize(c3)");
            let bcast_fin = out
                .iter()
                .position(|o| matches!(o, Output::Broadcast(v) if *v == expected_fin3))
                .expect("fast-exit floor R7 must broadcast Finalize(c3)");
            assert!(rec_not < bcast_not);
            assert!(rec_fin < bcast_fin);
            assert!(rec_not < rec_fin);
            assert!(bcast_not < bcast_fin);
            for o in out {
                if let Output::Record(r) = o {
                    j.push(r);
                }
            }
            let mut re = State::new(epoch, s[0].scheme.clone(), s[0].elector.clone(), g);
            for rec in j {
                re.replay(rec).unwrap();
            }
            let re_out = re.end_replay();
            assert!(!has_broadcast(&re_out, &expected_not3));
            assert!(!has_broadcast(&re_out, &expected_fin3));
        }
    }

    #[test]
    fn test_fast_latch_order_and_future_view_entry() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(11));

        // Case A: node 0 did not send Notarize(c1), pre-certified c1, then receives Q Notarize(c1)
        // in cv = 1: Fast latches before Finalize and Entered, with no Activity::Notarization/Certification.
        let _ = states[0].certified(round1, c1.payload, true);
        let _ = states[0].vote(Participant::new(1), Vote::Notarize(c1.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Notarize(c1.clone()));
        assert!(!states[0].is_fast(View::new(1), &c1.id()));
        assert_eq!(states[0].current_view(), View::new(1));
        let out_q = states[0].vote(Participant::new(3), Vote::Notarize(c1.clone()));
        let fast_pos = out_q
            .iter()
            .position(
                |o| matches!(o, Output::Record(Record::Fast { candidate, .. }) if *candidate == c1),
            )
            .expect("Q Notarize(c1) in cv must emit Record::Fast");
        let fin_rec = out_q
            .iter()
            .position(
                |o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(c, _))) if *c == c1),
            )
            .expect("R7 must cast Finalize(c1) after Fast");
        let fin_bcast = out_q
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c1))
            .expect("R7 must broadcast Finalize(c1)");
        let entered = out_q
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)))
            .expect("fast exit must enter view 2");
        assert!(fast_pos < fin_rec && fin_rec < fin_bcast && fin_bcast < entered);
        assert!(!out_q.iter().any(|o| matches!(o, Output::Report(_))));

        // Case B: node already voted Notarize(c1) (no Echo) and certified c1, then the Q-th
        // Notarize(c1) triggers Notarized -> Fast -> Finalize -> Entered in order.
        let (mut states_b, _) = make_started_cluster(4, epoch);
        let l_idx = states_b[0].leader(View::new(1)).get() as usize;
        let peers_b: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|p| p.get() as usize != l_idx)
            .collect();
        let _ = states_b[l_idx].proposed(View::new(1), Some(c1.payload));
        let _ = states_b[l_idx].certified(round1, c1.payload, true);
        let _ = states_b[l_idx].vote(peers_b[0], Vote::Notarize(c1.clone()));
        let out_b = states_b[l_idx].vote(peers_b[1], Vote::Notarize(c1.clone()));
        assert!(!has_broadcast(&out_b, &Vote::Echo(c1.clone())));
        let not_rec = out_b
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(Vote::Notarized(c))) if *c == c1))
            .expect("R4 must record Notarized(c1)");
        let not_bcast = out_b
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c1))
            .expect("R4 must broadcast Notarized(c1)");
        let fast_rec = out_b
            .iter()
            .position(
                |o| matches!(o, Output::Record(Record::Fast { candidate, .. }) if *candidate == c1),
            )
            .expect("fast latch must record Fast(c1)");
        let fin_rec = out_b
            .iter()
            .position(
                |o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(c, _))) if *c == c1),
            )
            .expect("R7 must record Finalize(c1)");
        let fin_bcast = out_b
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c1))
            .expect("R7 must broadcast Finalize(c1)");
        let entered = out_b
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)))
            .expect("fast exit must enter view 2");
        assert!(
            not_rec < not_bcast
                && not_bcast < fast_rec
                && fast_rec < fin_rec
                && fin_rec < fin_bcast
                && fin_bcast < entered,
            "fast turn order violated: {out_b:?}"
        );
        assert!(!out_b.iter().any(|o| matches!(o, Output::Report(_))));

        // Case C: Q Notarize for a FUTURE view latches nothing and does not exit. Entering that
        // view later latches Fast in exact Echo -> Notarized -> Fast -> Finalize -> Entered order.
        let (mut states_c, _) = make_started_cluster(4, epoch);
        let round2 = Round::new(epoch, View::new(2));
        let c2 = Candidate::new(round2, View::zero(), genesis.id(), digest(22));
        for p in [1u32, 2, 3] {
            let out = states_c[0].vote(Participant::new(p), Vote::Notarize(c2.clone()));
            assert!(
                !out.iter()
                    .any(|o| matches!(o, Output::Record(Record::Fast { .. }))),
                "Q Notarize for future view 2 must not latch Fast"
            );
        }
        let cert_out = states_c[0].certified(round2, c2.payload, true);
        assert!(!states_c[0].is_fast(View::new(2), &c2.id()));
        assert_eq!(states_c[0].current_view(), View::new(1));
        assert!(
            !cert_out
                .iter()
                .any(|o| matches!(o, Output::Record(Record::Fast { .. })))
        );
        assert!(
            !cert_out
                .iter()
                .any(|o| matches!(o, Output::Broadcast(Vote::Finalize(_, _))))
        );

        let _ = states_c[0].vote(Participant::new(1), Vote::Nullified(round1));
        let enter_out = states_c[0].vote(Participant::new(2), Vote::Nullified(round1));
        assert_eq!(states_c[0].current_view(), View::new(3));
        assert!(states_c[0].is_fast(View::new(2), &c2.id()));
        let echo_rec = enter_out
            .iter()
            .position(
                |o| matches!(o, Output::Record(Record::Echo { candidate, .. }) if *candidate == c2),
            )
            .expect("R3 Echo must run on entry");
        let echo_bcast = enter_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Echo(c)) if *c == c2))
            .unwrap();
        let not_rec = enter_out
            .iter()
            .position(|o| matches!(o, Output::Record(Record::Vote(Vote::Notarized(c))) if *c == c2))
            .expect("R4 Notarized must run on entry");
        let not_bcast = enter_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c2))
            .unwrap();
        let fast_rec = enter_out
            .iter()
            .position(
                |o| matches!(o, Output::Record(Record::Fast { candidate, .. }) if *candidate == c2),
            )
            .expect("fast latch must record Fast(c2) on entry");
        let fin_rec = enter_out
            .iter()
            .position(
                |o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(c, _))) if *c == c2),
            )
            .expect("R7 Finalize must run after Fast");
        let fin_bcast = enter_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c2))
            .unwrap();
        let entered3 = enter_out
            .iter()
            .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(3)))
            .expect("fast exit must advance to view 3");
        assert!(
            echo_rec < echo_bcast
                && echo_bcast < not_rec
                && not_rec < not_bcast
                && not_bcast < fast_rec
                && fast_rec < fin_rec
                && fin_rec < fin_bcast
                && fin_bcast < entered3,
            "entry fast turn order violated: {enter_out:?}"
        );
    }

    #[test]
    fn test_fast_crash_cuts_section_cuts_and_stale_replay() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let l_idx = states[0].leader(View::new(1)).get() as usize;
        let peers: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|p| p.get() as usize != l_idx)
            .collect();
        let payload = digest(21);
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), payload);

        let mut records = Vec::new();
        let collect_recs = |out: Vec<Output<PublicKey, Sha256Digest>>,
                            recs: &mut Vec<Record<Sha256Digest>>| {
            for o in out {
                if let Output::Record(r) = o {
                    recs.push(r);
                }
            }
        };

        collect_recs(
            states[l_idx].proposed(View::new(1), Some(payload)),
            &mut records,
        );
        collect_recs(states[l_idx].certified(round1, payload, true), &mut records);
        collect_recs(
            states[l_idx].vote(peers[0], Vote::Notarize(c1.clone())),
            &mut records,
        );
        collect_recs(
            states[l_idx].vote(peers[1], Vote::Notarize(c1.clone())),
            &mut records,
        );

        let fast_idx = records
            .iter()
            .position(|r| matches!(r, Record::Fast { candidate, .. } if *candidate == c1))
            .expect("Fast record present");
        let fin_idx = records
            .iter()
            .position(|r| matches!(r, Record::Vote(Vote::Finalize(c, _)) if *c == c1))
            .expect("Finalize record present");
        assert!(fast_idx < fin_idx);

        let replay_subset =
            |subset: &[Record<Sha256Digest>]| -> (TestState, Vec<Output<PublicKey, Sha256Digest>>) {
                let mut fresh = State::new(
                    epoch,
                    states[l_idx].scheme.clone(),
                    states[l_idx].elector.clone(),
                    genesis.clone(),
                );
                for r in subset {
                    fresh.replay(r.clone()).unwrap();
                }
                let end_out = fresh.end_replay();
                (fresh, end_out)
            };

        // (a) Prefix ending before Fast: restarts in v = 1, unlocked, can still Nullify.
        let (mut s_a, _) = replay_subset(&records[..fast_idx]);
        assert_eq!(s_a.current_view(), View::new(1));
        assert!(!s_a.is_fast(View::new(1), &c1.id()));
        assert!(
            !s_a.own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Finalize(_, _)))
        );
        let null_out = s_a.timeout(View::new(1), TimeoutReason::Advance);
        assert!(has_broadcast(&null_out, &Vote::Nullify(round1)));

        // (b) Prefix ending with Fast (Finalize lost, Certified durable): restarts in v + 1 = 2,
        // retains own Notarized(c1), and R7 fires again for c1 below cv.
        let (s_b, end_b) = replay_subset(&records[..=fast_idx]);
        assert_eq!(s_b.current_view(), View::new(2));
        assert!(
            s_b.own_votes(View::new(1))
                .contains(&Vote::Notarized(c1.clone()))
        );
        assert!(
            has_broadcast(&end_b, &Vote::Finalize(c1.clone(), Signature)),
            "end_replay must fire R7 for restored Fast + Certified below cv: {end_b:?}"
        );

        // (c) Certified not durable, Fast durable: restarts in v = 1, re-requests certify, leaves
        // when certify answers true.
        let without_cert: Vec<_> = records[..=fast_idx]
            .iter()
            .filter(|r| !matches!(r, Record::Certified { .. }))
            .cloned()
            .collect();
        let (mut s_c, end_c) = replay_subset(&without_cert);
        assert_eq!(s_c.current_view(), View::new(1));
        assert!(s_c.is_fast(View::new(1), &c1.id()));
        assert!(
            end_c.iter().any(|o| matches!(o, Output::Certify { round, payload: p } if *round == round1 && *p == payload)),
            "end_replay must re-request certify for restored Fast without Certified: {end_c:?}"
        );
        let cert_out = s_c.certified(round1, payload, true);
        assert_eq!(s_c.current_view(), View::new(2));
        assert!(has_broadcast(
            &cert_out,
            &Vote::Finalize(c1.clone(), Signature)
        ));
        assert!(
            cert_out
                .iter()
                .any(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(2)))
        );

        // (d) Multi-section cut: section 1 keeps Vote(Notarize) + Vote(Notarized) + Fast(c1)
        // without Certified, while section 2 keeps Vote(Notarize(c2)). Replay restores all Fast
        // signers (including self even after Vote(Notarize)) and does not double-propose in v2.
        let round2 = Round::new(epoch, View::new(2));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(22));
        let mut multi_sec = without_cert;
        multi_sec.push(Record::Vote(Vote::Notarize(c2.clone())));
        let (mut s_d, _) = replay_subset(&multi_sec);
        assert_eq!(s_d.current_view(), View::new(1));
        assert!(
            s_d.views[&View::new(1)].candidates[&c1.id()]
                .notarize
                .contains(&Participant::from_usize(l_idx)),
            "Fast replay must restore own signer into cs.notarize even after Vote(Notarize)"
        );
        let c1_alt = Candidate::new(round1, View::zero(), genesis.id(), digest(99));
        let conflict = s_d.vote(peers[0], Vote::Notarize(c1_alt));
        assert!(conflict.iter().any(|o| matches!(
            o,
            Output::Block { sender, reason: BlockReason::ConflictingNotarize } if *sender == peers[0]
        )));
        let leave_out = s_d.certified(round1, payload, true);
        assert_eq!(s_d.current_view(), View::new(2));
        assert!(!leave_out.iter().any(|o| matches!(o, Output::Propose(_))));
        assert!(
            s_d.own_votes(View::new(2))
                .contains(&Vote::Notarize(c2.clone()))
        );

        // (e) Multi-section cut keeping Fast(c2) in section 2 while section 1 lost Certified(1).
        // When Certified(2, true) arrives while cv == 1, exit() sees restored Fast(c2) and
        // advances cv past view 2 in the same turn without getting stuck.
        let signers2 = states[l_idx]
            .scheme
            .receipt_never([
                Participant::new(0),
                Participant::new(1),
                Participant::new(2),
            ])
            .unwrap();
        let mut cut_e = records[..=fast_idx]
            .iter()
            .filter(|r| !matches!(r, Record::Certified { .. }))
            .cloned()
            .collect::<Vec<_>>();
        cut_e.push(Record::Vote(Vote::Notarized(c2.clone())));
        cut_e.push(Record::Fast {
            candidate: c2.clone(),
            signers: signers2.clone(),
        });
        let (mut s_e, end_e) = replay_subset(&cut_e);
        assert_eq!(s_e.current_view(), View::new(1));
        assert!(end_e.iter().any(|o| matches!(
            o,
            Output::Certify { round, payload: p } if *round == round1 && *p == payload
        )));
        assert!(end_e.iter().any(|o| matches!(
            o,
            Output::Certify { round, payload: p } if *round == round2 && *p == c2.payload
        )));
        let cert2_out = s_e.certified(round2, c2.payload, true);
        assert_eq!(
            s_e.current_view(),
            View::new(3),
            "restored Fast(c2) above cv must exit past view 2 once Certified(2, true) arrives"
        );
        assert!(has_broadcast(
            &cert2_out,
            &Vote::Finalize(c2.clone(), Signature)
        ));
        let cert1_out = s_e.certified(round1, payload, true);
        assert!(has_broadcast(
            &cert1_out,
            &Vote::Finalize(c1.clone(), Signature)
        ));

        // Also check the case where Certified(2, true) was already durable in section 2 while
        // section 1 lost Certified(1): end_replay advances past view 2 and re-requests Certify(1),
        // and Certify(1, true) arriving later casts Finalize(c1) cleanly.
        let mut cut_e2 = cut_e;
        cut_e2.push(Record::Certified {
            round: round2,
            payload: c2.payload,
            success: true,
        });
        let (mut s_e2, end_e2) = replay_subset(&cut_e2);
        assert_eq!(s_e2.current_view(), View::new(3));
        assert!(has_broadcast(
            &end_e2,
            &Vote::Finalize(c2.clone(), Signature)
        ));
        assert!(end_e2.iter().any(|o| matches!(
            o,
            Output::Certify { round, payload: p } if *round == round1 && *p == payload
        )));
        let cert1_late = s_e2.certified(round1, payload, true);
        assert!(has_broadcast(
            &cert1_late,
            &Vote::Finalize(c1.clone(), Signature)
        ));

        // (f) Multi-section cut losing the left view's tail (Fast and Finalize in section 1 lost)
        // while section 2 kept Vote(Notarized) + Fast(c2) + Certified(2, true). Restart lands at
        // cv = 3, view 1 has no Fast fact, and raw Q1(c1) + certified(c1) waits for notarized(c1).
        let mut cut_f = records[..fast_idx]
            .iter()
            .filter(|r| !matches!(r, Record::Certified { .. }))
            .cloned()
            .collect::<Vec<_>>();
        cut_f.push(Record::Vote(Vote::Notarized(c2.clone())));
        cut_f.push(Record::Fast {
            candidate: c2.clone(),
            signers: signers2.clone(),
        });
        cut_f.push(Record::Certified {
            round: round2,
            payload: c2.payload,
            success: true,
        });
        let (mut s_f, end_f) = replay_subset(&cut_f);
        assert_eq!(s_f.current_view(), View::new(3));
        assert!(!s_f.is_fast(View::new(1), &c1.id()));
        assert!(has_broadcast(&end_f, &Vote::Finalize(c2, Signature)));
        let _ = s_f.vote(peers[0], Vote::Notarize(c1.clone()));
        let _ = s_f.vote(peers[1], Vote::Notarize(c1.clone()));
        let c1_cert = s_f.certified(round1, payload, true);
        assert!(
            !has_broadcast(&c1_cert, &Vote::Finalize(c1.clone(), Signature)),
            "lost Fast(c1) below cv must not fire R7 until notarized(c1) holds"
        );
        let _ = s_f.vote(peers[0], Vote::Notarized(c1.clone()));
        let c1_not = s_f.vote(peers[1], Vote::Notarized(c1.clone()));
        assert!(has_broadcast(&c1_not, &Vote::Finalize(c1, Signature)));

        // (g) Stale Record::Fast at or below the floor is ignored on replay with no side effects.
        let round3 = Round::new(epoch, View::new(3));
        let round5 = Round::new(epoch, View::new(5));
        let c3 = Candidate::new(round3, View::zero(), genesis.id(), digest(23));
        let c5 = Candidate::new(round5, View::zero(), genesis.id(), digest(25));
        let stale_records = vec![
            Record::Finalized {
                candidate: c5.clone(),
                signers: signers2.clone(),
            },
            Record::Fast {
                candidate: c5.clone(),
                signers: signers2.clone(),
            },
            Record::Fast {
                candidate: c3.clone(),
                signers: signers2,
            },
        ];
        let (s_g, end_g) = replay_subset(&stale_records);
        assert_eq!(s_g.current_view(), View::new(6));
        assert!(!s_g.views.contains_key(&View::new(3)));
        assert!(!s_g.is_fast(View::new(5), &c5.id()));
        assert!(!s_g.is_fast(View::new(3), &c3.id()));
        assert!(
            !end_g.iter().any(|o| matches!(o, Output::Certify { .. })),
            "stale Fast records at or below the floor must not request Certify: {end_g:?}"
        );
    }

    #[test]
    fn test_fast_parent_eligibility_and_finalization_soundness_n4() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let l2 = states[0].leader(View::new(2));
        let l2_idx = l2.get() as usize;
        let f2_idx = (l2_idx + 1) % 4;
        let p = Candidate::new(round1, View::zero(), genesis.id(), digest(31));

        // Give leader(2) and follower f2 fast(p) && certified(p) without notarized(p).
        for idx in [l2_idx, f2_idx] {
            let peers: Vec<Participant> = (0..4u32)
                .map(Participant::new)
                .filter(|q| q.get() as usize != idx)
                .collect();
            for q in peers {
                let _ = states[idx].vote(q, Vote::Notarize(p.clone()));
            }
            assert!(states[idx].is_fast(View::new(1), &p.id()));
            assert!(!states[idx].is_notarized(View::new(1), &p.id()));
        }

        // Leader(2) certifies p, exits view 1 fast, and R1 requests Propose with parent p.
        let out_l2 = states[l2_idx].certified(round1, p.payload, true);
        assert_eq!(states[l2_idx].current_view(), View::new(2));
        assert!(
            out_l2.iter().any(
                |o| matches!(o, Output::Propose(ctx) if ctx.parent == (View::new(1), p.payload))
            ),
            "R1 must propose on fast && certified parent p: {out_l2:?}"
        );
        let d2_payload = digest(32);
        let prop_out = states[l2_idx].proposed(View::new(2), Some(d2_payload));
        let c2 = Candidate::new(round2, View::new(1), p.id(), d2_payload);
        assert!(has_broadcast(&prop_out, &Vote::Notarize(c2.clone())));

        // Follower f2 certifies p, enters view 2, and R2 verifies and votes c2 on fast(p).
        let _ = states[f2_idx].certified(round1, p.payload, true);
        assert_eq!(states[f2_idx].current_view(), View::new(2));
        let r2_out = states[f2_idx].vote(l2, Vote::Notarize(c2.clone()));
        assert!(
            r2_out.iter().any(
                |o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == c2.id())
            ),
            "R2 must accept fast && certified parent p: {r2_out:?}"
        );
        let ver_out = states[f2_idx].verified(View::new(2), c2.id(), true);
        assert!(has_broadcast(&ver_out, &Vote::Notarize(c2.clone())));

        // Negative: fast(p) without certified(p) is NOT eligible for R1 or R2.
        let (mut states_neg, _) = make_started_cluster(4, epoch);
        for idx in [l2_idx, f2_idx] {
            let peers: Vec<Participant> = (0..4u32)
                .map(Participant::new)
                .filter(|q| q.get() as usize != idx)
                .collect();
            for &q in &peers {
                let _ = states_neg[idx].vote(q, Vote::Notarize(p.clone()));
            }
            assert!(states_neg[idx].is_fast(View::new(1), &p.id()));
            let _ = states_neg[idx].vote(peers[0], Vote::Nullified(round1));
            let _ = states_neg[idx].vote(peers[1], Vote::Nullified(round1));
            assert_eq!(states_neg[idx].current_view(), View::new(2));
        }
        assert_eq!(
            states_neg[l2_idx].find_r1_parent(View::new(2)),
            Some(genesis.clone())
        );
        let neg_r2 = states_neg[f2_idx].vote(l2, Vote::Notarize(c2));
        assert!(!neg_r2.iter().any(|o| matches!(o, Output::Verify { .. })));

        // Soundness (n = 4, f = 1, Q = 3): Q Notarize(c_alt) cannot coexist with Q Finalize(c_fin)
        // for c_alt != c_fin because R7 and R2 guards prevent any honest node from casting both
        // while still in view 1.
        let (mut states_r7, _) = make_started_cluster(4, epoch);
        let l1 = states_r7[0].leader(View::new(1));
        let l1_idx = l1.get() as usize;
        let c_fin = Candidate::new(round1, View::zero(), genesis.id(), digest(33));
        let c_alt = Candidate::new(round1, View::zero(), genesis.id(), digest(34));
        // Direction 1 (R7 own-Notarize guard): two honest nodes cast Notarize(c_alt) in view 1.
        // Even if notarized(c_fin) + certified(c_fin) arrives while they are in view 1, R7 blocks
        // Finalize(c_fin) so at most 1 honest + 1 faulty = 2 < Q Finalize(c_fin) votes can exist.
        let mut alt_voters = vec![l1_idx % 3];
        alt_voters.push((l1_idx % 3 + 1) % 3);
        for &idx in &alt_voters {
            if idx == l1_idx {
                let _ = states_r7[idx].proposed(View::new(1), Some(c_alt.payload));
            } else {
                let _ = states_r7[idx].vote(l1, Vote::Notarize(c_alt.clone()));
                let _ = states_r7[idx].verified(View::new(1), c_alt.id(), true);
            }
            assert_eq!(states_r7[idx].current_view(), View::new(1));
            assert!(
                states_r7[idx]
                    .own_votes(View::new(1))
                    .contains(&Vote::Notarize(c_alt.clone()))
            );
        }
        let mut honest_finalize_fin = 0usize;
        for (idx, state) in states_r7.iter_mut().enumerate().take(3) {
            assert_eq!(state.current_view(), View::new(1));
            let others: Vec<Participant> = (0..4u32)
                .map(Participant::new)
                .filter(|q| q.get() as usize != idx)
                .collect();
            let _ = state.vote(others[0], Vote::Notarized(c_fin.clone()));
            let _ = state.vote(others[1], Vote::Notarized(c_fin.clone()));
            let _ = state.vote(others[2], Vote::Notarized(c_fin.clone()));
            let _ = state.certified(round1, c_fin.payload, true);
            if state
                .own_votes(View::new(1))
                .contains(&Vote::Finalize(c_fin.clone(), Signature))
            {
                honest_finalize_fin += 1;
            }
        }
        assert_eq!(
            honest_finalize_fin, 1,
            "R7 guard must prevent honest Notarize(c_alt) voters from casting Finalize(c_fin)"
        );

        // Direction 2 (R2 lock guard while still in view 1): honest nodes holding own Finalize(c_fin)
        // in view 1 must refuse Verify and Notarize(c_alt) for c_alt != c_fin.
        let (base_cluster, _) = make_cluster(4, epoch);
        let mut honest_notarize_alt = 0usize;
        for (idx, base_state) in base_cluster.iter().enumerate().take(3) {
            let mut locked = State::new(
                epoch,
                base_state.scheme.clone(),
                base_state.elector.clone(),
                genesis.clone(),
            );
            if idx == l1_idx {
                locked
                    .replay(Record::Vote(Vote::Notarize(c_fin.clone())))
                    .unwrap();
            }
            locked
                .replay(Record::Vote(Vote::Finalize(c_fin.clone(), Signature)))
                .unwrap();
            let _ = locked.end_replay();
            assert_eq!(locked.current_view(), View::new(1));
            if idx != l1_idx {
                let out = locked.vote(l1, Vote::Notarize(c_alt.clone()));
                if out.iter().any(|o| {
                    matches!(
                        o,
                        Output::Verify { .. } | Output::Broadcast(Vote::Notarize(_))
                    )
                }) {
                    honest_notarize_alt += 1;
                }
            }
        }
        assert_eq!(
            honest_notarize_alt, 0,
            "R2 lock guard must prevent locked nodes in view 1 from voting Notarize(c_alt)"
        );
    }

    #[test]
    fn test_open_fast_view_summary_recent_replay_and_close() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(41));

        let collect_tick_stmts =
            |outs: &[Output<PublicKey, Sha256Digest>]| -> Vec<Statement<Sha256Digest>> {
                outs.iter()
                    .filter_map(|o| match o {
                        Output::BroadcastBatch(b) => Some(b.statements()),
                        _ => None,
                    })
                    .flatten()
                    .cloned()
                    .collect()
            };

        // Node A (leader of view 1): votes Notarize(c1), leaves fast to cv = 2.
        let l_idx = states[0].leader(View::new(1)).get() as usize;
        let l_peers: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|q| q.get() as usize != l_idx)
            .collect();
        let mut recs_l = Vec::new();
        for o in states[l_idx].proposed(View::new(1), Some(c1.payload)) {
            if let Output::Record(r) = o {
                recs_l.push(r);
            }
        }
        for &q in &l_peers[..2] {
            for o in states[l_idx].vote(q, Vote::Notarize(c1.clone())) {
                if let Output::Record(r) = o {
                    recs_l.push(r);
                }
            }
        }
        for o in states[l_idx].certified(round1, c1.payload, true) {
            if let Output::Record(r) = o {
                recs_l.push(r);
            }
        }
        assert_eq!(states[l_idx].current_view(), View::new(2));

        // Node B (follower): casts Echo(c1), Notarized(c1), Finalize(c1), and leaves fast to cv = 2.
        let b_idx = (l_idx + 1) % 4;
        let b_peers: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|q| q.get() as usize != b_idx)
            .collect();
        let mut recs_b = Vec::new();
        for &q in &b_peers {
            for o in states[b_idx].vote(q, Vote::Notarize(c1.clone())) {
                if let Output::Record(r) = o {
                    recs_b.push(r);
                }
            }
        }
        for o in states[b_idx].certified(round1, c1.payload, true) {
            if let Output::Record(r) = o {
                recs_b.push(r);
            }
        }
        assert_eq!(states[b_idx].current_view(), View::new(2));

        // Recent-vote omission: the first tick after casting view 1's votes omits them.
        let first_l = collect_tick_stmts(&states[l_idx].summary_tick());
        assert!(
            !first_l.contains(&Statement::Notarize(c1.clone()))
                && !first_l.contains(&Statement::Notarized(c1.clone()))
                && !first_l.contains(&Statement::Finalize(c1.clone(), Signature)),
            "first summary tick must omit newly cast open-view votes: {first_l:?}"
        );
        let stmts_l = collect_tick_stmts(&states[l_idx].summary_tick());
        assert!(
            stmts_l.contains(&Statement::Notarize(c1.clone())),
            "open-view summary must emit Notarize(c1): {stmts_l:?}"
        );
        assert!(stmts_l.contains(&Statement::Notarized(c1.clone())));
        assert!(stmts_l.contains(&Statement::Finalize(c1.clone(), Signature)));
        assert!(!stmts_l.iter().any(|s| matches!(s, Statement::Nullify(_))));

        let first_b = collect_tick_stmts(&states[b_idx].summary_tick());
        assert!(
            !first_b.contains(&Statement::Echo(c1.clone()))
                && !first_b.contains(&Statement::Notarized(c1.clone()))
                && !first_b.contains(&Statement::Finalize(c1.clone(), Signature)),
            "first summary tick must omit newly cast open-view Echo/Notarized/Finalize: {first_b:?}"
        );
        let stmts_b = collect_tick_stmts(&states[b_idx].summary_tick());
        assert!(
            stmts_b.contains(&Statement::Echo(c1.clone())),
            "open-view summary must emit Echo(c1): {stmts_b:?}"
        );
        assert!(stmts_b.contains(&Statement::Notarized(c1.clone())));
        assert!(stmts_b.contains(&Statement::Finalize(c1.clone(), Signature)));

        // After replay, the open-view summary applies from the very first summary_tick.
        for (idx, recs, expect_notarize) in [(l_idx, recs_l, true), (b_idx, recs_b, false)] {
            let mut restarted = State::new(
                epoch,
                states[idx].scheme.clone(),
                states[idx].elector.clone(),
                genesis.clone(),
            );
            for r in recs {
                restarted.replay(r).unwrap();
            }
            let _ = restarted.end_replay();
            assert_eq!(restarted.current_view(), View::new(2));
            let first_after_replay = collect_tick_stmts(&restarted.summary_tick());
            if expect_notarize {
                assert!(
                    first_after_replay.contains(&Statement::Notarize(c1.clone())),
                    "first summary after replay must emit open-view Notarize: {first_after_replay:?}"
                );
            } else {
                assert!(
                    first_after_replay.contains(&Statement::Echo(c1.clone())),
                    "first summary after replay must emit open-view Echo: {first_after_replay:?}"
                );
            }
            assert!(first_after_replay.contains(&Statement::Notarized(c1.clone())));
            assert!(first_after_replay.contains(&Statement::Finalize(c1.clone(), Signature)));
        }

        // Certify-false omission in open cv - 1: own Notarized for a certify-false sibling is omitted.
        let mut s_bad = states[l_idx].clone();
        let c_bad = Candidate::new(round1, View::zero(), genesis.id(), digest(42));
        let _ = s_bad.vote(l_peers[0], Vote::Notarized(c_bad.clone()));
        let _ = s_bad.vote(l_peers[1], Vote::Notarized(c_bad.clone()));
        assert!(
            s_bad
                .own_votes(View::new(1))
                .contains(&Vote::Notarized(c_bad.clone()))
        );
        let _ = s_bad.certified(round1, c_bad.payload, false);
        let _ = s_bad.summary_tick();
        let bad_stmts = collect_tick_stmts(&s_bad.summary_tick());
        assert!(bad_stmts.contains(&Statement::Notarize(c1.clone())));
        assert!(
            !bad_stmts.contains(&Statement::Notarized(c_bad)),
            "open-view summary must omit own Notarized for a certify-false candidate"
        );

        let has_grade12_v1 = |s: &mut TestState| -> bool {
            s.build_summary()
                .iter()
                .flat_map(|b| b.statements())
                .any(|st| matches!(st, Statement::Notarize(c) | Statement::Echo(c) if c.view() == View::new(1)))
        };

        // Uncertified sibling notarized(c_sib) keeps view 1 open until certified(c_sib) = true.
        let mut s_sib = states[l_idx].clone();
        let c_sib = Candidate::new(round1, View::zero(), genesis.id(), digest(43));
        let _ = s_sib.vote(l_peers[0], Vote::Notarized(c_sib.clone()));
        let _ = s_sib.vote(l_peers[1], Vote::Notarized(c_sib.clone()));
        assert!(s_sib.is_notarized(View::new(1), &c_sib.id()));
        assert!(
            has_grade12_v1(&mut s_sib),
            "uncertified sibling notarized(c_sib) must not close open view 1"
        );
        let _ = s_sib.certified(round1, c_sib.payload, true);
        assert!(
            !has_grade12_v1(&mut s_sib),
            "certified sibling notarized(c_sib) must close open view 1"
        );

        // Close condition 1: Q Notarized(c1) closes view 1.
        let mut s1 = states[l_idx].clone();
        let _ = s1.vote(l_peers[0], Vote::Notarized(c1.clone()));
        let _ = s1.vote(l_peers[1], Vote::Notarized(c1.clone()));
        assert!(s1.is_notarized(View::new(1), &c1.id()));
        assert!(
            !has_grade12_v1(&mut s1),
            "notarized(cv - 1) must close open view"
        );

        // Close condition 2: nullified(cv - 1) closes view 1.
        let mut s2 = states[l_idx].clone();
        let _ = s2.vote(l_peers[0], Vote::Nullified(round1));
        let _ = s2.vote(l_peers[1], Vote::Nullified(round1));
        assert!(s2.is_nullified(View::new(1)));
        assert!(
            !has_grade12_v1(&mut s2),
            "nullified(cv - 1) must close open view"
        );

        // Close condition 3: finality at or above view 1 closes view 1.
        let mut s3 = states[l_idx].clone();
        let _ = s3.vote(l_peers[0], Vote::Finalize(c1.clone(), Signature));
        let _ = s3.vote(l_peers[1], Vote::Finalize(c1.clone(), Signature));
        assert_eq!(s3.highest_finalized(), &c1);
        assert!(
            !has_grade12_v1(&mut s3),
            "finalized(cv - 1) must close open view"
        );

        // Not for cv - 2: entering view 3 while view 1 stays fast-only stops open-view summary for view 1.
        let mut s4 = states[l_idx].clone();
        let round2 = Round::new(epoch, View::new(2));
        let _ = s4.vote(l_peers[0], Vote::Nullified(round2));
        let _ = s4.vote(l_peers[1], Vote::Nullified(round2));
        assert_eq!(s4.current_view(), View::new(3));
        assert!(
            !has_grade12_v1(&mut s4),
            "open-view summary must not apply to cv - 2"
        );
    }

    #[test]
    fn test_jumped_view_raw_q1_blocks_r7_and_restart_fast_fires_r7() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round2 = Round::new(epoch, View::new(2));
        let round3 = Round::new(epoch, View::new(3));
        let c2 = Candidate::new(round2, View::zero(), genesis.id(), digest(52));

        // Node 0 at cv = 1 buffers Q = 3 Notarize(c2) for future view 2 and certifies c2 = true.
        for p in [1u32, 2, 3] {
            let _ = states[0].vote(Participant::new(p), Vote::Notarize(c2.clone()));
        }
        let cert_out = states[0].certified(round2, c2.payload, true);
        assert!(!has_broadcast(
            &cert_out,
            &Vote::Finalize(c2.clone(), Signature)
        ));
        assert_eq!(states[0].current_view(), View::new(1));

        // Jump over view 2 directly to cv = 4 via nullified(3).
        let _ = states[0].vote(Participant::new(1), Vote::Nullified(round3));
        let jump_out = states[0].vote(Participant::new(2), Vote::Nullified(round3));
        assert_eq!(states[0].current_view(), View::new(4));
        assert!(!states[0].is_fast(View::new(2), &c2.id()));
        assert!(
            !has_broadcast(&jump_out, &Vote::Finalize(c2.clone(), Signature)),
            "raw Q1 in a jumped-over view must not trigger R7 Finalize"
        );
        assert!(states[0].own_votes(View::new(2)).is_empty());

        // Once notarized(c2) holds for view 2, R7 fires after own Notarized(c2).
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c2.clone()));
        let not_out = states[0].vote(Participant::new(2), Vote::Notarized(c2.clone()));
        let not_pos = not_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c2))
            .expect("R4 Notarized must broadcast");
        let fin_pos = not_out
            .iter()
            .position(|o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c2))
            .expect("notarized(c2) && certified(c2) must fire R7");
        assert!(not_pos < fin_pos);

        // After a restart with Fast + Certified (without Finalize), R7 fires on end_replay.
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(51));
        let signers = states[0]
            .scheme
            .receipt_never([
                Participant::new(0),
                Participant::new(1),
                Participant::new(2),
            ])
            .unwrap();
        let mut restarted = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis,
        );
        restarted
            .replay(Record::Vote(Vote::Notarized(c1.clone())))
            .unwrap();
        restarted
            .replay(Record::Fast {
                candidate: c1.clone(),
                signers,
            })
            .unwrap();
        restarted
            .replay(Record::Certified {
                round: round1,
                payload: c1.payload,
                success: true,
            })
            .unwrap();
        let end_out = restarted.end_replay();
        assert_eq!(restarted.current_view(), View::new(2));
        assert!(has_broadcast(&end_out, &Vote::Finalize(c1, Signature)));
    }

    #[test]
    fn test_private_fast_parent_exclusion_tiebreak_reentry_and_spent_propose() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let round3 = Round::new(epoch, View::new(3));
        let l3_idx = states[0].leader(View::new(3)).get() as usize;
        let peers: Vec<Participant> = (0..4u32)
            .map(Participant::new)
            .filter(|q| q.get() as usize != l3_idx)
            .collect();

        // View 1: public total parent c1 (notarized && certified).
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(61));
        let _ = states[l3_idx].vote(peers[0], Vote::Notarized(c1.clone()));
        let _ = states[l3_idx].vote(peers[1], Vote::Notarized(c1.clone()));
        let _ = states[l3_idx].certified(round1, c1.payload, true);
        assert_eq!(states[l3_idx].current_view(), View::new(2));

        let cand_a = Candidate::new(round2, View::new(1), c1.id(), digest(62));
        let cand_b = Candidate::new(round2, View::new(1), c1.id(), digest(63));
        let (cand_lo, cand_hi) = if cand_a.id() < cand_b.id() {
            (cand_a, cand_b)
        } else {
            (cand_b, cand_a)
        };
        assert!(cand_lo.id() < cand_hi.id());

        // Helper that enters view 3 on fast-only `fast_p` in view 2 from a fresh view-2 state.
        let make_fast_v3 = |base: &TestState,
                            fast_p: &Candidate<Sha256Digest>|
         -> (TestState, Vec<Output<PublicKey, Sha256Digest>>) {
            let mut s = base.clone();
            for &q in &peers {
                let _ = s.vote(q, Vote::Notarize(fast_p.clone()));
            }
            let out = s.certified(round2, fast_p.payload, true);
            assert_eq!(s.current_view(), View::new(3));
            (s, out)
        };

        // View 2: fast-only parent p (fast && certified, not notarized) enters view 3.
        let (state_hi, enter3_out) = make_fast_v3(&states[l3_idx], &cand_hi);
        assert!(
            enter3_out
                .iter()
                .any(|o| matches!(o, Output::Propose(ctx) if ctx.parent == (View::new(2), cand_hi.payload))),
            "R1 initially selects fast-only parent before view 2 closes another way"
        );

        // (a) Nullified(2) excludes fast-only parent so R1 falls back to lower public c1.
        let mut s_null = state_hi.clone();
        let _ = s_null.vote(peers[0], Vote::Nullified(round2));
        s_null.pending_propose = None;
        let out_n = s_null.vote(peers[1], Vote::Nullified(round2));
        assert!(s_null.is_nullified(View::new(2)));
        assert_eq!(s_null.find_r1_parent(View::new(3)), Some(c1.clone()));
        assert!(
            out_n.iter().any(
                |o| matches!(o, Output::Propose(ctx) if ctx.parent == (View::new(1), c1.payload))
            ),
            "R1 must fall back to public parent c1 when nullified(2) excludes fast-only parent"
        );

        // (b) Re-entry: once notarized(cand_hi) later holds, cand_hi becomes eligible again over c1.
        s_null.pending_propose = None;
        let _ = s_null.vote(peers[0], Vote::Notarized(cand_hi.clone()));
        let _ = s_null.vote(peers[1], Vote::Notarized(cand_hi.clone()));
        assert!(s_null.is_notarized(View::new(2), &cand_hi.id()));
        assert_eq!(s_null.find_r1_parent(View::new(3)), Some(cand_hi.clone()));

        // (c) Tie-break independent of Candidate::id() order: a notarized && certified sibling
        // beats a fast-only candidate whether its id sorts before or after the fast-only id.
        for (fast_p, pub_sib) in [(&cand_hi, &cand_lo), (&cand_lo, &cand_hi)] {
            let (mut s_other, _) = make_fast_v3(&states[l3_idx], fast_p);
            s_other.pending_propose = None;
            let _ = s_other.vote(peers[0], Vote::Notarized(pub_sib.clone()));
            let _ = s_other.vote(peers[1], Vote::Notarized(pub_sib.clone()));
            let _ = s_other.certified(round2, pub_sib.payload, true);
            assert_eq!(
                s_other.find_r1_parent(View::new(3)),
                Some(pub_sib.clone()),
                "notarized+certified sibling must beat fast-only parent regardless of id order"
            );
        }

        let assert_spent_build = |res: &[Output<PublicKey, Sha256Digest>], label: &str| {
            assert!(
                !res.iter().any(|o| matches!(o, Output::Relay { .. })),
                "{label}: no Relay"
            );
            assert!(
                !res.iter()
                    .any(|o| matches!(o, Output::Broadcast(Vote::Notarize(_)))),
                "{label}: no Notarize"
            );
            assert!(
                !res.iter().any(|o| matches!(o, Output::Propose(_))),
                "{label}: propose must not be called a second time in the same view: {res:?}"
            );
            assert!(
                has_broadcast(res, &Vote::Nullify(round3)),
                "{label}: spent proposal must trigger failed-build Nullify: {res:?}"
            );
        };

        // (d1) Nullified(2) excludes captured fast-only parent while Propose is pending.
        let mut s_pend_null = state_hi.clone();
        assert!(s_pend_null.pending_propose.is_some());
        let _ = s_pend_null.vote(peers[0], Vote::Nullified(round2));
        let _ = s_pend_null.vote(peers[1], Vote::Nullified(round2));
        let res_null = s_pend_null.proposed(View::new(3), Some(digest(64)));
        assert_spent_build(&res_null, "nullified view");

        // (d2) Sibling notarized + certified excludes captured fast-only parent while Propose is pending.
        let mut s_pend_sib = state_hi.clone();
        assert!(s_pend_sib.pending_propose.is_some());
        let _ = s_pend_sib.vote(peers[0], Vote::Notarized(cand_lo.clone()));
        let _ = s_pend_sib.vote(peers[1], Vote::Notarized(cand_lo.clone()));
        let _ = s_pend_sib.certified(round2, cand_lo.payload, true);
        let res_sib = s_pend_sib.proposed(View::new(3), Some(digest(65)));
        assert_spent_build(&res_sib, "sibling notarized+certified");

        // (d3) Floor moves to a sibling at parent.view() while Propose is pending: spent build, no retry.
        let mut s_pend_floor_eq = state_hi;
        assert!(s_pend_floor_eq.pending_propose.is_some());
        let _ = s_pend_floor_eq.statement(peers[0], Statement::Finalized(cand_lo.clone()));
        let _ = s_pend_floor_eq.statement(peers[1], Statement::Finalized(cand_lo.clone()));
        assert_eq!(s_pend_floor_eq.highest_finalized(), &cand_lo);
        let res_floor_eq = s_pend_floor_eq.proposed(View::new(3), Some(digest(66)));
        assert_spent_build(&res_floor_eq, "floor moved to sibling at parent.view()");

        // (d4) Floor moves strictly past parent.view() while Propose is pending: spent build, no retry.
        let mut s_pend_floor_past = states[l3_idx].clone();
        let _ = s_pend_floor_past.vote(peers[0], Vote::Nullified(round2));
        let enter_v3_on_c1 = s_pend_floor_past.vote(peers[1], Vote::Nullified(round2));
        assert!(enter_v3_on_c1.iter().any(
            |o| matches!(o, Output::Propose(ctx) if ctx.parent == (View::new(1), c1.payload))
        ));
        let _ = s_pend_floor_past.statement(peers[0], Statement::Finalized(cand_lo.clone()));
        let _ = s_pend_floor_past.statement(peers[1], Statement::Finalized(cand_lo.clone()));
        assert_eq!(s_pend_floor_past.highest_finalized(), &cand_lo);
        assert_eq!(s_pend_floor_past.current_view(), View::new(3));
        let res_floor_past = s_pend_floor_past.proposed(View::new(3), Some(digest(67)));
        assert_spent_build(&res_floor_past, "floor moved strictly past parent.view()");
    }

    #[test]
    fn test_summary_anchor_ignores_fast_only_and_keeps_public_parent() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));

        // View 1: public total parent c1 (notarized && certified, own Notarized(c1)).
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(71));
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Notarized(c1.clone()));
        let _ = states[0].certified(round1, c1.payload, true);
        assert_eq!(states[0].current_view(), View::new(2));
        assert_eq!(states[0].summary_priority_view(), View::new(1));

        // View 2: fast-only c2 (fast && certified, not notarized) leaves to cv = 3.
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(72));
        for p in [1u32, 2, 3] {
            let _ = states[0].vote(Participant::new(p), Vote::Notarize(c2.clone()));
        }
        let _ = states[0].certified(round2, c2.payload, true);
        assert_eq!(states[0].current_view(), View::new(3));
        assert!(states[0].is_fast(View::new(2), &c2.id()));
        assert!(!states[0].is_notarized(View::new(2), &c2.id()));

        // Summary anchor w* stays at view 1 (ignores fast-only view 2).
        assert_eq!(states[0].summary_priority_view(), View::new(1));
        let summary = states[0].build_summary();
        assert!(
            summary[0].statements().contains(&Statement::Notarized(c1)),
            "priority part must still carry grade-3 vote for public parent w* = 1"
        );

        // Once notarized(c2) holds, w* moves to view 2.
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c2.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Notarized(c2));
        assert_eq!(states[0].summary_priority_view(), View::new(2));
    }

    #[test]
    fn test_observer_compaction_keeps_fast_and_pruning_eviction() {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, 4);
        let epoch = Epoch::new(1);
        let genesis = Candidate::genesis(epoch, digest(0));
        let elector = RoundRobin::<commonware_cryptography::Sha256>::default()
            .build(fx.verifier.participants());
        let mut obs = State::new(epoch, fx.verifier, elector, genesis.clone());
        let _ = obs.end_replay();
        assert!(obs.me().is_none());

        // Observer latches Fast(c1) in cv = 1 with zero own votes, then exits to cv = 2 (compacting v1).
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(81));
        for p in [0u32, 1, 2] {
            let _ = obs.vote(Participant::new(p), Vote::Notarize(c1.clone()));
        }
        assert!(obs.is_fast(View::new(1), &c1.id()));
        assert!(obs.own_votes(View::new(1)).is_empty());
        let _ = obs.certified(round1, c1.payload, true);
        assert_eq!(obs.current_view(), View::new(2));
        assert!(
            obs.is_fast(View::new(1), &c1.id()),
            "compaction below cv must retain fast candidate even at an observer with no own votes"
        );

        // Future-view eviction is unchanged: pushing K + 1 views evicts the oldest future slot.
        let peer = Participant::new(1);
        let first_future = View::new(10);
        let budget = obs.future_view_budget() as u64;
        let _ = obs.vote(peer, Vote::Nullified(Round::new(epoch, first_future)));
        for offset in 1..=budget {
            let v = View::new(first_future.get() + offset);
            let _ = obs.vote(peer, Vote::Nullified(Round::new(epoch, v)));
        }
        assert!(!obs.views.contains_key(&first_future));

        // Pruning is unchanged: finalizing view 2 prunes view 1 and emits Pruned(2).
        let round2 = Round::new(epoch, View::new(2));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(82));
        let _ = obs.vote(Participant::new(0), Vote::Finalize(c2.clone(), Signature));
        let _ = obs.vote(Participant::new(1), Vote::Finalize(c2.clone(), Signature));
        let fin_out = obs.vote(Participant::new(2), Vote::Finalize(c2, Signature));
        assert!(
            fin_out
                .iter()
                .any(|o| matches!(o, Output::Pruned(v) if *v == View::new(2)))
        );
        assert!(!obs.views.contains_key(&View::new(1)));
    }

    #[test]
    fn test_journal_backed_notarize_reservations_survive_future_eviction() {
        let epoch = Epoch::new(1);
        let (states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(91));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(92));
        let c2_alt = Candidate::new(round2, View::new(1), c1.id(), digest(93));
        let c2_vol = Candidate::new(round2, View::new(1), c1.id(), digest(94));

        // Pick a follower of view 2 as the restarting subject node.
        let l2 = states[0].leader(View::new(2));
        let subject_idx = ((l2.get() as usize) + 1) % 4;
        let p_other1 = Participant::from_usize(((l2.get() as usize) + 2) % 4);
        let p_vol = Participant::from_usize(((l2.get() as usize) + 3) % 4);

        // Exercise both Record::Fast and Record::Echo journal-backed reservations across a crash
        // cut that restarts the subject in cv = 1 (below view 2).
        for use_fast in [true, false] {
            let mut node = State::new(
                epoch,
                states[subject_idx].scheme.clone(),
                states[subject_idx].elector.clone(),
                genesis.clone(),
            );
            // View 1 has Fast(c1) without Certified(1), so end_replay stays in cv = 1.
            let s1 = node.scheme.receipt_never([l2, p_other1, p_vol]).unwrap();
            node.replay(Record::Fast {
                candidate: c1.clone(),
                signers: s1,
            })
            .unwrap();
            if use_fast {
                let s2 = node
                    .scheme
                    .receipt_never([l2, p_other1, Participant::from_usize(subject_idx)])
                    .unwrap();
                node.replay(Record::Fast {
                    candidate: c2.clone(),
                    signers: s2,
                })
                .unwrap();
            } else {
                let trig = Certificate::new(4, [l2, p_other1]).unwrap();
                node.replay(Record::Echo {
                    candidate: c2.clone(),
                    triggers: trig,
                })
                .unwrap();
            }
            let _ = node.end_replay();
            assert_eq!(node.current_view(), View::new(1));

            // Add an ordinary volatile Notarize from p_vol in view 2 to confirm volatile slots
            // still evict normally.
            let _ = node.vote(p_vol, Vote::Notarize(c2_vol.clone()));

            // Evict view 2 from future_views for l2, p_other1, and p_vol by sending one vote in
            // view 2 (admitting view 2 into their empty future_views) plus K higher views
            // 3..=(2 + K).
            let budget = node.future_view_budget() as u64;
            for peer in [l2, p_other1, p_vol] {
                let dup_cand = if peer == p_vol {
                    c2_vol.clone()
                } else {
                    c2.clone()
                };
                let _ = node.vote(peer, Vote::Notarize(dup_cand));
                for v in 3..=(2 + budget) {
                    let r = Round::new(epoch, View::new(v));
                    let dummy =
                        Candidate::new(r, View::zero(), genesis.id(), digest(100 + v as u8));
                    let _ = node.vote(peer, Vote::Echo(dummy));
                }
            }

            // Before re-entering view 2, confirm ordinary volatile p_vol was evicted while durable
            // reservations (sv.notarize, cs.notarize, leader_proposal) survived eviction.
            assert!(
                !node.views[&View::new(2)].senders.contains_key(&p_vol),
                "use_fast={use_fast}: ordinary volatile future slot for p_vol must evict"
            );
            assert_eq!(
                node.views[&View::new(2)]
                    .leader_proposal
                    .as_ref()
                    .map(|(id, _)| *id),
                Some(c2.id()),
                "use_fast={use_fast}: leader_proposal must remain c2 after eviction"
            );
            for peer in [l2, p_other1] {
                assert!(
                    node.views[&View::new(2)].candidates[&c2.id()]
                        .notarize
                        .contains(&peer),
                    "use_fast={use_fast}: {peer} must remain in cs.notarize for c2 after eviction"
                );
            }

            // Re-enter view 2 (certify(c1) = true) so view 2 is current and no longer filtered by
            // the future-view budget.
            let _ = node.certified(round1, c1.payload, true);
            assert_eq!(node.current_view(), View::new(2));

            // Ordinary volatile p_vol was evicted, so a different Notarize from p_vol is accepted
            // without ConflictingNotarize.
            let vol_out = node.vote(p_vol, Vote::Notarize(c2_alt.clone()));
            assert!(
                !vol_out.iter().any(|o| matches!(
                    o,
                    Output::Block {
                        reason: BlockReason::ConflictingNotarize,
                        ..
                    }
                )),
                "use_fast={use_fast}: evicted volatile sender must not trigger ConflictingNotarize"
            );

            // Durable reservations for l2 and p_other1 survived eviction: a conflicting
            // Notarize(c2_alt) must block with ConflictingNotarize, never replace leader_proposal,
            // and never trigger Verify(c2_alt).
            for peer in [l2, p_other1] {
                let out = node.vote(peer, Vote::Notarize(c2_alt.clone()));
                assert!(
                    out.iter().any(|o| matches!(
                        o,
                        Output::Block {
                            sender,
                            reason: BlockReason::ConflictingNotarize
                        } if *sender == peer
                    )),
                    "use_fast={use_fast}: durable Notarize reservation for {peer} must survive eviction: {out:?}"
                );
                assert!(
                    !out.iter().any(|o| matches!(
                        o,
                        Output::Verify { candidate_id, .. } if *candidate_id == c2_alt.id()
                    )),
                    "use_fast={use_fast}: conflicting proposal must never trigger Verify"
                );
            }
            assert_eq!(
                node.views[&View::new(2)]
                    .leader_proposal
                    .as_ref()
                    .map(|(id, _)| *id),
                Some(c2.id()),
                "use_fast={use_fast}: leader_proposal must remain c2 after conflicting vote"
            );
        }
    }

    #[test]
    fn test_r1_runtime_lock_guard_on_replayed_finalize_without_exit() {
        let epoch = Epoch::new(1);
        let (states, genesis) = make_started_cluster(4, epoch);
        let round1 = Round::new(epoch, View::new(1));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(95));
        let l1 = states[0].leader(View::new(1));
        let l1_idx = l1.get() as usize;

        // Replay only an own Finalize(c1) without any exit record into leader(1).
        let mut locked = State::new(
            epoch,
            states[l1_idx].scheme.clone(),
            states[l1_idx].elector.clone(),
            genesis,
        );
        locked
            .replay(Record::Vote(Vote::Finalize(c1, Signature)))
            .unwrap();

        // end_replay stays in cv = 1, must NOT panic, and must NOT request Propose.
        let end_out = locked.end_replay();
        assert_eq!(locked.current_view(), View::new(1));
        assert!(
            !end_out.iter().any(|o| matches!(o, Output::Propose(_))),
            "locked leader must not emit Output::Propose in view 1: {end_out:?}"
        );

        // proposed() also returns early without panicking or emitting Notarize when locked.
        locked.pending_propose = Some((View::new(1), locked.highest_finalized().clone()));
        let prop_out = locked.proposed(View::new(1), Some(digest(96)));
        assert!(
            prop_out.is_empty(),
            "locked leader proposed() must return early with no outputs: {prop_out:?}"
        );
        assert!(
            !locked
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Notarize(_)))
        );
    }

    #[test]
    fn test_r2_withholds_verify_after_certify_requested_in_view() {
        let epoch = Epoch::new(1);
        let (mut states, genesis) = make_started_cluster(4, epoch); // Q = 3, W = 2
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(97));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(98));

        // Pick a follower of view 2.
        let l2 = states[0].leader(View::new(2));
        let f_idx = ((l2.get() as usize) + 1) % 4;
        let peers_for_v2: Vec<Participant> = (0..4usize)
            .filter(|&i| i != f_idx)
            .map(Participant::from_usize)
            .collect();

        // 1. Follower f_idx reaches Q1(c1) in cv = 1 and latches fast(c1) with certify(1) pending.
        let mut cert1_req = false;
        for peer in &peers_for_v2 {
            for o in states[f_idx].vote(*peer, Vote::Notarize(c1.clone())) {
                if matches!(o, Output::Certify { round, payload } if round == round1 && payload == c1.payload)
                {
                    cert1_req = true;
                }
            }
        }
        assert!(cert1_req);
        assert!(states[f_idx].is_fast(View::new(1), &c1.id()));
        assert_eq!(states[f_idx].current_view(), View::new(1));

        // 2. While still in cv = 1, Q = 3 peer Notarize(c2) votes arrive for view 2, requesting
        // Output::Certify(2, c2.payload).
        let mut cert2_req = false;
        for peer in &peers_for_v2 {
            for o in states[f_idx].vote(*peer, Vote::Notarize(c2.clone())) {
                if matches!(o, Output::Certify { round, payload } if round == round2 && payload == c2.payload)
                {
                    cert2_req = true;
                }
            }
        }
        assert!(
            cert2_req,
            "Q1(c2) above cv must emit Output::Certify(2, c2)"
        );
        assert_eq!(states[f_idx].current_view(), View::new(1));

        // 3. certify(1, c1) returns true -> enters cv = 2, casts Echo(c2) and Notarized(c2),
        // latches fast(c2), and MUST NOT emit Output::Verify for view 2.
        let enter2_out = states[f_idx].certified(round1, c1.payload, true);
        assert_eq!(states[f_idx].current_view(), View::new(2));
        assert!(
            !enter2_out
                .iter()
                .any(|o| matches!(o, Output::Verify { context, .. } if context.round == round2)),
            "evaluate_r2 must withhold Output::Verify once Certify was requested for view 2: {enter2_out:?}"
        );
        assert!(states[f_idx].is_fast(View::new(2), &c2.id()));
        assert!(
            states[f_idx]
                .own_votes(View::new(2))
                .contains(&Vote::Echo(c2.clone()))
        );
        assert!(
            states[f_idx]
                .own_votes(View::new(2))
                .contains(&Vote::Notarized(c2.clone()))
        );
        assert!(
            !states[f_idx]
                .own_votes(View::new(2))
                .iter()
                .any(|v| matches!(v, Vote::Notarize(_)))
        );

        // 4. certify(2, c2) returns true -> casts Finalize(c2) and advances to cv = 3.
        let fin2_out = states[f_idx].certified(round2, c2.payload, true);
        assert_eq!(states[f_idx].current_view(), View::new(3));
        assert!(has_broadcast(&fin2_out, &Vote::Finalize(c2, Signature)));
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
        for k in 0..MAX_ECHO_PER_SENDER as u8 {
            let ck = Candidate::new(round1, View::zero(), genesis.id(), digest(10 + k));
            let out = states[0].vote(Participant::new(1), Vote::Echo(ck));
            assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
        }
        let extra_echo = Candidate::new(round1, View::zero(), genesis.id(), digest(99));
        let out = states[0].vote(Participant::new(1), Vote::Echo(extra_echo.clone()));
        assert!(out.is_empty());
        assert!(
            !states[0].views[&View::new(1)]
                .candidates
                .contains_key(&extra_echo.id())
        );

        // 8 distinct Notarized candidates counted, 9th silently dropped (no Block, not counted).
        for k in 0..MAX_NOTARIZED_PER_SENDER as u8 {
            let ck = Candidate::new(round1, View::zero(), genesis.id(), digest(50 + k));
            let out = states[0].vote(Participant::new(2), Vote::Notarized(ck));
            assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
        }
        let extra_not = Candidate::new(round1, View::zero(), genesis.id(), digest(199));
        let out = states[0].vote(Participant::new(2), Vote::Notarized(extra_not.clone()));
        assert!(out.is_empty());
        assert!(
            !states[0].views[&View::new(1)]
                .candidates
                .contains_key(&extra_not.id())
        );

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
        assert!(has_broadcast(&out, &Vote::Finalize(c1.clone(), Signature)));
        // Fast exit leaves view 1 immediately upon fast(c1) && certified(c1).
        assert_eq!(states[0].current_view(), View::new(2));

        // Defensive replay of own Finalize(c1) without an exit record keeps the node in view 1
        // with its lock set, exercising the in-view lock guards directly.
        let mut locked = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis,
        );
        locked
            .replay(Record::Vote(Vote::Notarize(c1.clone())))
            .unwrap();
        locked
            .replay(Record::Vote(Vote::Finalize(c1, Signature)))
            .unwrap();
        let _ = locked.end_replay();
        assert_eq!(locked.current_view(), View::new(1));

        // Timeout t_a while locked does NOT send Nullify, but DOES emit summary.
        let out = locked.timeout(View::new(1), TimeoutReason::Advance);
        assert!(!has_broadcast(&out, &Vote::Nullify(round)));
        assert!(out.iter().any(|o| matches!(o, Output::BroadcastBatch(_))));

        // W Notarize(c2) while locked does NOT send Echo(c2).
        let _ = locked.vote(Participant::new(2), Vote::Notarize(c2.clone()));
        let out = locked.vote(Participant::new(3), Vote::Notarize(c2.clone()));
        assert!(!has_broadcast(&out, &Vote::Echo(c2.clone())));

        // R4 and R6 have no lock check.
        let _ = locked.vote(Participant::new(2), Vote::Notarized(c2.clone()));
        let out = locked.vote(Participant::new(3), Vote::Notarized(c2.clone()));
        assert!(has_broadcast(&out, &Vote::Notarized(c2)));

        let _ = locked.vote(Participant::new(2), Vote::Nullified(round));
        let out = locked.vote(Participant::new(3), Vote::Nullified(round));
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
        let out = states[f_idx].timeout(View::new(1), TimeoutReason::Advance);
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

        // Future-view budget K = max(16, n).
        let budget = states[0].future_view_budget();
        let peer = Participant::new(3);
        for v in 2..=30u64 {
            let _ = states[0].vote(peer, Vote::Nullified(Round::new(epoch, View::new(v))));
        }
        assert_eq!(states[0].future_views[&peer].len(), budget);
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
    fn test_future_view_budget_scales_with_committee_size_n19() {
        let epoch = Epoch::new(0);
        let (mut states, genesis) = make_started_cluster(19, epoch);
        let peer = Participant::new(1);
        assert_eq!(states[0].current_view(), View::new(1));
        assert_eq!(states[0].future_view_budget(), 19);

        // Send Notarized votes for 19 consecutive future views (2..=20) from one sender.
        // With K = max(16, 19) = 19, all 19 views must be held with no eviction.
        let mut parent_v = View::zero();
        let mut parent_id = genesis.id();
        let mut cands = Vec::new();
        for v_num in 2..=20u64 {
            let v = View::new(v_num);
            let c = Candidate::new(
                Round::new(epoch, v),
                parent_v,
                parent_id,
                digest(v_num as u8),
            );
            let _ = states[0].vote(peer, Vote::Notarized(c.clone()));
            parent_v = v;
            parent_id = c.id();
            cands.push(c);
        }
        assert_eq!(
            states[0].future_views[&peer].len(),
            19,
            "at n = 19, all 19 consecutive future views must be held without eviction"
        );
        assert_eq!(
            *states[0].future_views[&peer].first().unwrap(),
            View::new(2),
            "view 2 must not be evicted before the 20th future view"
        );
        assert_eq!(
            *states[0].future_views[&peer].last().unwrap(),
            View::new(20)
        );
        for c in &cands {
            assert!(
                states[0]
                    .views
                    .get(&c.view())
                    .is_some_and(|vs| vs.candidates.contains_key(&c.id())),
                "candidate tuple for v{} must still be held",
                c.view().get()
            );
        }

        // The 20th future view (v = 21) evicts the lowest held future view (v = 2).
        let c21 = Candidate::new(
            Round::new(epoch, View::new(21)),
            parent_v,
            parent_id,
            digest(21),
        );
        let _ = states[0].vote(peer, Vote::Notarized(c21));
        assert_eq!(states[0].future_views[&peer].len(), 19);
        assert_eq!(
            *states[0].future_views[&peer].first().unwrap(),
            View::new(3),
            "20th future view must evict the lowest held view (v2)"
        );
        assert_eq!(
            *states[0].future_views[&peer].last().unwrap(),
            View::new(21)
        );
        assert!(
            !states[0].views.contains_key(&View::new(2)),
            "evicted volatile view 2 must be removed"
        );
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

        // Full journal replay restores Fast + Certified and advances cv to view 2.
        let mut restarted_full = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            genesis.clone(),
        );
        for rec in &journal {
            restarted_full.replay(rec.clone()).unwrap();
        }
        let _ = restarted_full.end_replay();
        assert_eq!(restarted_full.current_view(), View::new(2));

        // Replaying own vote records without the Fast exit record keeps cv at view 1 with the
        // lock restored, and the lock guard prevents Echo(c2) on W = 2 fresh peer Notarize(c2).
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

        // Configured floor is c2 (view 2) while the journal holds Finalized(c2), Finalized(c5), and Finalized(c8).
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
        // Strictly above configured floor (v2): c5 and c8 re-reported, NOT c2.
        assert_eq!(reported_views, vec![View::new(5), View::new(8)]);
        assert_eq!(node.highest_finalized(), &c8);
        assert_eq!(node.current_view(), View::new(9));

        // Higher configured floor (c8) ignores older journal Finalized(c2) and never moves down.
        let mut higher = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            c8.clone(),
        );
        higher
            .replay(Record::Finalized {
                candidate: c2,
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
                .timeout(View::new(2), TimeoutReason::Advance)
                .is_empty()
        );

        // t_l with leader proposal already held does NOT Nullify (still emits summary).
        let _ = states[f_idx].vote(leader1, Vote::Notarize(c1));
        let out = states[f_idx].timeout(View::new(1), TimeoutReason::Leader);
        assert!(!has_broadcast(&out, &Vote::Nullify(round1)));

        // t_a casts Nullify when unlocked, and a second t_a does not send a duplicate Nullify.
        let out1 = states[f_idx].timeout(View::new(1), TimeoutReason::Advance);
        assert!(has_broadcast(&out1, &Vote::Nullify(round1)));
        let out2 = states[f_idx].timeout(View::new(1), TimeoutReason::Advance);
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
        let _ = s.timeout(View::new(1), TimeoutReason::Advance);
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

        // Push higher views from peer 3 beyond its future-view budget -> evicts views 2 and 3.
        let budget = states[0].future_view_budget() as u64;
        for v in 4..=(4 + budget) {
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
    fn test_f1_r7_runs_for_jumped_over_view() {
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
    fn test_f2_r7_runs_at_end_replay_for_view_below_cv() {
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
    fn test_f3_statement_floor_reevaluates_r1_and_r2_without_entering_view() {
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
    fn test_f4_certify_false_before_entry_and_on_replay_triggers_nullify() {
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
    fn test_f0_view_max_does_not_panic() {
        let epoch = Epoch::new(0);
        for n in [2u32, 3] {
            let (mut states, genesis) = make_started_cluster(n, epoch);
            let c_max = Candidate::new(
                Round::new(epoch, View::new(u64::MAX)),
                View::zero(),
                genesis.id(),
                digest(9),
            );
            let _ = states[0].statement(Participant::new(1), Statement::Finalized(c_max));
            assert_eq!(states[0].current_view(), View::new(1));

            for p in 1..n {
                let _ = states[0].vote(
                    Participant::new(p),
                    Vote::Nullified(Round::new(epoch, View::new(u64::MAX))),
                );
            }
            assert_eq!(states[0].current_view(), View::new(1));
        }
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

        // R2 ancestry check: leader proposes on genesis across 2000 nullified views.
        // Repeated evaluations must not rescan O(window) nullified views.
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
        sf.r2_nullified_scan_steps = 0;
        let out = sf.vote(leader, Vote::Notarize(prop));
        assert!(out.iter().any(|o| matches!(o, Output::Verify { .. })));
        assert!(
            sf.r2_nullified_scan_steps <= 32,
            "R2 nullified check did {} scan steps across window={}",
            sf.r2_nullified_scan_steps,
            len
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
    fn test_f1_statement_finality_survives_compaction_and_rearrival() {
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
    fn test_f2_statement_finality_maps_bounded_under_eviction_flood() {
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
        let budget = x.future_view_budget();
        assert!(
            aux <= 4 * 4 + 2 * budget + 16,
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
            // eviction (K = max(16, n)), statement eviction (4/sender), and re-arrival all overlap.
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
    fn test_configured_floor_not_reported_on_lower_floor_restart() {
        let epoch = Epoch::new(0);
        let (states, genesis) = make_cluster(4, epoch);
        let c5 = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::zero(),
            genesis.id(),
            digest(5),
        );

        let mut first = State::new(
            epoch,
            states[0].scheme.clone(),
            states[0].elector.clone(),
            c5.clone(),
        );
        let out = first.end_replay();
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
            !out.iter()
                .any(|o| matches!(o, Output::Report(Activity::Finalization(_)))),
            "configured floor must never be re-reported as Activity::Finalization on lower-floor restart"
        );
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
            let mut seen_b0: BTreeSet<View> = BTreeSet::new();

            // Run enough ticks to wrap the pass start across the full ring.
            let ticks = max_allowed_gap * 25;
            for tick in 0..ticks {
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
                let tail_gap = ticks - last_seen[&v];
                assert!(
                    tail_gap <= max_allowed_gap,
                    "rest item view {v} was not re-sent within {max_allowed_gap} ticks at end (tail_gap={tail_gap})"
                );
            }
            assert_eq!(
                seen_b0.len(),
                rest_len,
                "batch-0-only receiver must still observe every rotating rest item"
            );
        }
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
                    Some(
                        signers
                            .receipt_signers()
                            .unwrap()
                            .iter()
                            .map(|p| p.get())
                            .collect(),
                    )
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
                    Some(
                        signers
                            .receipt_signers()
                            .unwrap()
                            .iter()
                            .map(|p| p.get())
                            .collect(),
                    )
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
                if *candidate == c1 && signers.receipt_signers().unwrap().iter().map(|p| p.get()).collect::<Vec<_>>() == vec![1, 2, 3]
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
                if *candidate == d1 && signers.receipt_signers().unwrap().iter().map(|p| p.get()).collect::<Vec<_>>() == vec![1, 2, 3, 4, 5]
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
    fn test_statement_notarized_latch_advances_view_without_adoption() {
        let epoch = Epoch::new(0);
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));

        // Part A: n = 7 (Q = 5, W = 3). While in cv = 1, node 0 buffers Q1(c2) in future view 2
        // (which requests Certify without setting fast(c2)) and receives certified(c2, true), plus
        // Notarized(c2) from peers 1 and 2 (N = 2 < W, still in cv = 1). Two Finalized(c3)
        // statements (parent c2) from peers 3 and 4 keep F = 2 < W and FV = 2 < Q (no floor
        // adoption) while lifting N(c2) to W (triggering own Notarized(c2)) and then Q = 5. The
        // second statement must latch Record::Notarized(c2) and advance cv to 3 in the same call.
        let round3 = Round::new(epoch, View::new(3));
        let (mut states, genesis) = make_started_cluster(7, epoch);
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(161));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(162));
        let c3 = Candidate::new(round3, View::new(2), c2.id(), digest(166));

        for p in [1u32, 2, 3, 4, 5] {
            let _ = states[0].vote(Participant::new(p), Vote::Notarize(c2.clone()));
        }
        assert!(!states[0].is_fast(View::new(2), &c2.id()));
        let _ = states[0].certified(round2, c2.payload, true);
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c2.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Notarized(c2.clone()));
        assert_eq!(states[0].current_view(), View::new(1));
        assert_eq!(states[0].highest_finalized(), &genesis);
        assert!(!states[0].is_notarized(View::new(2), &c2.id()));

        let out3 = states[0].statement(Participant::new(3), Statement::Finalized(c3.clone()));
        assert_eq!(states[0].current_view(), View::new(1));
        assert!(!out3.iter().any(|o| matches!(o, Output::Entered { .. })));

        let out4 = states[0].statement(Participant::new(4), Statement::Finalized(c3));
        assert_eq!(
            states[0].highest_finalized(),
            &genesis,
            "F = 2 < W and FV = 2 < Q must not adopt a new floor"
        );
        assert!(
            out4.iter().any(|o| matches!(
                o,
                Output::Record(Record::Notarized { candidate, signers })
                    if *candidate == c2
                        && signers.signers().iter().map(|p| p.get()).collect::<Vec<_>>()
                            == vec![0, 1, 2, 3, 4]
            )),
            "second statement must latch Record::Notarized(c2) with staters 3 and 4: {out4:?}"
        );
        assert!(
            out4.iter()
                .any(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(3))),
            "completing N(c2) = Q for an already certified candidate must emit Entered(3) in the same call: {out4:?}"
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

    #[test]
    fn test_statement_does_not_set_fast_latch_while_latching_notarized() {
        let epoch = Epoch::new(0);
        let round1 = Round::new(epoch, View::new(1));
        let round2 = Round::new(epoch, View::new(2));
        let (mut states, genesis) = make_started_cluster(7, epoch); // Q = 5, W = 3
        let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(171));
        let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(172));

        // Deliver 4 < Q first-hand Notarize(c1) votes in cv = 1: R3 casts own Echo(c1), Q2(c1)
        // triggers own Notarized(c1), while |Notarize(c1)| = 4 < Q so fast(c1) must stay false.
        for peer in [1u32, 2, 3, 4] {
            let out = states[0].vote(Participant::new(peer), Vote::Notarize(c1.clone()));
            assert!(
                !out.iter()
                    .any(|o| matches!(o, Output::Record(Record::Fast { .. }))),
                "fewer than Q Notarize votes must not emit Record::Fast"
            );
        }
        assert!(!states[0].is_fast(View::new(1), &c1.id()));
        assert!(!states[0].is_notarized(View::new(1), &c1.id()));

        // Add Notarized(c1) from peers 1 and 2 (N(c1) = {0, 1, 2} = 3 < Q) and c2's tuple.
        let _ = states[0].vote(Participant::new(1), Vote::Notarized(c1.clone()));
        let _ = states[0].vote(Participant::new(2), Vote::Notarized(c1.clone()));
        let _ = states[0].vote(Participant::new(5), Vote::Notarized(c2.clone()));

        // Peer 5's Finalized(c2) lifts N(c1) to 4 < Q without touching Q1(c1).
        let out5 = states[0].statement(Participant::new(5), Statement::Finalized(c2.clone()));
        assert!(
            !out5
                .iter()
                .any(|o| matches!(o, Output::Record(Record::Fast { .. }))),
            "Finalized statement must not emit Record::Fast"
        );
        assert!(!states[0].is_fast(View::new(1), &c1.id()));
        assert!(!states[0].is_notarized(View::new(1), &c1.id()));
        assert_eq!(states[0].current_view(), View::new(1));

        // Peer 6's Finalized(c2) completes N(c1) = {0, 1, 2, 5, 6} = Q = 5 while |Notarize(c1)|
        // remains 4 < Q and |F(c1)| = 2 < W. Must latch Record::Notarized(c1) and request
        // Certify(c1), with NO Record::Fast and NO fast exit.
        let out6 = states[0].statement(Participant::new(6), Statement::Finalized(c2));
        assert!(
            !out6
                .iter()
                .any(|o| matches!(o, Output::Record(Record::Fast { .. }))),
            "statement completing N(c1) = Q with |Notarize(c1)| < Q must not emit Record::Fast: {out6:?}"
        );
        assert!(
            !states[0].is_fast(View::new(1), &c1.id()),
            "fast(c1) must stay false when |Notarize(c1)| < Q"
        );
        assert!(
            out6.iter().any(|o| matches!(
                o,
                Output::Record(Record::Notarized { candidate, signers })
                    if *candidate == c1
                        && signers.signers().iter().any(|p| p == Participant::new(5))
                        && signers.signers().iter().any(|p| p == Participant::new(6))
            )),
            "statement completing N(c1) = Q must latch Record::Notarized(c1) listing staters: {out6:?}"
        );
        assert!(states[0].is_notarized(View::new(1), &c1.id()));
        assert!(
            out6.iter().any(|o| matches!(
                o,
                Output::Certify { round, payload } if *round == round1 && *payload == c1.payload
            )),
            "notarized(c1) must request Certify"
        );
        assert!(
            !out6.iter().any(|o| matches!(o, Output::Entered { .. })),
            "uncertified notarized(c1) must not leave the view"
        );
        assert_eq!(states[0].current_view(), View::new(1));
        assert_eq!(states[0].highest_finalized(), &genesis);
        states[0].assert_statement_finality_bounds();
    }

    mod signed_finalize {
        use super::*;
        use crate::simplex::{
            types::{Activity, Finalization},
            unsigned::scheme::{
                Certificate, Finalizer, Signed, ed25519 as u_ed25519, signed_ed25519_fixture,
            },
        };
        use commonware_codec::{Decode, DecodeExt, Encode, FixedSize, Read, ReadExt, Write};
        use commonware_cryptography::{
            PublicKey as PublicKeyTrait, Sha256,
            certificate::Scoped,
            ed25519::{PublicKey, Signature as EdSig},
        };
        use commonware_parallel::{Sequential, Strategy};
        use rand_core::CryptoRng;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        const NS: &[u8] = b"state_signed_finalize_tests";

        type SignedEd = Signed<u_ed25519::Scheme>;
        type SignedScheme = Scheme<PublicKey, SignedEd>;
        type SignedState =
            State<PublicKey, Sha256Digest, RoundRobinElector<SignedScheme>, SignedEd>;
        type SignedCluster = (
            Vec<SignedState>,
            Vec<SignedScheme>,
            SignedScheme,
            Candidate<Sha256Digest>,
        );

        fn make_signed_cluster(n: u32, epoch: Epoch) -> SignedCluster {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, n);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let states = fx
                .schemes
                .iter()
                .map(|s| {
                    let elector = RoundRobin::<Sha256>::default().build(s.participants());
                    let mut st = State::with_floor(
                        epoch,
                        s.clone(),
                        elector,
                        Floor::Genesis(genesis_payload),
                    );
                    let _ = st.end_replay();
                    st
                })
                .collect();
            (states, fx.schemes, fx.verifier, genesis)
        }

        fn sign_finalize(
            scheme: &Scheme<PublicKey, SignedEd>,
            cand: &Candidate<Sha256Digest>,
        ) -> EdSig {
            scheme.finalizer().sign(&cand.id()).expect("signer signs")
        }

        fn corrupt_sig(sig: &EdSig) -> EdSig {
            let mut bytes = sig.encode().to_vec();
            bytes[0] ^= 0xFF;
            EdSig::decode(bytes::Bytes::from(bytes))
                .expect("corrupted 64 bytes decode as ed25519 sig")
        }

        /// Wrapper finalizer that counts every call to `verify`.
        #[derive(Clone, Debug)]
        struct CountingFinalizer {
            inner: SignedEd,
            verifies: Arc<AtomicUsize>,
        }

        impl crate::simplex::unsigned::scheme::sealed::Sealed for CountingFinalizer {}

        impl Finalizer for CountingFinalizer {
            type Signature = EdSig;
            type Certificate = <SignedEd as Finalizer>::Certificate;
            type FloorAnchor<P: PublicKeyTrait, D: Digest> = Finalization<Scheme<P, Self>, D>;
            const TRANSFER: crate::simplex::scheme::Transfer =
                crate::simplex::scheme::Transfer::Finalizations;

            fn can_sign(&self) -> bool {
                self.inner.can_sign()
            }
            fn sign(&self, id: &Id) -> Option<Self::Signature> {
                self.inner.sign(id)
            }
            fn verify(&self, signer: Participant, id: &Id, signature: &Self::Signature) -> bool {
                self.verifies.fetch_add(1, Ordering::SeqCst);
                self.inner.verify(signer, id, signature)
            }
            fn assemble<I>(&self, votes: I) -> Option<Self::Certificate>
            where
                I: Iterator<Item = (Participant, Self::Signature)> + Send,
            {
                self.inner.assemble(votes)
            }
            fn verify_certificate<R: CryptoRng>(
                &self,
                rng: &mut R,
                id: &Id,
                certificate: &Self::Certificate,
                strategy: &impl Strategy,
            ) -> bool {
                self.verifies.fetch_add(1, Ordering::SeqCst);
                self.inner
                    .verify_certificate(rng, id, certificate, strategy)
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
                unimplemented!("only Genesis used in counting test")
            }
            fn floor_anchor_view<P: PublicKeyTrait, D: Digest>(
                anchor: &Self::FloorAnchor<P, D>,
            ) -> View {
                anchor.proposal.round.view()
            }
        }

        /// Signature wrapper with an extra tag byte to produce two distinct valid signatures
        /// from one sender for the same candidate (non-deterministic signature semantics).
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        struct TaggedSig(EdSig, u8);

        impl FixedSize for TaggedSig {
            const SIZE: usize = EdSig::SIZE + u8::SIZE;
        }
        impl Write for TaggedSig {
            fn write(&self, writer: &mut impl bytes::BufMut) {
                self.0.write(writer);
                self.1.write(writer);
            }
        }
        impl Read for TaggedSig {
            type Cfg = ();
            fn read_cfg(
                reader: &mut impl commonware_codec::Buf,
                _: &(),
            ) -> Result<Self, commonware_codec::Error> {
                Ok(Self(EdSig::read(reader)?, u8::read(reader)?))
            }
        }

        #[derive(Clone, Debug)]
        struct NonDetFinalizer {
            inner: SignedEd,
            verifies: Arc<AtomicUsize>,
        }

        impl crate::simplex::unsigned::scheme::sealed::Sealed for NonDetFinalizer {}

        impl Finalizer for NonDetFinalizer {
            type Signature = TaggedSig;
            type Certificate = <SignedEd as Finalizer>::Certificate;
            type FloorAnchor<P: PublicKeyTrait, D: Digest> = Finalization<Scheme<P, Self>, D>;
            const TRANSFER: crate::simplex::scheme::Transfer =
                crate::simplex::scheme::Transfer::Finalizations;

            fn can_sign(&self) -> bool {
                self.inner.can_sign()
            }
            fn sign(&self, id: &Id) -> Option<Self::Signature> {
                Some(TaggedSig(self.inner.sign(id)?, 0))
            }
            fn verify(&self, signer: Participant, id: &Id, signature: &Self::Signature) -> bool {
                self.verifies.fetch_add(1, Ordering::SeqCst);
                self.inner.verify(signer, id, &signature.0)
            }
            fn assemble<I>(&self, votes: I) -> Option<Self::Certificate>
            where
                I: Iterator<Item = (Participant, Self::Signature)> + Send,
            {
                self.inner.assemble(votes.map(|(p, s)| (p, s.0)))
            }
            fn verify_certificate<R: CryptoRng>(
                &self,
                rng: &mut R,
                id: &Id,
                certificate: &Self::Certificate,
                strategy: &impl Strategy,
            ) -> bool {
                self.verifies.fetch_add(1, Ordering::SeqCst);
                self.inner
                    .verify_certificate(rng, id, certificate, strategy)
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
                unimplemented!("only Genesis used in non-det test")
            }
            fn floor_anchor_view<P: PublicKeyTrait, D: Digest>(
                anchor: &Self::FloorAnchor<P, D>,
            ) -> View {
                anchor.proposal.round.view()
            }
        }

        #[test]
        fn test_signed_valid_counts_assembles_verifies_and_rejects_tampered() {
            let epoch = Epoch::new(1);
            let (mut states, schemes, verifier, genesis) = make_signed_cluster(4, epoch);
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(11),
            );
            let sig1 = sign_finalize(&schemes[1], &c1);
            let sig2 = sign_finalize(&schemes[2], &c1);
            let sig3 = sign_finalize(&schemes[3], &c1);

            // Q - 1 valid votes plus one invalid vote give NO finality and block the bad sender.
            let out1 = states[0].vote(Participant::new(1), Vote::Finalize(c1.clone(), sig1));
            assert!(!out1.iter().any(|o| matches!(o, Output::Block { .. })));
            assert!(!states[0].is_finalized(View::new(1), &c1.id()));

            let out2 = states[0].vote(Participant::new(2), Vote::Finalize(c1.clone(), sig2));
            assert!(!out2.iter().any(|o| matches!(o, Output::Block { .. })));
            assert!(!states[0].is_finalized(View::new(1), &c1.id()));

            let bad_out = states[0].vote(
                Participant::new(3),
                Vote::Finalize(c1.clone(), corrupt_sig(&sig3)),
            );
            assert!(bad_out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::InvalidSignature,
                } if *sender == Participant::new(3)
            )));
            assert!(!states[0].is_finalized(View::new(1), &c1.id()));
            assert!(
                !bad_out
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );

            // Third valid vote reaches Q=3, assembles certificate, journals it, and reports it.
            let out3 = states[0].vote(Participant::new(3), Vote::Finalize(c1.clone(), sig3));
            assert!(states[0].is_finalized(View::new(1), &c1.id()));
            let rec_pos = out3
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Finalized { signers, .. }) if signers.is_finalization()))
                .expect("Finalized record carrying certificate emitted");
            let rep_pos = out3
                .iter()
                .position(|o| matches!(o, Output::Report(Activity::Finalization(_))))
                .expect("Activity::Finalization reported");
            assert!(rec_pos < rep_pos, "record must precede report");

            let fin = out3
                .iter()
                .find_map(|o| match o {
                    Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                    _ => None,
                })
                .unwrap();

            // Verifies through public Finalization::verify and Scoped.
            let mut rng = test_rng();
            assert!(fin.verify(&mut rng, &verifier, &Sequential));
            let scoped = Scoped::verifier(Arc::new(verifier.clone()));
            assert!(fin.verify(&mut rng, &scoped, &Sequential));

            // Tampered parent_id or different candidate does not verify.
            let (_, inner) = fin.certificate.as_finalization().expect("real certificate");
            let wrong_parent = Finalization::<Scheme<PublicKey, SignedEd>, Sha256Digest> {
                proposal: fin.proposal.clone(),
                certificate: Certificate::finalization(Id::new(digest(99)), inner.clone()),
            };
            assert!(!wrong_parent.verify(&mut rng, &verifier, &Sequential));

            let mut wrong_payload = fin.clone();
            wrong_payload.proposal.payload = digest(98);
            assert!(!wrong_payload.verify(&mut rng, &verifier, &Sequential));
        }

        #[test]
        fn test_signed_wrong_epoch_untracked_and_budget_drop_without_block() {
            let epoch = Epoch::new(5);
            let (mut states, schemes, _verifier, genesis) = make_signed_cluster(4, epoch);
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(1),
            );
            let bad_sig = corrupt_sig(&sign_finalize(&schemes[1], &c1));

            // Wrong epoch + bad signature -> dropped silently, NO block.
            let wrong_ep = Candidate::new(
                Round::new(Epoch::new(6), View::new(1)),
                View::zero(),
                Id::ZERO,
                digest(1),
            );
            let out = states[0].vote(
                Participant::new(1),
                Vote::Finalize(wrong_ep, bad_sig.clone()),
            );
            assert!(
                out.is_empty(),
                "wrong epoch bad sig must not block: {out:?}"
            );

            // View 0 (at floor) + bad signature -> dropped silently, NO block.
            let out = states[0].vote(
                Participant::new(1),
                Vote::Finalize(genesis, bad_sig.clone()),
            );
            assert!(out.is_empty(), "view 0 bad sig must not block: {out:?}");

            // Finalize view 1, then send bad signature for view 1 (at floor) -> dropped without block.
            for p in [1usize, 2, 3] {
                let sig = sign_finalize(&schemes[p], &c1);
                let _ = states[0].vote(Participant::from_usize(p), Vote::Finalize(c1.clone(), sig));
            }
            assert_eq!(states[0].highest_finalized().view(), View::new(1));
            let out = states[0].vote(
                Participant::new(2),
                Vote::Finalize(c1.clone(), bad_sig.clone()),
            );
            assert!(out.is_empty(), "at-floor bad sig must not block: {out:?}");

            // Fill sender 1's future-view budget K with views 10..(10 + K) (cv = 2).
            let budget = states[0].future_view_budget() as u64;
            for v in 10..(10 + budget) {
                let _ = states[0].vote(
                    Participant::new(1),
                    Vote::Nullified(Round::new(epoch, View::new(v))),
                );
            }
            // View 5 is above cv=2 and below min_view=10, so budget drops it without verifying or blocking.
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::new(1),
                c1.id(),
                digest(5),
            );
            let out = states[0].vote(Participant::new(1), Vote::Finalize(c5, bad_sig.clone()));
            assert!(
                out.is_empty(),
                "below-budget future view bad sig must not block: {out:?}"
            );

            // View 30 > max_view=25 when sender 1's future slots are full is dropped without
            // verifying, blocking, or evicting view 10.
            let c30 = Candidate::new(
                Round::new(epoch, View::new(30)),
                View::new(1),
                c1.id(),
                digest(30),
            );
            let out = states[0].vote(
                Participant::new(1),
                Vote::Finalize(c30.clone(), bad_sig.clone()),
            );
            assert!(
                out.is_empty(),
                "full future-view budget must drop Finalize without blocking: {out:?}"
            );
            assert!(
                states[0].future_views[&Participant::new(1)].contains(&View::new(10)),
                "unadmitted future Finalize must not evict an existing future view"
            );
            assert!(
                !states[0].future_views[&Participant::new(1)].contains(&View::new(30)),
                "unadmitted future Finalize must not be inserted into future_views"
            );

            // An already-admitted future slot (view 20) with a bad signature blocks for
            // InvalidSignature without evicting any slot.
            let c20 = Candidate::new(
                Round::new(epoch, View::new(20)),
                View::new(1),
                c1.id(),
                digest(20),
            );
            let out = states[0].vote(Participant::new(1), Vote::Finalize(c20, bad_sig.clone()));
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::InvalidSignature,
                } if *sender == Participant::new(1)
            )));
            assert!(states[0].future_views[&Participant::new(1)].contains(&View::new(10)));

            // A sender with a free future-view slot sending a bad signature blocks for
            // InvalidSignature without inserting the view into future_views.
            let out = states[0].vote(Participant::new(2), Vote::Finalize(c30, bad_sig));
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::InvalidSignature,
                } if *sender == Participant::new(2)
            )));
            assert!(
                !states[0]
                    .future_views
                    .get(&Participant::new(2))
                    .is_some_and(|s| s.contains(&View::new(30))),
                "invalid signature must not be inserted into future_views"
            );
        }

        #[test]
        fn test_signed_duplicate_not_reverified_and_conflicts_ordered() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let epoch = Epoch::new(1);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let verifies = Arc::new(AtomicUsize::new(0));
            let counting = CountingFinalizer {
                inner: fx.schemes[0].finalizer().clone(),
                verifies: verifies.clone(),
            };
            let scheme = Scheme::with_finalizer(
                fx.schemes[0].participants().clone(),
                fx.schemes[0].me(),
                counting,
            );
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            let mut node =
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis_payload));
            let _ = node.end_replay();

            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(1),
            );
            let c2 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(2),
            );
            let sig1 = sign_finalize(&fx.schemes[1], &c1);
            let sig2 = sign_finalize(&fx.schemes[1], &c2);

            // First valid Finalize(c1) verifies once.
            let out = node.vote(
                Participant::new(1),
                Vote::Finalize(c1.clone(), sig1.clone()),
            );
            assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
            assert_eq!(verifies.load(Ordering::SeqCst), 1);

            // Duplicate Finalize(c1) with identical OR even corrupted signature bytes is NOT
            // re-verified and does not block.
            let out = node.vote(
                Participant::new(1),
                Vote::Finalize(c1.clone(), sig1.clone()),
            );
            assert!(out.is_empty());
            assert_eq!(verifies.load(Ordering::SeqCst), 1);

            let out = node.vote(Participant::new(1), Vote::Finalize(c1, corrupt_sig(&sig1)));
            assert!(out.is_empty());
            assert_eq!(verifies.load(Ordering::SeqCst), 1);

            // Conflicting candidate with INVALID signature fails on InvalidSignature (no equivocation verdict).
            let out = node.vote(
                Participant::new(1),
                Vote::Finalize(c2.clone(), corrupt_sig(&sig2)),
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 2);
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::InvalidSignature,
                } if *sender == Participant::new(1)
            )));

            // Conflicting candidate with VALID signature triggers ConflictingFinalize.
            let out = node.vote(Participant::new(1), Vote::Finalize(c2, sig2));
            assert_eq!(verifies.load(Ordering::SeqCst), 3);
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::ConflictingFinalize,
                } if *sender == Participant::new(1)
            )));

            // Reversed order: Nullify arriving after a valid Finalize triggers NullifyFinalize.
            let out = node.vote(
                Participant::new(1),
                Vote::Nullify(Round::new(epoch, View::new(1))),
            );
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::NullifyFinalize,
                } if *sender == Participant::new(1)
            )));
        }

        #[test]
        fn test_signed_two_different_valid_signatures_same_candidate_no_fault() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let epoch = Epoch::new(1);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let verifies = Arc::new(AtomicUsize::new(0));
            let fin = NonDetFinalizer {
                inner: fx.schemes[0].finalizer().clone(),
                verifies: verifies.clone(),
            };
            let scheme = Scheme::with_finalizer(
                fx.schemes[0].participants().clone(),
                fx.schemes[0].me(),
                fin,
            );
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            let mut node =
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis_payload));
            let _ = node.end_replay();

            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(1),
            );
            let base_sig = sign_finalize(&fx.schemes[1], &c1);
            let sig_a = TaggedSig(base_sig.clone(), 0);
            let sig_b = TaggedSig(base_sig, 1);
            assert_ne!(sig_a, sig_b);

            let out_a = node.vote(Participant::new(1), Vote::Finalize(c1.clone(), sig_a));
            assert!(!out_a.iter().any(|o| matches!(o, Output::Block { .. })));
            assert_eq!(verifies.load(Ordering::SeqCst), 1);

            let out_b = node.vote(
                Participant::new(1),
                Vote::Finalize(c1.clone(), sig_b.clone()),
            );
            assert!(
                out_b.is_empty(),
                "second valid signature for same candidate must not fault"
            );
            assert_eq!(
                verifies.load(Ordering::SeqCst),
                1,
                "duplicate must not be re-verified"
            );

            // Also test the summary Batch path with a distinct valid signature.
            let batch = Batch::new(vec![Statement::Finalize(c1, sig_b)]).unwrap();
            let out_batch = node.batch(Participant::new(1), batch);
            assert!(out_batch.is_empty());
            assert_eq!(verifies.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn test_signed_own_signature_journaled_before_release_and_identical_after_replay() {
            let epoch = Epoch::new(1);
            let (mut states, schemes, _verifier, genesis) = make_signed_cluster(4, epoch);
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(7),
            );

            // Drive node 0 to Q1(c1) and certify(c1) = true so R7 signs and casts Finalize(c1).
            let mut journal = Vec::new();
            for p in [1usize, 2, 3] {
                let out = states[0].vote(Participant::from_usize(p), Vote::Notarize(c1.clone()));
                for o in out {
                    if let Output::Record(r) = o {
                        journal.push(r);
                    }
                }
            }
            let out = states[0].certified(c1.round, c1.payload, true);

            // Record::Vote(Finalize) MUST precede Broadcast(Finalize).
            let rec_pos = out
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(_, _)))))
                .expect("own Finalize must be journaled");
            let bcast_pos = out
                .iter()
                .position(|o| matches!(o, Output::Broadcast(Vote::Finalize(_, _))))
                .expect("own Finalize must be broadcast");
            assert!(
                rec_pos < bcast_pos,
                "own signature must be journaled before release"
            );

            let journaled_sig = match &out[rec_pos] {
                Output::Record(Record::Vote(Vote::Finalize(_, s))) => s.clone(),
                _ => unreachable!(),
            };
            let broadcast_sig = match &out[bcast_pos] {
                Output::Broadcast(Vote::Finalize(_, s)) => s.clone(),
                _ => unreachable!(),
            };
            assert_eq!(journaled_sig.encode(), broadcast_sig.encode());

            for o in out {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }

            // Replay journal into fresh state and verify the summary signature is byte-identical.
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut restarted = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Genesis(genesis.payload),
            );
            for rec in journal {
                restarted.replay(rec).unwrap();
            }
            let _ = restarted.end_replay();
            let summary = restarted.build_summary();
            let replayed_sig = summary
                .iter()
                .flat_map(|b| b.statements())
                .find_map(|s| match s {
                    Statement::Finalize(c, sig) if *c == c1 => Some(sig.clone()),
                    _ => None,
                })
                .expect("replayed summary must carry own signed Finalize");
            assert_eq!(replayed_sig.encode(), journaled_sig.encode());
        }

        #[test]
        fn test_signed_replay_re_reports_certificate_at_configured_floor_crash_cut() {
            let epoch = Epoch::new(2);
            let (mut states, schemes, verifier, genesis) = make_signed_cluster(4, epoch);
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(3),
            );

            let mut journal = Vec::new();
            let mut assembled_fin = None;
            for p in [1usize, 2, 3] {
                let sig = sign_finalize(&schemes[p], &c1);
                let out =
                    states[0].vote(Participant::from_usize(p), Vote::Finalize(c1.clone(), sig));
                for o in out {
                    match o {
                        Output::Record(r) => journal.push(r),
                        Output::Report(Activity::Finalization(f)) => assembled_fin = Some(f),
                        _ => {}
                    }
                }
            }
            let fin = assembled_fin.expect("quorum produced finalization certificate");

            // Build a distinct signer-subset certificate ({0, 1, 2} vs journaled {1, 2, 3}) for
            // the configured floor so replay distinguishes the journaled certificate from the
            // configured floor fallback.
            let alt_votes = [0usize, 1, 2]
                .into_iter()
                .map(|p| (Participant::from_usize(p), sign_finalize(&schemes[p], &c1)));
            let alt_inner = verifier.finalizer().assemble(alt_votes).unwrap();
            let alt_fin: Finalization<SignedScheme, Sha256Digest> = Finalization {
                proposal: c1.proposal(),
                certificate: Certificate::finalization(c1.parent_id, alt_inner),
            };
            assert_ne!(alt_fin, fin);

            // Simulate crash right after syncing Record::Finalized and BEFORE reporting it,
            // restarting with alt_fin as the configured certified floor.
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut restarted = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Finalized(alt_fin),
            );
            for rec in &journal {
                restarted.replay(rec.clone()).unwrap();
            }
            let out = restarted.end_replay();
            let reported: Vec<_> = out
                .iter()
                .filter_map(|o| match o {
                    Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                reported,
                vec![fin],
                "replay must re-report journaled cert at configured floor once"
            );
            assert!(
                !out.iter()
                    .any(|o| matches!(o, Output::Record(Record::Finalized { .. }))),
                "already-journaled cert at floor must not write duplicate Finalized record"
            );
            let mut rng = test_rng();
            assert!(reported[0].verify(&mut rng, &verifier, &Sequential));
        }

        #[test]
        fn test_signed_statement_finality_moves_floor_and_reports_nothing() {
            let epoch = Epoch::new(1);
            let (mut states, schemes, _verifier, genesis) = make_signed_cluster(4, epoch);
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                genesis.id(),
                digest(5),
            );

            let out1 = states[0].statement(Participant::new(1), Statement::Finalized(c5.clone()));
            assert!(out1.is_empty());
            let out2 = states[0].statement(Participant::new(2), Statement::Finalized(c5.clone()));

            // Floor moves and Record::Finalized (with Receipt) is journaled, but NOTHING is reported.
            assert_eq!(states[0].highest_finalized(), &c5);
            assert_eq!(states[0].current_view(), View::new(6));
            assert!(out2.iter().any(|o| matches!(
                o,
                Output::Record(Record::Finalized { candidate, signers })
                    if *candidate == c5 && !signers.is_finalization()
            )));
            assert!(
                !out2
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_)))),
                "statement-derived finality must not emit Activity::Finalization in signed variant"
            );

            // Replaying that statement-finalized record also restores the floor and reports nothing.
            let recs: Vec<_> = out2
                .into_iter()
                .filter_map(|o| match o {
                    Output::Record(r) => Some(r),
                    _ => None,
                })
                .collect();
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut restarted = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Genesis(genesis.payload),
            );
            for r in recs {
                restarted.replay(r).unwrap();
            }
            let replay_out = restarted.end_replay();
            assert_eq!(restarted.highest_finalized(), &c5);
            assert!(
                !replay_out
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_)))),
                "replay of statement-derived finality must not emit Activity::Finalization"
            );
        }

        #[test]
        fn test_signed_certified_floor_startup_reports_and_persists() {
            let epoch = Epoch::new(4);
            let (_states, schemes, verifier, genesis) = make_signed_cluster(4, epoch);
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                genesis.id(),
                digest(55),
            );
            let votes =
                (0..3usize).map(|i| (Participant::from_usize(i), sign_finalize(&schemes[i], &c5)));
            let inner = verifier.finalizer().assemble(votes).unwrap();
            let fin: Finalization<Scheme<PublicKey, SignedEd>, Sha256Digest> = Finalization {
                proposal: c5.proposal(),
                certificate: Certificate::finalization(c5.parent_id, inner),
            };

            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut node = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Finalized(fin.clone()),
            );
            assert_eq!(node.highest_finalized(), &c5);
            assert_eq!(node.current_view(), View::new(6));
            let out = node.end_replay();
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Record(Record::Finalized { candidate, signers })
                    if *candidate == c5 && signers == &fin.certificate
            )));
            assert!(out.iter().any(|o| matches!(
                o,
                Output::Report(Activity::Finalization(f)) if f == &fin
            )));
        }

        #[test]
        #[should_panic(expected = "floor finalization certificate must verify")]
        fn test_signed_tampered_floor_rejected_at_startup() {
            let epoch = Epoch::new(4);
            let (_states, schemes, verifier, genesis) = make_signed_cluster(4, epoch);
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                genesis.id(),
                digest(55),
            );
            let votes =
                (0..3usize).map(|i| (Participant::from_usize(i), sign_finalize(&schemes[i], &c5)));
            let inner = verifier.finalizer().assemble(votes).unwrap();
            let tampered: Finalization<Scheme<PublicKey, SignedEd>, Sha256Digest> = Finalization {
                proposal: c5.proposal(),
                certificate: Certificate::finalization(Id::new(digest(99)), inner),
            };
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let _ = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Finalized(tampered),
            );
        }

        #[test]
        fn test_signed_summary_byte_bound_preserves_whole_priority_and_nullify() {
            // Reproduces the starvation trace: A finalized p (owns Notarized(p) + signed Finalize(p)),
            // entered v = p.view() + 1, timed out and sent Nullify(v), with additional rotating
            // signed Finalize views below w*. Even with a byte budget floored at one max-size item,
            // fixed priority (including Nullify(v)) is ALWAYS sent whole and rotating items advance.
            let epoch = Epoch::new(1);
            let (_states, schemes, verifier, genesis) = make_signed_cluster(4, epoch);
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut node = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Genesis(genesis.payload),
            );

            // Finalize view 1 and build rotating signed Finalize views 2..=40 plus w* = 41.
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(1),
            );
            let votes_c1 =
                (0..3usize).map(|i| (Participant::from_usize(i), sign_finalize(&schemes[i], &c1)));
            let inner_c1 = verifier.finalizer().assemble(votes_c1).unwrap();
            node.replay(Record::Finalized {
                candidate: c1.clone(),
                signers: Certificate::finalization(c1.parent_id, inner_c1),
            })
            .unwrap();

            let mut prev = c1.clone();
            let mut rot_views = BTreeSet::new();
            for v in 2..=41u64 {
                let mut buf = [0u8; 32];
                buf[..8].copy_from_slice(&v.to_be_bytes());
                let cand = Candidate::new(
                    Round::new(epoch, View::new(v)),
                    prev.view(),
                    prev.id(),
                    Sha256Digest::from(buf),
                );
                let sig = sign_finalize(&schemes[0], &cand);
                node.replay(Record::Vote(Vote::Notarized(cand.clone())))
                    .unwrap();
                node.replay(Record::Vote(Vote::Finalize(cand.clone(), sig)))
                    .unwrap();
                if v == 41 {
                    let receipt = verifier
                        .receipt_never([0, 1, 2].map(Participant::new))
                        .unwrap();
                    node.replay(Record::Notarized {
                        candidate: cand.clone(),
                        signers: receipt,
                    })
                    .unwrap();
                    node.replay(Record::Certified {
                        round: cand.round,
                        payload: cand.payload,
                        success: true,
                    })
                    .unwrap();
                } else {
                    rot_views.insert(View::new(v));
                }
                prev = cand;
            }
            let _ = node.end_replay();
            assert_eq!(node.current_view(), View::new(42));
            assert_eq!(node.summary_priority_view(), View::new(41));

            // Time out in cv = 42 so node owns Nullify(42).
            let _ = node.timeout(View::new(42), TimeoutReason::Advance);

            // Set rotating byte cap to 1 byte (floors to Statement::MAX_ENCODE_SIZE = 541 B).
            let min_cap = Statement::<Sha256Digest, EdSig>::MAX_ENCODE_SIZE;
            node.summary_rest_byte_limit = Some(1);

            let mut seen_rot = BTreeSet::new();
            for tick in 0..40usize {
                let out = node.summary_tick();
                let batches: Vec<_> = out
                    .into_iter()
                    .filter_map(|o| match o {
                        Output::BroadcastBatch(b) => Some(b),
                        _ => None,
                    })
                    .collect();
                assert!(!batches.is_empty());
                let stmts: Vec<_> = batches
                    .iter()
                    .flat_map(|b| b.statements().iter().cloned())
                    .collect();

                // Fixed priority MUST be whole every tick: Finalized(c1), Notarized(41),
                // signed Finalize(41), AND Nullify(42) (never starved).
                assert!(stmts.contains(&Statement::Finalized(c1.clone())));
                assert!(
                    stmts
                        .iter()
                        .any(|s| matches!(s, Statement::Notarized(c) if c.view() == View::new(41)))
                );
                assert!(
                    stmts.iter().any(
                        |s| matches!(s, Statement::Finalize(c, _) if c.view() == View::new(41))
                    )
                );
                assert!(
                    stmts.contains(&Statement::Nullify(Round::new(epoch, View::new(42)))),
                    "tick {tick}: Nullify(cv) must never be starved by summary byte bound"
                );

                // Rotating items fit within the floored byte cap and advance every tick.
                let mut rot_bytes = 0usize;
                let mut rot_count = 0usize;
                for s in &stmts {
                    match s {
                        Statement::Notarized(c) | Statement::Finalize(c, _)
                            if rot_views.contains(&c.view()) =>
                        {
                            rot_bytes += s.encode_size();
                            rot_count += 1;
                            seen_rot.insert(c.view());
                        }
                        _ => {}
                    }
                }
                assert!(
                    rot_count >= 1,
                    "tick {tick}: at least one rotating item must be sent"
                );
                assert!(
                    rot_bytes <= min_cap,
                    "tick {tick}: rotating bytes {rot_bytes} exceeded budget {min_cap}"
                );
            }
            assert_eq!(
                seen_rot, rot_views,
                "byte-bounded rotation must cover every rotating view"
            );
        }

        #[test]
        fn test_signed_future_view_finalize_never_evicts_slots() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let epoch = Epoch::new(1);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let verifies = Arc::new(AtomicUsize::new(0));
            let counting = CountingFinalizer {
                inner: fx.schemes[0].finalizer().clone(),
                verifies: verifies.clone(),
            };
            let scheme = Scheme::with_finalizer(
                fx.schemes[0].participants().clone(),
                fx.schemes[0].me(),
                counting,
            );
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            let mut node =
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis_payload));
            let _ = node.end_replay();
            assert_eq!(node.current_view(), View::new(1));

            // Sender 1 streams valid Finalize votes for strictly increasing future views 2..=50.
            for v in 2..=50u64 {
                let mut buf = [0u8; 32];
                buf[..8].copy_from_slice(&v.to_be_bytes());
                let cand = Candidate::new(
                    Round::new(epoch, View::new(v)),
                    View::zero(),
                    genesis.id(),
                    Sha256Digest::from(buf),
                );
                let sig = sign_finalize(&fx.schemes[1], &cand);
                let out = node.vote(Participant::new(1), Vote::Finalize(cand, sig));
                assert!(!out.iter().any(|o| matches!(o, Output::Block { .. })));
            }

            // With Finalize votes alone, at most K = future_view_budget() slots are filled and
            // verified while early slots are never evicted.
            let budget = node.future_view_budget();
            assert_eq!(verifies.load(Ordering::SeqCst), budget);
            let slots = &node.future_views[&Participant::new(1)];
            assert_eq!(slots.len(), budget);
            assert!(slots.contains(&View::new(2)));
            assert!(slots.contains(&View::new((budget + 1) as u64)));
            assert!(!slots.contains(&View::new(50)));

            // Advancing cv from 1 to 2 frees view 2's future-view slot, admitting 1 new
            // Finalize-only view into the free slot and dropping further views unverified.
            for p in [1usize, 2, 3] {
                let _ = node.vote(
                    Participant::from_usize(p),
                    Vote::Nullified(Round::new(epoch, View::new(1))),
                );
            }
            assert_eq!(node.current_view(), View::new(2));
            for v in 60..=70u64 {
                let mut buf = [0u8; 32];
                buf[..8].copy_from_slice(&v.to_be_bytes());
                let cand = Candidate::new(
                    Round::new(epoch, View::new(v)),
                    View::zero(),
                    genesis.id(),
                    Sha256Digest::from(buf),
                );
                let sig = sign_finalize(&fx.schemes[1], &cand);
                let _ = node.vote(Participant::new(1), Vote::Finalize(cand, sig));
            }
            assert_eq!(verifies.load(Ordering::SeqCst), budget + 1);
            assert!(node.future_views[&Participant::new(1)].contains(&View::new(60)));
            assert!(!node.future_views[&Participant::new(1)].contains(&View::new(61)));
        }

        #[test]
        fn test_signed_future_view_finalize_counted_after_notarized_opens_slot() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let epoch = Epoch::new(1);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let verifies = Arc::new(AtomicUsize::new(0));
            let counting = CountingFinalizer {
                inner: fx.schemes[0].finalizer().clone(),
                verifies: verifies.clone(),
            };
            let scheme = Scheme::with_finalizer(
                fx.schemes[0].participants().clone(),
                fx.schemes[0].me(),
                counting,
            );
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            let mut node =
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis_payload));
            let _ = node.end_replay();

            // Fill each sender's K future-view slots with disjoint views so cv stays at 1.
            let budget = node.future_view_budget() as u64;
            for p in [1usize, 2, 3] {
                let base = (p as u64) * 100;
                for v in base..(base + budget) {
                    let _ = node.vote(
                        Participant::from_usize(p),
                        Vote::Nullified(Round::new(epoch, View::new(v))),
                    );
                }
            }
            assert_eq!(node.current_view(), View::new(1));

            // A Finalize for view 500 before Notarized is dropped unverified when slots are full.
            let c500 = Candidate::new(
                Round::new(epoch, View::new(500)),
                View::zero(),
                genesis.id(),
                digest(30),
            );
            let sig1 = sign_finalize(&fx.schemes[1], &c500);
            let bad_sig1 = corrupt_sig(&sig1);
            let out = node.vote(Participant::new(1), Vote::Finalize(c500.clone(), bad_sig1));
            assert!(
                out.is_empty(),
                "unadmitted future Finalize must drop without block"
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 0);

            // Honest senders send Notarized(c500) first (rolls future-view window), then Finalize(c500).
            let mut reported_fin = None;
            for p in [1usize, 2, 3] {
                let _ = node.vote(Participant::from_usize(p), Vote::Notarized(c500.clone()));
                let sig = sign_finalize(&fx.schemes[p], &c500);
                let out = node.vote(
                    Participant::from_usize(p),
                    Vote::Finalize(c500.clone(), sig),
                );
                for o in out {
                    if let Output::Report(Activity::Finalization(f)) = o {
                        reported_fin = Some(f);
                    }
                }
            }
            assert_eq!(verifies.load(Ordering::SeqCst), 3);
            let fin = reported_fin.expect("future view finalized once Notarized opened slots");
            assert!(fin.verify(&mut rng, &fx.verifier, &Sequential));
        }

        #[test]
        fn test_signed_s7_floor_upgrade_f4_trace_and_restarts() {
            let epoch = Epoch::new(1);
            let (mut states, schemes, verifier, genesis) = make_signed_cluster(4, epoch);
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(41),
            );
            let make_peer_batch = |p: usize| {
                let sig = sign_finalize(&schemes[p], &c1);
                Batch::new(vec![
                    Statement::Finalized(c1.clone()),
                    Statement::Notarized(c1.clone()),
                    Statement::Finalize(c1.clone(), sig),
                ])
                .unwrap()
            };

            let mut journal = Vec::new();
            let mut reported = Vec::new();
            let collect =
                |out: Vec<Output<PublicKey, Sha256Digest, SignedEd>>,
                 journal: &mut Vec<
                    Record<Sha256Digest, EdSig, <SignedEd as Finalizer>::Certificate>,
                >,
                 reported: &mut Vec<Finalization<SignedScheme, Sha256Digest>>| {
                    for o in out {
                        match o {
                            Output::Record(r) => journal.push(r),
                            Output::Report(Activity::Finalization(f)) => reported.push(f),
                            _ => {}
                        }
                    }
                };

            // Peer 1 batch: 1 statement, 1 Finalize vote (below W and Q).
            collect(
                states[0].batch(Participant::new(1), make_peer_batch(1)),
                &mut journal,
                &mut reported,
            );
            assert_eq!(states[0].highest_finalized().view(), View::zero());
            assert!(reported.is_empty());

            // Peer 2 batch reaches W=2 on Finalized(c1) before Finalize(c1, sig2) in the same
            // batch. Floor moves to c1 with a Receipt journaled and no report, while sig2 is still
            // counted toward upgrading the floor.
            collect(
                states[0].batch(Participant::new(2), make_peer_batch(2)),
                &mut journal,
                &mut reported,
            );
            assert_eq!(states[0].highest_finalized(), &c1);
            assert!(reported.is_empty());
            assert!(journal.iter().any(|r| matches!(
                r,
                Record::Finalized { candidate, signers }
                    if *candidate == c1 && !signers.is_finalization()
            )));

            // Restart between receipt and upgrade keeps floor c1 unreported until Q votes arrive.
            {
                let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
                let mut mid = State::with_floor(
                    epoch,
                    schemes[0].clone(),
                    elector,
                    Floor::Genesis(genesis.payload),
                );
                for rec in &journal {
                    mid.replay(rec.clone()).unwrap();
                }
                let end_out = mid.end_replay();
                assert_eq!(mid.highest_finalized(), &c1);
                assert!(
                    !end_out
                        .iter()
                        .any(|o| matches!(o, Output::Report(Activity::Finalization(_)))),
                    "restart before upgrade must not report Receipt"
                );
                let mut mid_reports = Vec::new();
                for p in [1usize, 2, 3] {
                    let out = mid.batch(Participant::from_usize(p), make_peer_batch(p));
                    for o in out {
                        if let Output::Report(Activity::Finalization(f)) = o {
                            mid_reports.push(f);
                        }
                    }
                }
                assert_eq!(
                    mid_reports.len(),
                    1,
                    "post-restart upgrade must report exactly once"
                );
                let mut rng = test_rng();
                assert!(mid_reports[0].verify(&mut rng, &verifier, &Sequential));
            }

            // Peer 3 batch on live node 0 completes Q=3 votes and upgrades floor to a certificate.
            collect(
                states[0].batch(Participant::new(3), make_peer_batch(3)),
                &mut journal,
                &mut reported,
            );
            assert_eq!(
                reported.len(),
                1,
                "upgrade must report Finalization exactly once"
            );
            assert!(reported[0].certificate.is_finalization());
            let mut rng = test_rng();
            assert!(reported[0].verify(&mut rng, &verifier, &Sequential));
            assert!(journal.iter().any(|r| matches!(
                r,
                Record::Finalized { candidate, signers }
                    if *candidate == c1 && signers.is_finalization()
            )));

            // Re-sending batches after upgrade emits nothing.
            let extra = states[0].batch(Participant::new(3), make_peer_batch(3));
            assert!(extra.is_empty());

            // Restart after upgrade in both orders lets the certificate take precedence over the
            // receipt and re-reports it once.
            for reversed in [false, true] {
                let mut recs = journal.clone();
                if reversed {
                    recs.reverse();
                }
                let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
                let mut after = State::with_floor(
                    epoch,
                    schemes[0].clone(),
                    elector,
                    Floor::Genesis(genesis.payload),
                );
                for rec in recs {
                    after.replay(rec).unwrap();
                }
                let out = after.end_replay();
                let reps: Vec<_> = out
                    .iter()
                    .filter_map(|o| match o {
                        Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(
                    reps, reported,
                    "reversed={reversed}: must re-report upgraded cert once"
                );
                // Further Finalize(c1) votes are dropped after replay of the upgraded floor.
                let extra_after = after.batch(Participant::new(1), make_peer_batch(1));
                assert!(extra_after.is_empty());
            }
        }

        #[test]
        fn test_signed_floor_upgrade_byzantine_bounds_and_pure_r4() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let epoch = Epoch::new(1);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let verifies = Arc::new(AtomicUsize::new(0));
            let counting = CountingFinalizer {
                inner: fx.schemes[0].finalizer().clone(),
                verifies: verifies.clone(),
            };
            let scheme = Scheme::with_finalizer(
                fx.schemes[0].participants().clone(),
                fx.schemes[0].me(),
                counting,
            );
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            let mut node =
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis_payload));
            let _ = node.end_replay();

            // Adopt statement finality at view 5 when view 5 has no tracked state yet.
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                genesis.id(),
                digest(50),
            );
            let _ = node.statement(Participant::new(1), Statement::Finalized(c5.clone()));
            let _ = node.statement(Participant::new(2), Statement::Finalized(c5.clone()));
            assert_eq!(node.highest_finalized(), &c5);
            assert_eq!(node.tracked_view_count(), 0);

            // Non-N(c5) votes at the floor, any vote below the floor, and votes for a different
            // candidate at the floor are dropped unverified and track nothing.
            let c5_other = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                genesis.id(),
                digest(51),
            );
            let c3 = Candidate::new(
                Round::new(epoch, View::new(3)),
                View::zero(),
                genesis.id(),
                digest(30),
            );
            assert!(
                node.vote(Participant::new(1), Vote::Notarize(c5.clone()))
                    .is_empty()
            );
            assert!(
                node.vote(Participant::new(1), Vote::Echo(c5.clone()))
                    .is_empty()
            );
            assert!(
                node.vote(Participant::new(1), Vote::Notarized(c5_other.clone()))
                    .is_empty()
            );
            assert!(
                node.vote(Participant::new(1), Vote::Nullify(c5.round))
                    .is_empty()
            );
            assert!(
                node.vote(Participant::new(1), Vote::Nullified(c5.round))
                    .is_empty()
            );
            let sig_other = sign_finalize(&fx.schemes[1], &c5_other);
            let sig_c3 = sign_finalize(&fx.schemes[1], &c3);
            assert!(
                node.vote(Participant::new(1), Vote::Finalize(c5_other, sig_other))
                    .is_empty()
            );
            assert!(
                node.vote(Participant::new(1), Vote::Finalize(c3, sig_c3))
                    .is_empty()
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 0);
            assert_eq!(node.tracked_view_count(), 0);

            // Sender 1 sends valid Finalize(c5) and verifies once. Duplicates (valid or corrupted)
            // never re-verify or count twice.
            let sig1 = sign_finalize(&fx.schemes[1], &c5);
            let out = node.vote(
                Participant::new(1),
                Vote::Finalize(c5.clone(), sig1.clone()),
            );
            assert!(out.is_empty());
            assert_eq!(verifies.load(Ordering::SeqCst), 1);
            assert!(
                node.vote(
                    Participant::new(1),
                    Vote::Finalize(c5.clone(), sig1.clone())
                )
                .is_empty()
            );
            assert!(
                node.vote(
                    Participant::new(1),
                    Vote::Finalize(c5.clone(), corrupt_sig(&sig1))
                )
                .is_empty()
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 1);

            // Sender 2 sends invalid Finalize(c5), verifies once, and blocks without counting.
            let sig2 = sign_finalize(&fx.schemes[2], &c5);
            let bad_out = node.vote(
                Participant::new(2),
                Vote::Finalize(c5.clone(), corrupt_sig(&sig2)),
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 2);
            assert!(bad_out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::InvalidSignature,
                } if *sender == Participant::new(2)
            )));

            // Sender 2 reaches W = 2 for N(c5) -> R4 broadcasts own Notarized(c5) without upgrading yet.
            let out_w = node.vote(Participant::new(2), Vote::Finalize(c5.clone(), sig2));
            assert!(
                out_w
                    .iter()
                    .any(|o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c5))
            );
            assert!(
                !out_w
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );

            // Sender 3 completes Q and upgrades to a certificate. Further votes do 0 verifies.
            let sig3 = sign_finalize(&fx.schemes[3], &c5);
            let up_out = node.vote(
                Participant::new(3),
                Vote::Finalize(c5.clone(), sig3.clone()),
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 4);
            assert!(
                up_out
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );
            assert!(!up_out.iter().any(|o| matches!(o, Output::Broadcast(_))));
            assert!(
                node.vote(Participant::new(3), Vote::Finalize(c5, corrupt_sig(&sig3)))
                    .is_empty()
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 4);

            // When sender 3 finalized c1_other before c1 became the statement floor, a later valid
            // Finalize(c1) from sender 3 blocks for ConflictingFinalize and is not counted.
            let (mut states2, schemes2, _, genesis2) = make_signed_cluster(4, epoch);
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis2.id(),
                digest(61),
            );
            let c1_alt = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis2.id(),
                digest(62),
            );
            let _ = states2[0].vote(
                Participant::new(3),
                Vote::Finalize(c1_alt.clone(), sign_finalize(&schemes2[3], &c1_alt)),
            );
            let _ = states2[0].statement(Participant::new(1), Statement::Finalized(c1.clone()));
            let _ = states2[0].statement(Participant::new(2), Statement::Finalized(c1.clone()));
            assert_eq!(states2[0].highest_finalized(), &c1);
            let _ = states2[0].vote(
                Participant::new(1),
                Vote::Finalize(c1.clone(), sign_finalize(&schemes2[1], &c1)),
            );
            let _ = states2[0].vote(
                Participant::new(2),
                Vote::Finalize(c1.clone(), sign_finalize(&schemes2[2], &c1)),
            );
            let conflict_out = states2[0].vote(
                Participant::new(3),
                Vote::Finalize(c1.clone(), sign_finalize(&schemes2[3], &c1)),
            );
            assert!(conflict_out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::ConflictingFinalize,
                } if *sender == Participant::new(3)
            )));
            assert!(
                !conflict_out
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );

            // Pure unsigned variant counts Finalize(pc5) in N(pc5) for R4 at the floor without
            // re-reporting finalization: peer 1 is below W, peer 2 casts Notarized(pc5), peer 3 emits nothing.
            let (mut pure_states, pure_genesis) = make_cluster(4, epoch);
            let _ = pure_states[0].end_replay();
            let pc5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                pure_genesis.id(),
                digest(75),
            );
            let _ =
                pure_states[0].statement(Participant::new(1), Statement::Finalized(pc5.clone()));
            let pure_fin =
                pure_states[0].statement(Participant::new(2), Statement::Finalized(pc5.clone()));
            assert!(
                pure_fin
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );
            assert!(
                pure_states[0]
                    .vote(Participant::new(1), Vote::Finalize(pc5.clone(), Signature))
                    .is_empty()
            );
            let out_w =
                pure_states[0].vote(Participant::new(2), Vote::Finalize(pc5.clone(), Signature));
            assert!(record_precedes_broadcast(
                &out_w,
                &Vote::Notarized(pc5.clone())
            ));
            assert!(!out_w.iter().any(|o| matches!(o, Output::Report(_))));
            assert!(
                pure_states[0]
                    .vote(Participant::new(3), Vote::Finalize(pc5, Signature))
                    .is_empty()
            );
        }

        #[test]
        fn test_pure_summary_sparse_nullified_window_not_byte_capped() {
            let epoch = Epoch::new(1);
            let num_chunks = 100u64;
            let span = MAX_NULLIFIED_BITMAP_VIEWS as u64;

            // Pure variant (F = Unsigned): 100 sparse 2-bit NullifiedBitmap chunks (~524 B each,
            // ~52 KiB total > 32 KiB) must all emit in a single tick across 2 batches (no byte cap).
            let (mut pure_states, _) = make_cluster(4, epoch);
            for k in 0..num_chunks {
                let base = k * span + 1;
                let end = base + span - 1;
                pure_states[0]
                    .replay(Record::Vote(Vote::Nullified(Round::new(
                        epoch,
                        View::new(base),
                    ))))
                    .unwrap();
                pure_states[0]
                    .replay(Record::Vote(Vote::Nullified(Round::new(
                        epoch,
                        View::new(end),
                    ))))
                    .unwrap();
            }
            let _ = pure_states[0].end_replay();
            let pure_batches = pure_states[0].build_summary();
            let pure_bm_count: usize = pure_batches
                .iter()
                .flat_map(|b| b.statements())
                .filter(|s| matches!(s, Statement::NullifiedBitmap(_)))
                .count();
            assert_eq!(
                pure_bm_count, num_chunks as usize,
                "pure variant summary must emit all {num_chunks} sparse bitmap chunks without byte cap"
            );
            assert_eq!(pure_batches.len(), 2);

            // Signed variant (F = Signed<ed25519>): the same 100 sparse chunks are bounded by
            // summary_rest_byte_budget (~32 KiB) per tick.
            let (_states, schemes, _, genesis) = make_signed_cluster(4, epoch);
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut signed_node = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Genesis(genesis.payload),
            );
            for k in 0..num_chunks {
                let base = k * span + 1;
                let end = base + span - 1;
                signed_node
                    .replay(Record::Vote(Vote::Nullified(Round::new(
                        epoch,
                        View::new(base),
                    ))))
                    .unwrap();
                signed_node
                    .replay(Record::Vote(Vote::Nullified(Round::new(
                        epoch,
                        View::new(end),
                    ))))
                    .unwrap();
            }
            let _ = signed_node.end_replay();
            let signed_batches = signed_node.build_summary();
            let signed_bm_count: usize = signed_batches
                .iter()
                .flat_map(|b| b.statements())
                .filter(|s| matches!(s, Statement::NullifiedBitmap(_)))
                .count();
            assert!(
                signed_bm_count < num_chunks as usize,
                "signed variant summary must enforce rotating byte cap on sparse bitmaps"
            );
        }

        #[test]
        #[should_panic(expected = "voting participant scheme must hold signing material")]
        fn test_signed_state_rejects_voting_participant_without_signing_material() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let bad_scheme = Scheme::with_finalizer(
                fx.verifier.participants().clone(),
                Some(commonware_cryptography::certificate::Membership::Signer(
                    Participant::new(0),
                )),
                fx.verifier.finalizer().clone(),
            );
            let elector = RoundRobin::<Sha256>::default().build(bad_scheme.participants());
            let _ = State::with_floor(
                Epoch::new(1),
                bad_scheme,
                elector,
                Floor::Genesis(digest(0)),
            );
        }

        #[test]
        fn test_signed_n1_own_vote_completes_quorum_and_certifies() {
            let epoch = Epoch::new(1);
            let (mut states, _schemes, verifier, genesis) = make_signed_cluster(1, epoch);
            let payload = digest(77);
            let out_prop = states[0].proposed(View::new(1), Some(payload));
            assert!(out_prop.iter().any(|o| matches!(o, Output::Certify { .. })));

            let out_cert = states[0].certified(Round::new(epoch, View::new(1)), payload, true);
            let vote_rec = out_cert
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(_, _)))))
                .expect("own Finalize recorded");
            let fin_rec = out_cert
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Finalized { signers, .. }) if signers.is_finalization()))
                .expect("Finalized record carrying certificate emitted");
            let rep_pos = out_cert
                .iter()
                .position(|o| matches!(o, Output::Report(Activity::Finalization(_))))
                .expect("Finalization reported");
            assert!(vote_rec < fin_rec && fin_rec < rep_pos);

            let fin = out_cert
                .iter()
                .find_map(|o| match o {
                    Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                    _ => None,
                })
                .unwrap();
            let mut rng = test_rng();
            assert!(fin.verify(&mut rng, &verifier, &Sequential));
            assert_eq!(states[0].highest_finalized().view(), View::new(1));
            assert_eq!(states[0].highest_finalized().parent_id, genesis.id());
        }

        #[test]
        fn test_signed_non_ed25519_schemes_through_state_and_batch() {
            fn run_with_inner<I>(
                schemes: Vec<Scheme<I::PublicKey, Signed<I>>>,
                verifier: Scheme<I::PublicKey, Signed<I>>,
            ) where
                I: CertificateScheme
                    + for<'a> commonware_cryptography::certificate::Verifier<
                        Subject<'a, Sha256Digest> = crate::simplex::unsigned::FinalizeSubject<'a>,
                        Faults = N3f1,
                    >,
                I::Certificate: 'static,
            {
                let epoch = Epoch::new(2);
                let genesis_payload = digest(0);
                let genesis = Candidate::genesis(epoch, genesis_payload);
                let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
                let mut node = State::with_floor(
                    epoch,
                    schemes[0].clone(),
                    elector,
                    Floor::Genesis(genesis_payload),
                );
                let _ = node.end_replay();

                let c1 = Candidate::new(
                    Round::new(epoch, View::new(1)),
                    View::zero(),
                    genesis.id(),
                    digest(42),
                );
                let mut reported = None;
                for p in [1usize, 2, 3] {
                    let sig = schemes[p].finalizer().sign(&c1.id()).unwrap();
                    let wire = Batch::new(vec![Statement::Finalize(c1.clone(), sig)])
                        .unwrap()
                        .encode();
                    let decoded =
                        Batch::<Sha256Digest, I::Signature>::decode_cfg(wire, &MAX_BATCH_SIZE)
                            .expect("signed batch decodes");
                    let out = node.batch(Participant::from_usize(p), decoded);
                    for o in out {
                        if let Output::Report(Activity::Finalization(f)) = o {
                            reported = Some(f);
                        }
                    }
                }
                let fin = reported.expect("quorum produced verified finalization");
                let mut rng = test_rng();
                assert!(fin.verify(&mut rng, &verifier, &Sequential));

                // Wrong-signer signature on view 2 is rejected with InvalidSignature.
                let c2 = Candidate::new(
                    Round::new(epoch, View::new(2)),
                    View::new(1),
                    c1.id(),
                    digest(43),
                );
                let wrong_signer_sig = schemes[2].finalizer().sign(&c2.id()).unwrap();
                let bad_out = node.vote(Participant::new(1), Vote::Finalize(c2, wrong_signer_sig));
                assert!(bad_out.iter().any(|o| matches!(
                    o,
                    Output::Block {
                        sender,
                        reason: BlockReason::InvalidSignature,
                    } if *sender == Participant::new(1)
                )));
            }

            let mut rng = test_rng();
            let fx_secp = crate::simplex::unsigned::scheme::secp256r1::fixture(&mut rng, NS, 4);
            run_with_inner(
                fx_secp.schemes.into_iter().map(Scheme::signed).collect(),
                Scheme::signed(fx_secp.verifier),
            );

            let fx_mpk = crate::simplex::unsigned::scheme::bls12381_multisig::fixture::<
                commonware_cryptography::bls12381::primitives::variant::MinPk,
                _,
            >(&mut rng, NS, 4);
            run_with_inner(
                fx_mpk.schemes.into_iter().map(Scheme::signed).collect(),
                Scheme::signed(fx_mpk.verifier),
            );

            let fx_tpk = crate::simplex::unsigned::scheme::bls12381_threshold::fixture::<
                commonware_cryptography::bls12381::primitives::variant::MinPk,
                _,
            >(&mut rng, NS, 4);
            run_with_inner(
                fx_tpk.schemes.into_iter().map(Scheme::signed).collect(),
                Scheme::signed(fx_tpk.verifier),
            );
        }

        #[test]
        fn test_signed_returning_node_withheld_finalize_certifies_via_own_vote() {
            // With n = 4 (Q = 3, W = 2), node 0 returns far behind at view 1 while peer 3 never
            // sends Finalize to node 0. Peers 1 and 2 advance node 0's floor to view 10 via
            // statements. In view 11, node 0 verifies and certifies above its pre-outage tip and
            // casts its own Finalize to complete Q = 3 with peers 1 and 2.
            let epoch = Epoch::new(1);
            let (mut states, schemes, verifier, genesis) = make_signed_cluster(4, epoch);
            let c10 = Candidate::new(
                Round::new(epoch, View::new(10)),
                View::zero(),
                genesis.id(),
                digest(10),
            );
            let _ = states[0].statement(Participant::new(1), Statement::Finalized(c10.clone()));
            let out_floor =
                states[0].statement(Participant::new(2), Statement::Finalized(c10.clone()));
            assert_eq!(states[0].highest_finalized(), &c10);
            assert_eq!(states[0].current_view(), View::new(11));
            assert!(
                !out_floor
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );

            let leader11 = states[0].leader(View::new(11));
            let c11 = Candidate::new(
                Round::new(epoch, View::new(11)),
                View::new(10),
                c10.id(),
                digest(11),
            );
            // Peers 1 and 2 send Notarize and Finalize, while peer 3 sends Notarize only.
            if leader11 == Participant::new(0) {
                let _ = states[0].proposed(View::new(11), Some(c11.payload));
                for p in [1usize, 2, 3] {
                    let _ = states[0].vote(Participant::from_usize(p), Vote::Notarize(c11.clone()));
                }
            } else {
                for p in [1usize, 2, 3] {
                    let _ = states[0].vote(Participant::from_usize(p), Vote::Notarize(c11.clone()));
                }
                let _ = states[0].verified(View::new(11), c11.id(), true);
            }
            for p in [1usize, 2] {
                let sig = sign_finalize(&schemes[p], &c11);
                let out =
                    states[0].vote(Participant::from_usize(p), Vote::Finalize(c11.clone(), sig));
                assert!(
                    !out.iter()
                        .any(|o| matches!(o, Output::Report(Activity::Finalization(_)))),
                    "only 2 peer Finalize votes cannot finalize before node 0 casts its own"
                );
            }

            // Application certifies c11 above node 0's pre-outage finalized tip. Node 0 casts its
            // own Finalize and completes Q = 3 without peer 3.
            let out_cert = states[0].certified(c11.round, c11.payload, true);
            assert!(
                out_cert
                    .iter()
                    .any(|o| matches!(o, Output::Broadcast(Vote::Finalize(_, _))))
            );
            let fin = out_cert
                .iter()
                .find_map(|o| match o {
                    Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                    _ => None,
                })
                .expect("own Finalize must complete Q = 3 and report verified certificate");
            let mut rng = test_rng();
            assert!(fin.verify(&mut rng, &verifier, &Sequential));
        }

        #[test]
        fn test_signed_replay_upgrades_receipt_at_configured_floor() {
            let epoch = Epoch::new(3);
            let (mut states, schemes, verifier, genesis) = make_signed_cluster(4, epoch);
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                genesis.id(),
                digest(55),
            );
            let _ = states[0].statement(Participant::new(1), Statement::Finalized(c5.clone()));
            let out = states[0].statement(Participant::new(2), Statement::Finalized(c5.clone()));
            let mut journal: Vec<_> = out
                .into_iter()
                .filter_map(|o| match o {
                    Output::Record(r) => Some(r),
                    _ => None,
                })
                .collect();
            assert!(journal.iter().any(|r| matches!(
                r,
                Record::Finalized { signers, .. } if !signers.is_finalization()
            )));

            // Restarting with a certified Floor::Finalized at view 5 persists the certificate
            // record and reports it.
            let votes = [0usize, 1, 2]
                .into_iter()
                .map(|p| (Participant::from_usize(p), sign_finalize(&schemes[p], &c5)));
            let inner = verifier.finalizer().assemble(votes).unwrap();
            let cert_fin: Finalization<SignedScheme, Sha256Digest> = Finalization {
                proposal: c5.proposal(),
                certificate: Certificate::finalization(c5.parent_id, inner),
            };
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut upgraded = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Finalized(cert_fin.clone()),
            );
            for rec in &journal {
                upgraded.replay(rec.clone()).unwrap();
            }
            let up_out = upgraded.end_replay();
            assert!(up_out.iter().any(|o| matches!(
                o,
                Output::Record(Record::Finalized { candidate, signers })
                    if *candidate == c5 && signers == &cert_fin.certificate
            )));
            assert!(up_out.iter().any(|o| matches!(
                o,
                Output::Report(Activity::Finalization(f)) if f == &cert_fin
            )));
            for o in up_out {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }

            // A subsequent restart with Floor::Genesis replays both records and reports the cert.
            let elector2 = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut restarted = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector2,
                Floor::Genesis(genesis.payload),
            );
            for rec in journal {
                restarted.replay(rec).unwrap();
            }
            let r_out = restarted.end_replay();
            let reps: Vec<_> = r_out
                .iter()
                .filter_map(|o| match o {
                    Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(reps, vec![cert_fin]);
        }

        #[test]
        fn test_signed_same_proposal_different_parent_id_do_not_merge_quorum() {
            let epoch = Epoch::new(1);
            let (mut states, schemes, _verifier, genesis) = make_signed_cluster(4, epoch);
            let round = Round::new(epoch, View::new(2));
            let payload = digest(99);
            let c_a = Candidate::new(round, View::new(1), Id::new(digest(1)), payload);
            let c_b = Candidate::new(round, View::new(1), Id::new(digest(2)), payload);
            assert_eq!(c_a.proposal(), c_b.proposal());
            assert_ne!(c_a.id(), c_b.id());
            let _ = genesis;

            // 2 valid votes for c_a and 1 valid vote for c_b have the same Proposal but distinct
            // parent_ids, so they stage separately and must NOT assemble a certificate.
            for p in [1usize, 2] {
                let sig = sign_finalize(&schemes[p], &c_a);
                let out =
                    states[0].vote(Participant::from_usize(p), Vote::Finalize(c_a.clone(), sig));
                assert!(
                    !out.iter()
                        .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
                );
            }
            let sig_b = sign_finalize(&schemes[3], &c_b);
            let out_b = states[0].vote(Participant::new(3), Vote::Finalize(c_b.clone(), sig_b));
            assert!(
                !out_b
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );
            assert!(!states[0].is_finalized(View::new(2), &c_a.id()));
            assert!(!states[0].is_finalized(View::new(2), &c_b.id()));
        }

        #[test]
        fn test_signed_floor_view_r4_with_certificate_upgrade_and_restart() {
            let epoch = Epoch::new(1);
            let (mut states, schemes, verifier, genesis) = make_signed_cluster(7, epoch); // Q = 5, W = 3
            let p = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::zero(),
                genesis.id(),
                digest(56),
            );
            let mut journal = Vec::new();

            // Adopt statement floor p from W = 3 Finalized statements with no own vote in view 5.
            for peer in [1u32, 2, 3] {
                let out =
                    states[0].statement(Participant::new(peer), Statement::Finalized(p.clone()));
                for o in out {
                    if let Output::Record(r) = o {
                        journal.push(r);
                    }
                }
            }
            assert_eq!(states[0].highest_finalized(), &p);
            assert!(states[0].own_votes(View::new(5)).is_empty());

            // 2 distinct senders (< W = 3) emit nothing.
            assert!(
                states[0]
                    .vote(Participant::new(1), Vote::Notarized(p.clone()))
                    .is_empty()
            );
            let sig2 = sign_finalize(&schemes[2], &p);
            assert!(
                states[0]
                    .vote(Participant::new(2), Vote::Finalize(p.clone(), sig2))
                    .is_empty()
            );

            // Invalid Finalize signature from peer 3 blocks without counting toward W.
            let sig3 = sign_finalize(&schemes[3], &p);
            let bad_out = states[0].vote(
                Participant::new(3),
                Vote::Finalize(p.clone(), corrupt_sig(&sig3)),
            );
            assert!(bad_out.iter().any(|o| matches!(
                o,
                Output::Block {
                    sender,
                    reason: BlockReason::InvalidSignature,
                } if *sender == Participant::new(3)
            )));
            assert!(!bad_out.iter().any(|o| matches!(o, Output::Broadcast(_))));

            // Valid Finalize from peer 3 reaches W = 3 -> journals and broadcasts Notarized(p).
            let out_w = states[0].vote(Participant::new(3), Vote::Finalize(p.clone(), sig3));
            let expected_vote = Vote::Notarized(p.clone());
            let rec_pos = out_w
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == expected_vote))
                .expect("signed floor R4 must journal Record::Vote(Notarized(p))");
            let bcast_pos = out_w
                .iter()
                .position(|o| matches!(o, Output::Broadcast(v) if *v == expected_vote))
                .expect("signed floor R4 must broadcast Notarized(p)");
            assert!(rec_pos < bcast_pos);
            assert!(!out_w.iter().any(|o| matches!(o, Output::Report(_))));
            for o in out_w {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }

            // Floor certificate upgrade still completes at Q = 5 valid Finalize votes without a second Notarized(p).
            let mut reported_fin = None;
            for peer in [1usize, 4, 5] {
                let sig = sign_finalize(&schemes[peer], &p);
                let out = states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(p.clone(), sig),
                );
                assert!(
                    !out.iter().any(|o| matches!(o, Output::Broadcast(_))),
                    "must not broadcast a second Notarized(p)"
                );
                for o in out {
                    match o {
                        Output::Record(r) => journal.push(r),
                        Output::Report(Activity::Finalization(f)) => reported_fin = Some(f),
                        _ => {}
                    }
                }
            }
            let fin = reported_fin.expect("floor certificate upgrade must complete at Q = 5");
            let mut rng = test_rng();
            assert!(fin.verify(&mut rng, &verifier, &Sequential));

            // Restart preserves both own Notarized(p) and the upgraded floor certificate.
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut restarted = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Genesis(genesis.payload),
            );
            for rec in journal {
                restarted.replay(rec).unwrap();
            }
            let end_out = restarted.end_replay();
            assert!(
                end_out
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(f)) if *f == fin))
            );
            assert_eq!(restarted.own_votes(View::new(5)), vec![expected_vote]);
            for peer in [1usize, 2, 3, 4] {
                let sig = sign_finalize(&schemes[peer], &p);
                assert!(
                    restarted
                        .vote(Participant::from_usize(peer), Vote::Notarized(p.clone()))
                        .is_empty()
                );
                assert!(
                    restarted
                        .vote(
                            Participant::from_usize(peer),
                            Vote::Finalize(p.clone(), sig)
                        )
                        .is_empty()
                );
            }
        }

        #[test]
        fn test_signed_floor_view_r7_finalize_and_certificate_upgrade_and_restart() {
            let epoch = Epoch::new(1);
            let (mut states, schemes, verifier, genesis) = make_signed_cluster(4, epoch); // Q = 3, W = 2
            let round1 = Round::new(epoch, View::new(1));
            let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(81));
            let mut journal = Vec::new();

            // Adopt statement floor c1 from W = 2 Finalized statements (no certificate yet).
            for peer in [1u32, 2] {
                for o in
                    states[0].statement(Participant::new(peer), Statement::Finalized(c1.clone()))
                {
                    if let Output::Record(r) = o {
                        journal.push(r);
                    }
                }
            }
            assert_eq!(states[0].highest_finalized(), &c1);

            // Receive Q - 1 = 2 peer signed Finalize(c1, sig) votes: R4 casts own Notarized(c1),
            // but no floor certificate is assembled yet (only 2 of Q = 3 Finalize signatures).
            for peer in [1usize, 2] {
                let sig = sign_finalize(&schemes[peer], &c1);
                let out = states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(c1.clone(), sig),
                );
                assert!(
                    !out.iter()
                        .any(|o| matches!(o, Output::Report(Activity::Finalization(_)))),
                    "2 peer Finalize signatures cannot assemble a Q = 3 floor certificate"
                );
                for o in out {
                    if let Output::Record(r) = o {
                        journal.push(r);
                    }
                }
            }

            // Local certify(c1, true) arrives at the floor view: R7 signs and broadcasts own
            // Finalize(c1, sig0), completing Q = 3 and upgrading the floor to a verified
            // transferable Finalization certificate.
            let out_cert = states[0].certified(round1, c1.payload, true);
            let own_fin = out_cert
                .iter()
                .find_map(|o| match o {
                    Output::Broadcast(v @ Vote::Finalize(c, _)) if *c == c1 => Some(v.clone()),
                    _ => None,
                })
                .expect("floor R7 must broadcast signed own Finalize(c1)");
            let rec_pos = out_cert
                .iter()
                .position(|o| matches!(o, Output::Record(Record::Vote(v)) if *v == own_fin))
                .expect("floor R7 must journal signed Finalize");
            let bcast_pos = out_cert
                .iter()
                .position(|o| matches!(o, Output::Broadcast(v) if *v == own_fin))
                .expect("floor R7 must broadcast signed Finalize");
            assert!(
                rec_pos < bcast_pos,
                "floor R7 must journal before Broadcast"
            );
            let fin = out_cert
                .iter()
                .find_map(|o| match o {
                    Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                    _ => None,
                })
                .expect("own signed Finalize at the floor must complete Q = 3 certificate upgrade");
            let mut rng = test_rng();
            assert!(fin.verify(&mut rng, &verifier, &Sequential));
            for o in out_cert {
                if let Output::Record(r) = o {
                    journal.push(r);
                }
            }

            // Summaries restate own signed Finalize(c1) at the floor view.
            assert!(
                states[0]
                    .build_summary()
                    .iter()
                    .flat_map(|b| b.statements())
                    .any(|s| matches!(s, Statement::Finalize(c, _) if *c == c1))
            );

            // Restart preserves own signed Finalize(c1) and the upgraded floor certificate without
            // broadcasting a second Finalize vote.
            let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
            let mut restarted = State::with_floor(
                epoch,
                schemes[0].clone(),
                elector,
                Floor::Genesis(genesis.payload),
            );
            for rec in journal {
                restarted.replay(rec).unwrap();
            }
            let end_out = restarted.end_replay();
            assert!(
                !end_out
                    .iter()
                    .any(|o| matches!(o, Output::Broadcast(v) if *v == own_fin))
            );
            assert!(
                end_out
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(f)) if *f == fin))
            );
            assert!(restarted.own_votes(View::new(1)).contains(&own_fin));
            assert!(restarted.certified(round1, c1.payload, true).is_empty());

            // Also verify future-Q1 + statement-floor ordering under Signed (both
            // certify-before-adoption and certify-after-adoption): own Notarized(c2) is journaled
            // and broadcast strictly before signed own Finalize(c2, sig), and replay sends neither.
            let round2 = Round::new(epoch, View::new(2));
            let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(82));
            for cert_before_adopt in [true, false] {
                let (mut s, sc, _v, g) = make_signed_cluster(4, epoch);
                let mut j = Vec::new();
                for peer in [1u32, 2, 3] {
                    for o in s[0].vote(Participant::new(peer), Vote::Notarize(c2.clone())) {
                        if let Output::Record(r) = o {
                            j.push(r);
                        }
                    }
                }
                assert_eq!(s[0].current_view(), View::new(1));
                assert!(s[0].own_votes(View::new(2)).is_empty());
                let trigger_out = if cert_before_adopt {
                    for o in s[0].certified(round2, c2.payload, true) {
                        if let Output::Record(r) = o {
                            j.push(r);
                        }
                    }
                    for o in s[0].statement(Participant::new(1), Statement::Finalized(c2.clone())) {
                        if let Output::Record(r) = o {
                            j.push(r);
                        }
                    }
                    s[0].statement(Participant::new(2), Statement::Finalized(c2.clone()))
                } else {
                    for peer in [1u32, 2] {
                        for o in
                            s[0].statement(Participant::new(peer), Statement::Finalized(c2.clone()))
                        {
                            if let Output::Record(r) = o {
                                j.push(r);
                            }
                        }
                    }
                    s[0].certified(round2, c2.payload, true)
                };
                let rec_not = trigger_out
                    .iter()
                    .position(|o| matches!(o, Output::Record(Record::Vote(Vote::Notarized(c))) if *c == c2))
                    .expect("signed floor R7 must journal own Notarized(c2) first");
                let bcast_not = trigger_out
                    .iter()
                    .position(|o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c2))
                    .expect("signed floor R7 must broadcast own Notarized(c2) first");
                let rec_fin = trigger_out
                    .iter()
                    .position(|o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(c, _))) if *c == c2))
                    .expect("signed floor R7 must journal signed Finalize(c2)");
                let bcast_fin = trigger_out
                    .iter()
                    .position(|o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c2))
                    .expect("signed floor R7 must broadcast signed Finalize(c2)");
                assert!(rec_not < bcast_not);
                assert!(rec_fin < bcast_fin);
                assert!(rec_not < rec_fin);
                assert!(bcast_not < bcast_fin);
                for o in trigger_out {
                    if let Output::Record(r) = o {
                        j.push(r);
                    }
                }
                let el = RoundRobin::<Sha256>::default().build(sc[0].participants());
                let mut re = State::with_floor(epoch, sc[0].clone(), el, Floor::Genesis(g.payload));
                for rec in j {
                    re.replay(rec).unwrap();
                }
                let re_out = re.end_replay();
                assert!(
                    !re_out
                        .iter()
                        .any(|o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c2))
                );
                assert!(
                    !re_out
                        .iter()
                        .any(|o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c2))
                );
            }
        }

        #[test]
        fn test_signed_statement_completes_n_for_own_notarized_and_valid_finalize() {
            let epoch = Epoch::new(1);
            let (mut states, _schemes, verifier, genesis) = make_signed_cluster(7, epoch); // Q = 5, W = 3
            let round1 = Round::new(epoch, View::new(1));
            let round2 = Round::new(epoch, View::new(2));
            let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(91));
            let c2 = Candidate::new(round2, View::new(1), c1.id(), digest(92));

            // Two Notarized(c1) votes (N = 2 < W) plus c2's tuple linking to c1.
            assert!(
                states[0]
                    .vote(Participant::new(1), Vote::Notarized(c1.clone()))
                    .is_empty()
            );
            assert!(
                states[0]
                    .vote(Participant::new(2), Vote::Notarized(c1.clone()))
                    .is_empty()
            );
            assert!(
                states[0]
                    .vote(Participant::new(3), Vote::Notarized(c2.clone()))
                    .is_empty()
            );

            // Peer 3's Finalized(c2) links down to c1: N(c1) = {1, 2, 3} = W -> own Notarized(c1).
            let out_w = states[0].statement(Participant::new(3), Statement::Finalized(c2.clone()));
            assert!(
                out_w
                    .iter()
                    .any(|o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == c1)),
                "statement completing N(c1) = W must trigger own Notarized(c1)"
            );
            assert!(!states[0].is_notarized(View::new(1), &c1.id()));

            // Peer 4's Finalized(c2) completes N(c1) = {0, 1, 2, 3, 4} = Q with |F(c1)| = 2 < W.
            // Must latch Record::Notarized(c1) listing both staters and request Certify, without
            // moving the floor.
            let out_q = states[0].statement(Participant::new(4), Statement::Finalized(c2));
            let receipt = out_q
                .iter()
                .find_map(|o| match o {
                    Output::Record(Record::Notarized { candidate, signers })
                        if *candidate == c1 =>
                    {
                        Some(signers.clone())
                    }
                    _ => None,
                })
                .expect("statement completing N(c1) = Q must journal Record::Notarized(c1)");
            assert!(receipt.signers().iter().any(|p| p == Participant::new(3)));
            assert!(receipt.signers().iter().any(|p| p == Participant::new(4)));
            assert!(
                out_q
                    .iter()
                    .any(|o| matches!(o, Output::Certify { round, payload } if *round == round1 && *payload == c1.payload)),
                "statement-notarized c1 must request Certify"
            );
            assert_eq!(states[0].highest_finalized(), &genesis);

            // Certify(c1, true) casts a validly signed own Finalize(c1, sig) and advances to v2.
            let out_cert = states[0].certified(round1, c1.payload, true);
            let sig0 = out_cert
                .iter()
                .find_map(|o| match o {
                    Output::Broadcast(Vote::Finalize(c, sig)) if *c == c1 => Some(sig.clone()),
                    _ => None,
                })
                .expect("certifying statement-notarized c1 must cast signed own Finalize(c1)");
            assert!(
                verifier
                    .finalizer()
                    .verify(Participant::new(0), &c1.id(), &sig0),
                "own Finalize(c1) signature must verify under the epoch verifier"
            );
            assert_eq!(states[0].current_view(), View::new(2));
        }

        #[test]
        fn test_signed_mixed_signatures_and_statements_do_not_move_floor_and_late_sigs_assemble() {
            let epoch = Epoch::new(1);
            let round1 = Round::new(epoch, View::new(1));

            for sigs_first in [true, false] {
                let (mut states, schemes, verifier, genesis) = make_signed_cluster(7, epoch); // Q = 5, W = 3, f = 2
                let c1 = Candidate::new(round1, View::zero(), genesis.id(), digest(93));

                // Deliver Q - f = 3 valid Finalize signatures (peers 1, 2, 3) and f = 2 Finalized
                // statements (peers 4, 5) in both orders. Under Signed, statements do not count in
                // FV(c), so the floor must stay at genesis and no Finalization may be recorded.
                if sigs_first {
                    for peer in [1usize, 2, 3] {
                        let sig = sign_finalize(&schemes[peer], &c1);
                        let out = states[0].vote(
                            Participant::from_usize(peer),
                            Vote::Finalize(c1.clone(), sig),
                        );
                        assert!(
                            !out.iter().any(|o| matches!(
                                o,
                                Output::Record(Record::Finalized { .. })
                                    | Output::Report(Activity::Finalization(_))
                            )),
                            "sigs_first={sigs_first}: Q - f signatures must not finalize c1"
                        );
                    }
                    for peer in [4u32, 5] {
                        let out = states[0]
                            .statement(Participant::new(peer), Statement::Finalized(c1.clone()));
                        assert!(
                            !out.iter().any(|o| matches!(
                                o,
                                Output::Record(Record::Finalized { .. })
                                    | Output::Report(Activity::Finalization(_))
                            )),
                            "sigs_first={sigs_first}: f statements added to Q - f signatures must not move floor under Signed"
                        );
                    }
                } else {
                    for peer in [4u32, 5] {
                        let out = states[0]
                            .statement(Participant::new(peer), Statement::Finalized(c1.clone()));
                        assert!(
                            !out.iter().any(|o| matches!(
                                o,
                                Output::Record(Record::Finalized { .. })
                                    | Output::Report(Activity::Finalization(_))
                            )),
                            "sigs_first={sigs_first}: f statements (< W) must not finalize c1"
                        );
                    }
                    for peer in [1usize, 2, 3] {
                        let sig = sign_finalize(&schemes[peer], &c1);
                        let out = states[0].vote(
                            Participant::from_usize(peer),
                            Vote::Finalize(c1.clone(), sig),
                        );
                        assert!(
                            !out.iter().any(|o| matches!(
                                o,
                                Output::Record(Record::Finalized { .. })
                                    | Output::Report(Activity::Finalization(_))
                            )),
                            "sigs_first={sigs_first}: Q - f signatures added to f statements must not move floor under Signed"
                        );
                    }
                }

                assert_eq!(states[0].highest_finalized(), &genesis);
                assert!(!states[0].is_finalized(View::new(1), &c1.id()));

                // When the remaining f = 2 real signatures arrive late, the Q = 5 certificate is
                // assembled, journaled, verified, and reported.
                let sig4 = sign_finalize(&schemes[4], &c1);
                let out4 = states[0].vote(Participant::new(4), Vote::Finalize(c1.clone(), sig4));
                assert!(
                    !out4.iter().any(|o| matches!(
                        o,
                        Output::Record(Record::Finalized { .. })
                            | Output::Report(Activity::Finalization(_))
                    )),
                    "4 signatures (< Q = 5) must still wait for the fifth signature"
                );

                let sig5 = sign_finalize(&schemes[5], &c1);
                let out5 = states[0].vote(Participant::new(5), Vote::Finalize(c1.clone(), sig5));
                assert!(
                    out5.iter().any(|o| matches!(
                        o,
                        Output::Record(Record::Finalized { candidate, signers })
                            if *candidate == c1 && signers.is_finalization()
                    )),
                    "fifth signature must journal Record::Finalized carrying a certificate"
                );
                let fin = out5
                    .iter()
                    .find_map(|o| match o {
                        Output::Report(Activity::Finalization(f)) => Some(f.clone()),
                        _ => None,
                    })
                    .expect("fifth signature must report Activity::Finalization");
                let mut rng = test_rng();
                assert!(fin.verify(&mut rng, &verifier, &Sequential));
                assert_eq!(states[0].highest_finalized(), &c1);
            }
        }

        fn build_signed_finalization(
            schemes: &[Scheme<PublicKey, SignedEd>],
            cand: &Candidate<Sha256Digest>,
            signers: &[usize],
        ) -> Finalization<Scheme<PublicKey, SignedEd>, Sha256Digest> {
            let votes = signers
                .iter()
                .map(|&p| (Participant::from_usize(p), sign_finalize(&schemes[p], cand)));
            let inner = schemes[0]
                .finalizer()
                .assemble(votes)
                .expect("quorum must assemble");
            Finalization {
                proposal: cand.proposal(),
                certificate: Certificate::finalization(cand.parent_id, inner),
            }
        }

        #[test]
        fn test_signed_handover_install_above_equal_and_below_floor() {
            let epoch = Epoch::new(1);
            let (mut states, schemes, verifier, genesis) = make_signed_cluster(4, epoch); // Q = 3, W = 2
            let c1 = Candidate::new(
                Round::new(epoch, View::new(1)),
                View::zero(),
                genesis.id(),
                digest(11),
            );
            let c3 = Candidate::new(
                Round::new(epoch, View::new(3)),
                View::new(1),
                c1.id(),
                digest(13),
            );
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::new(3),
                c3.id(),
                digest(15),
            );
            let fin3 = build_signed_finalization(&schemes, &c3, &[1, 2, 3]);
            let fin5 = build_signed_finalization(&schemes, &c5, &[1, 2, 3]);

            // Row 1 (above floor, unseen view): node at genesis adopts c3 from peer certificate.
            let out_adopt = states[0].finalization(Participant::new(1), fin3.clone());
            assert!(
                out_adopt.iter().any(|o| matches!(
                    o,
                    Output::Record(Record::Finalized { candidate, signers })
                        if *candidate == c3 && signers.is_finalization()
                )),
                "above-floor handover must journal Record::Finalized with certificate"
            );
            assert!(
                out_adopt.iter().any(|o| matches!(
                    o,
                    Output::Report(Activity::Finalization(f)) if *f == fin3
                )),
                "above-floor handover must report Activity::Finalization"
            );
            assert!(
                out_adopt
                    .iter()
                    .any(|o| matches!(o, Output::Pruned(v) if *v == View::new(3))),
                "above-floor handover must emit Output::Pruned"
            );
            assert!(
                out_adopt
                    .iter()
                    .any(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(4))),
                "above-floor handover must advance cv past adopted floor"
            );
            assert_eq!(states[0].highest_finalized(), &c3);
            assert!(states[0].floor_has_cert);
            assert_eq!(states[0].kept_view(), View::new(3));
            // No peer vote credited and no local certify implied from the imported certificate.
            let vs3 = &states[0].views[&View::new(3)];
            assert!(vs3.senders.is_empty());
            assert!(vs3.candidates[&c3.id()].finalize.is_empty());
            assert!(!vs3.certified(&c3.payload));
            assert!(vs3.own.finalize.is_none());

            // Row 1 on an already-seen view preserves existing locks, own votes, and certify state,
            // and casts own floor Notarized + Finalize when already certified true.
            for peer in [1usize, 2] {
                let _ = states[0].vote(Participant::from_usize(peer), Vote::Notarized(c5.clone()));
            }
            let _ = states[0].vote(Participant::new(3), Vote::Notarized(c5.clone()));
            let _ = states[0].certified(Round::new(epoch, View::new(5)), c5.payload, true);
            let out_v5 = states[0].finalization(Participant::new(1), fin5);
            assert_eq!(states[0].highest_finalized(), &c5);
            assert!(states[0].floor_has_cert);
            assert_eq!(states[0].kept_view(), View::new(5));
            assert!(states[0].views[&View::new(5)].certified(&c5.payload));
            assert!(
                out_v5
                    .iter()
                    .any(|o| matches!(o, Output::Broadcast(Vote::Finalize(c, _)) if *c == c5))
                    || states[0].views[&View::new(5)].own.finalize.is_some(),
                "existing certified floor view must keep or cast own Finalize"
            );

            // Row 2 (equal to floor candidate): statement-derived floor upgrades without floor move.
            for stater in [Participant::new(2), Participant::new(3)] {
                let _ = states[1].statement(stater, Statement::Finalized(c3.clone()));
            }
            assert_eq!(states[1].highest_finalized(), &c3);
            assert!(!states[1].floor_has_cert);
            assert_eq!(states[1].kept_view(), View::zero());
            let out_eq = states[1].finalization(Participant::new(2), fin3.clone());
            assert!(out_eq.iter().any(|o| matches!(
                o,
                Output::Record(Record::Finalized { candidate, signers })
                    if *candidate == c3 && signers.is_finalization()
            )));
            assert!(out_eq.iter().any(|o| matches!(
                o,
                Output::Report(Activity::Finalization(f)) if *f == fin3
            )));
            assert!(
                !out_eq
                    .iter()
                    .any(|o| matches!(o, Output::Pruned(_) | Output::Entered { .. })),
                "equal-floor certificate upgrade must not move or prune the floor"
            );
            assert!(states[1].floor_has_cert);
            assert_eq!(states[1].kept_view(), View::new(3));
            assert!(states[1].views[&View::new(3)].senders.is_empty());
            // Re-sending the same equal-floor certificate is a no-op.
            assert!(
                states[1]
                    .finalization(Participant::new(3), fin3.clone())
                    .is_empty()
            );

            // Row 3 (strictly below statement-derived floor): report only, no journal or vote change.
            for stater in [Participant::new(1), Participant::new(3)] {
                let _ = states[2].statement(stater, Statement::Finalized(c5.clone()));
            }
            assert_eq!(states[2].highest_finalized(), &c5);
            assert!(!states[2].floor_has_cert);
            assert_eq!(states[2].kept_view(), View::zero());
            let cv_before = states[2].current_view();
            let tracked_views_before: Vec<View> = states[2].views.keys().copied().collect();
            let out_below = states[2].finalization(Participant::new(1), fin3.clone());
            assert_eq!(out_below.len(), 1);
            assert!(matches!(
                &out_below[0],
                Output::Report(Activity::Finalization(f)) if *f == fin3
            ));
            let mut rng = test_rng();
            assert!(fin3.verify(&mut rng, &verifier, &Sequential));
            assert_eq!(states[2].highest_finalized(), &c5);
            assert!(!states[2].floor_has_cert);
            assert_eq!(states[2].kept_view(), View::new(3));
            assert_eq!(states[2].current_view(), cv_before);
            assert_eq!(
                states[2].views.keys().copied().collect::<Vec<_>>(),
                tracked_views_before
            );
        }

        #[test]
        fn test_signed_handover_finalization_guards_and_zero_verifications() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let epoch = Epoch::new(1);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let verifies = Arc::new(AtomicUsize::new(0));
            let counting = CountingFinalizer {
                inner: fx.schemes[0].finalizer().clone(),
                verifies: verifies.clone(),
            };
            let scheme = Scheme::with_finalizer(
                fx.schemes[0].participants().clone(),
                fx.schemes[0].me(),
                counting,
            );
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            let mut node =
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis_payload));
            let _ = node.end_replay();

            let make_fin = |cand: &Candidate<Sha256Digest>,
                            sign_cand: &Candidate<Sha256Digest>|
             -> Finalization<Scheme<PublicKey, CountingFinalizer>, Sha256Digest> {
                let votes = [1usize, 2, 3].into_iter().map(|p| {
                    (
                        Participant::from_usize(p),
                        sign_finalize(&fx.schemes[p], sign_cand),
                    )
                });
                let inner = fx.schemes[0]
                    .finalizer()
                    .assemble(votes)
                    .expect("quorum must assemble");
                Finalization {
                    proposal: cand.proposal(),
                    certificate: Certificate::finalization(cand.parent_id, inner),
                }
            };

            let c2 = Candidate::new(
                Round::new(epoch, View::new(2)),
                View::zero(),
                genesis.id(),
                digest(22),
            );
            let c4 = Candidate::new(
                Round::new(epoch, View::new(4)),
                View::new(2),
                c2.id(),
                digest(24),
            );
            let c4_conflict = Candidate::new(
                Round::new(epoch, View::new(4)),
                View::new(2),
                c2.id(),
                digest(99),
            );
            let c4_bad_parent = Candidate::new(
                Round::new(epoch, View::new(4)),
                View::new(2),
                genesis.id(),
                digest(24),
            );
            let c6 = Candidate::new(
                Round::new(epoch, View::new(6)),
                View::new(4),
                c4.id(),
                digest(26),
            );

            // 1. Wrong epoch drops silently before structural checks (even with Receipt / view 0).
            let wrong_epoch_fin = Finalization {
                proposal: crate::simplex::types::Proposal::new(
                    Round::new(Epoch::new(9), View::zero()),
                    View::zero(),
                    digest(1),
                ),
                certificate: Certificate::new(4, [Participant::new(1)]).unwrap(),
            };
            assert!(
                node.finalization(Participant::new(1), wrong_epoch_fin)
                    .is_empty()
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 0);

            // 2. Structural rejects each block with InvalidCertificate and cost 0 verifications.
            let receipt_fin = Finalization {
                proposal: c2.proposal(),
                certificate: Certificate::new(
                    4,
                    [
                        Participant::new(1),
                        Participant::new(2),
                        Participant::new(3),
                    ],
                )
                .unwrap(),
            };
            let v0_fin = Finalization {
                proposal: crate::simplex::types::Proposal::new(
                    Round::new(epoch, View::zero()),
                    View::zero(),
                    digest(2),
                ),
                certificate: make_fin(&c2, &c2).certificate,
            };
            let vmax_fin = Finalization {
                proposal: crate::simplex::types::Proposal::new(
                    Round::new(epoch, View::new(u64::MAX)),
                    View::zero(),
                    digest(3),
                ),
                certificate: make_fin(&c2, &c2).certificate,
            };
            let bad_parent_eq = Finalization {
                proposal: crate::simplex::types::Proposal::new(
                    Round::new(epoch, View::new(2)),
                    View::new(2),
                    digest(4),
                ),
                certificate: make_fin(&c2, &c2).certificate,
            };
            let bad_parent_gt = Finalization {
                proposal: crate::simplex::types::Proposal::new(
                    Round::new(epoch, View::new(2)),
                    View::new(5),
                    digest(5),
                ),
                certificate: make_fin(&c2, &c2).certificate,
            };
            for bad in [receipt_fin, v0_fin, vmax_fin, bad_parent_eq, bad_parent_gt] {
                let out = node.finalization(Participant::new(1), bad);
                assert_eq!(
                    out,
                    vec![Output::Block {
                        sender: Participant::new(1),
                        reason: BlockReason::InvalidCertificate,
                    }]
                );
            }
            assert_eq!(verifies.load(Ordering::SeqCst), 0);
            assert_eq!(node.highest_finalized(), &genesis);
            assert_eq!(node.kept_view(), View::zero());

            // 3. Cryptographically invalid certificate costs 1 verification, blocks, changes nothing.
            let bad_sig_fin = make_fin(&c2, &c6);
            let out_bad = node.finalization(Participant::new(2), bad_sig_fin);
            assert_eq!(
                out_bad,
                vec![Output::Block {
                    sender: Participant::new(2),
                    reason: BlockReason::InvalidCertificate,
                }]
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 1);
            assert_eq!(node.highest_finalized(), &genesis);
            assert_eq!(node.kept_view(), View::zero());

            // 4. Conflicting candidate at statement floor view drops unverified (0 verifications).
            for stater in [Participant::new(1), Participant::new(2)] {
                let _ = node.statement(stater, Statement::Finalized(c4.clone()));
            }
            assert_eq!(node.highest_finalized(), &c4);
            assert_eq!(node.kept_view(), View::zero());
            // Different payload and different parent_id at floor view 4 both drop unverified.
            assert!(
                node.finalization(Participant::new(1), make_fin(&c4_conflict, &c6))
                    .is_empty()
            );
            assert!(
                node.finalization(Participant::new(1), make_fin(&c4_bad_parent, &c6))
                    .is_empty()
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 1);

            // 5. Accept valid c4 (verifies -> 2, w = 4), then views <= w drop unverified even with bad sigs.
            let out_ok = node.finalization(Participant::new(1), make_fin(&c4, &c4));
            assert!(
                out_ok
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 2);
            assert_eq!(node.kept_view(), View::new(4));

            assert!(
                node.finalization(Participant::new(1), make_fin(&c4, &c6))
                    .is_empty()
            );
            assert!(
                node.finalization(Participant::new(1), make_fin(&c2, &c6))
                    .is_empty()
            );
            assert_eq!(verifies.load(Ordering::SeqCst), 2);
        }

        #[test]
        fn test_signed_handover_have_flood_margin_and_roles() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let epoch = Epoch::new(1);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let elector = RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());

            let c2 = Candidate::new(
                Round::new(epoch, View::new(2)),
                View::zero(),
                genesis.id(),
                digest(32),
            );
            let c4 = Candidate::new(
                Round::new(epoch, View::new(4)),
                View::new(2),
                c2.id(),
                digest(34),
            );
            let c6 = Candidate::new(
                Round::new(epoch, View::new(6)),
                View::new(4),
                c4.id(),
                digest(36),
            );
            let fin2 = build_signed_finalization(&fx.schemes, &c2, &[0, 1, 2]);
            let fin4 = build_signed_finalization(&fx.schemes, &c4, &[0, 1, 2]);

            let assert_single_have = |outputs: &[Output<_, _, _>], expected: View| {
                let haves: Vec<Round> = outputs
                    .iter()
                    .filter_map(|o| match o {
                        Output::BroadcastHave(round) => Some(*round),
                        _ => None,
                    })
                    .collect();
                assert_eq!(
                    haves,
                    vec![Round::new(epoch, expected)],
                    "periodic tick of a signed participant must emit exactly one BroadcastHave({expected:?})"
                );
            };

            // 1. Signer at genesis emits exactly one Have(0) even with empty summary, and no Have on timeout.
            let mut holder = State::with_floor(
                epoch,
                fx.schemes[0].clone(),
                elector.clone(),
                Floor::Genesis(genesis_payload),
            );
            let _ = holder.end_replay();
            let tick0 = holder.summary_tick();
            assert!(!tick0.iter().any(|o| matches!(o, Output::BroadcastBatch(_))));
            assert_single_have(&tick0, View::zero());
            assert_eq!(
                tick0,
                vec![Output::BroadcastHave(Round::new(epoch, View::zero()))]
            );
            let to_out = holder.timeout(View::new(1), TimeoutReason::Leader);
            assert!(!to_out.iter().any(|o| matches!(o, Output::BroadcastHave(_))));

            // 2. Verifier-only instance emits neither Have nor answers.
            let mut observer = State::with_floor(
                epoch,
                fx.verifier.clone(),
                elector.clone(),
                Floor::Finalized(fin2.clone()),
            );
            let _ = observer.end_replay();
            assert_eq!(observer.kept_view(), View::new(2));
            assert!(observer.summary_tick().is_empty());
            assert!(
                observer
                    .have(Participant::new(1), Round::new(epoch, View::zero()))
                    .is_empty()
            );

            // 3. Keyless participant (Membership::Member) emits Have even with empty summary and answers.
            let member_scheme = Scheme::with_finalizer(
                fx.schemes[0].participants().clone(),
                Some(commonware_cryptography::certificate::Membership::Member(
                    Participant::new(3),
                )),
                fx.verifier.finalizer().clone(),
            );
            let mut member = State::with_floor(
                epoch,
                member_scheme,
                elector,
                Floor::Finalized(fin2.clone()),
            );
            let _ = member.end_replay();
            assert_eq!(member.me(), None);
            assert_eq!(member.participant_index(), Some(Participant::new(3)));
            let m_tick = member.summary_tick();
            assert!(
                !m_tick
                    .iter()
                    .any(|o| matches!(o, Output::BroadcastBatch(_)))
            );
            assert_single_have(&m_tick, View::new(2));
            assert_eq!(
                m_tick,
                vec![Output::BroadcastHave(Round::new(epoch, View::new(2)))]
            );
            let m_ans = member.have(Participant::new(1), Round::new(epoch, View::zero()));
            assert_eq!(
                m_ans,
                vec![Output::Send {
                    to: Participant::new(1),
                    message: Message::Finalization(fin2.clone()),
                }]
            );

            // 4. Margin (held) and Have flood (answered): holder acquires c2, does NOT answer
            // before ticking (held = 0), answers after ticking (held = 2), ignores flood, and
            // does NOT answer a peer behind only a certificate newer than the last tick (c4).
            let _ = holder.finalization(Participant::new(1), fin2);
            assert_eq!(holder.kept_view(), View::new(2));
            assert!(
                holder
                    .have(Participant::new(1), Round::new(epoch, View::zero()))
                    .is_empty(),
                "must not answer before periodic tick updates held"
            );
            let tick1 = holder.summary_tick();
            assert_single_have(&tick1, View::new(2));
            assert!(
                !tick1.iter().any(|o| matches!(o, Output::Send { .. })),
                "must never answer a silent peer on tick"
            );

            // Acquire newer c4 between ticks (held = 2, w = 4). Peer at Have(2) is NOT answered.
            let _ = holder.finalization(Participant::new(1), fin4.clone());
            assert_eq!(holder.kept_view(), View::new(4));
            assert!(
                holder
                    .have(Participant::new(2), Round::new(epoch, View::new(2)))
                    .is_empty(),
                "peer only behind a certificate newer than last tick must not be answered"
            );

            // Peer 1 flooding Have(0) gets exactly 1 unicast (carrying latest kept = c4).
            let ans1 = holder.have(Participant::new(1), Round::new(epoch, View::zero()));
            assert_eq!(
                ans1,
                vec![Output::Send {
                    to: Participant::new(1),
                    message: Message::Finalization(fin4.clone()),
                }]
            );
            for _ in 0..8 {
                assert!(
                    holder
                        .have(Participant::new(1), Round::new(epoch, View::zero()))
                        .is_empty(),
                    "Have flood within one tick must not send a second answer"
                );
            }
            // Timeout does not reset held or answered.
            let _ = holder.timeout(holder.current_view(), TimeoutReason::Advance);
            assert!(
                holder
                    .have(Participant::new(1), Round::new(epoch, View::zero()))
                    .is_empty()
            );

            // Next periodic tick updates held := 4 and clears answered. Peer 1 gets 1 answer again.
            let tick2 = holder.summary_tick();
            assert_single_have(&tick2, View::new(4));
            assert_eq!(
                holder.have(Participant::new(1), Round::new(epoch, View::new(2))),
                vec![Output::Send {
                    to: Participant::new(1),
                    message: Message::Finalization(fin4.clone()),
                }]
            );

            // 5. Holder whose floor moves on by W statements (c6) still answers from kept (c4).
            for stater in [Participant::new(1), Participant::new(2)] {
                let _ = holder.statement(stater, Statement::Finalized(c6.clone()));
            }
            assert_eq!(holder.highest_finalized(), &c6);
            assert!(!holder.floor_has_cert);
            assert_eq!(holder.kept_view(), View::new(4));
            let tick3 = holder.summary_tick();
            assert_single_have(&tick3, View::new(4));
            assert_eq!(
                holder.have(Participant::new(3), Round::new(epoch, View::zero())),
                vec![Output::Send {
                    to: Participant::new(3),
                    message: Message::Finalization(fin4),
                }]
            );

            // 6. Pure unsigned variant emits no Have and ignores have/finalization.
            let (mut pure_states, _) = make_started_cluster(4, epoch);
            assert!(
                !pure_states[0]
                    .summary_tick()
                    .iter()
                    .any(|o| matches!(o, Output::BroadcastHave(_)))
            );
            assert!(
                pure_states[0]
                    .have(Participant::new(1), Round::new(epoch, View::zero()))
                    .is_empty()
            );
        }

        #[test]
        fn test_signed_handover_restart_three_recovery_cuts_and_replay_orders() {
            let mut rng = test_rng();
            let fx = signed_ed25519_fixture(&mut rng, NS, 4);
            let epoch = Epoch::new(1);
            let genesis_payload = digest(0);
            let genesis = Candidate::genesis(epoch, genesis_payload);
            let elector = RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());

            let c3 = Candidate::new(
                Round::new(epoch, View::new(3)),
                View::zero(),
                genesis.id(),
                digest(43),
            );
            let c5 = Candidate::new(
                Round::new(epoch, View::new(5)),
                View::new(3),
                c3.id(),
                digest(45),
            );
            let c8 = Candidate::new(
                Round::new(epoch, View::new(8)),
                View::new(5),
                c5.id(),
                digest(48),
            );
            let fin3 = build_signed_finalization(&fx.schemes, &c3, &[0, 1, 2]);
            let fin5 = build_signed_finalization(&fx.schemes, &c5, &[0, 1, 2]);
            let receipt5 = Certificate::<<SignedEd as Finalizer>::Certificate>::new(
                4,
                [Participant::new(1), Participant::new(2)],
            )
            .unwrap();
            let receipt8 = Certificate::<<SignedEd as Finalizer>::Certificate>::new(
                4,
                [Participant::new(1), Participant::new(2)],
            )
            .unwrap();

            // Cut 1: configured certificate (v5) below a replayed statement receipt (v8) -> w = 5.
            let mut cut1 = State::with_floor(
                epoch,
                fx.schemes[0].clone(),
                elector.clone(),
                Floor::Finalized(fin5.clone()),
            );
            cut1.replay(Record::Finalized {
                candidate: c8.clone(),
                signers: receipt8.clone(),
            })
            .unwrap();
            let out1 = cut1.end_replay();
            assert_eq!(cut1.highest_finalized(), &c8);
            assert!(!cut1.floor_has_cert);
            assert_eq!(cut1.kept_view(), View::new(5));
            assert!(out1.iter().any(|o| matches!(
                o,
                Output::Report(Activity::Finalization(f)) if *f == fin5
            )));
            assert!(
                cut1.summary_tick()
                    .contains(&Output::BroadcastHave(Round::new(epoch, View::new(5))))
            );
            // Certificate below w = 5 is dropped unverified.
            assert!(
                cut1.finalization(Participant::new(1), fin3.clone())
                    .is_empty()
            );

            // Cut 2: surviving unpruned certified record (v5) below a replayed receipt (v8) -> w = 5.
            let mut cut2 = State::with_floor(
                epoch,
                fx.schemes[0].clone(),
                elector.clone(),
                Floor::Genesis(genesis_payload),
            );
            cut2.replay(Record::Finalized {
                candidate: c5.clone(),
                signers: fin5.certificate.clone(),
            })
            .unwrap();
            cut2.replay(Record::Finalized {
                candidate: c8.clone(),
                signers: receipt8.clone(),
            })
            .unwrap();
            let out2 = cut2.end_replay();
            assert_eq!(cut2.highest_finalized(), &c8);
            assert!(!cut2.floor_has_cert);
            assert_eq!(cut2.kept_view(), View::new(5));
            assert!(out2.iter().any(|o| matches!(
                o,
                Output::Report(Activity::Finalization(f)) if *f == fin5
            )));
            assert!(
                cut2.summary_tick()
                    .contains(&Output::BroadcastHave(Round::new(epoch, View::new(5))))
            );
            assert!(cut2.finalization(Participant::new(1), fin3).is_empty());

            // Cut 3: only a receipt (v8) survives after prune -> w = 0, accepts and reports v5 below floor.
            let mut cut3 = State::with_floor(
                epoch,
                fx.schemes[0].clone(),
                elector.clone(),
                Floor::Genesis(genesis_payload),
            );
            cut3.replay(Record::Finalized {
                candidate: c8.clone(),
                signers: receipt8,
            })
            .unwrap();
            let out3 = cut3.end_replay();
            assert_eq!(cut3.highest_finalized(), &c8);
            assert!(!cut3.floor_has_cert);
            assert_eq!(cut3.kept_view(), View::zero());
            assert!(
                !out3
                    .iter()
                    .any(|o| matches!(o, Output::Report(Activity::Finalization(_))))
            );
            assert!(
                cut3.summary_tick()
                    .contains(&Output::BroadcastHave(Round::new(epoch, View::zero())))
            );
            let below3 = cut3.finalization(Participant::new(1), fin5.clone());
            assert_eq!(
                below3,
                vec![Output::Report(Activity::Finalization(fin5.clone()))]
            );
            assert_eq!(cut3.kept_view(), View::new(5));

            // Replay order: receipt then certificate AND certificate then receipt at v5 -> w = 5.
            for receipt_first in [true, false] {
                let mut node = State::with_floor(
                    epoch,
                    fx.schemes[0].clone(),
                    elector.clone(),
                    Floor::Genesis(genesis_payload),
                );
                let rec_r = Record::Finalized {
                    candidate: c5.clone(),
                    signers: receipt5.clone(),
                };
                let rec_c = Record::Finalized {
                    candidate: c5.clone(),
                    signers: fin5.certificate.clone(),
                };
                if receipt_first {
                    node.replay(rec_r).unwrap();
                    node.replay(rec_c).unwrap();
                } else {
                    node.replay(rec_c).unwrap();
                    node.replay(rec_r).unwrap();
                }
                let out = node.end_replay();
                assert_eq!(node.highest_finalized(), &c5);
                assert!(node.floor_has_cert);
                assert_eq!(node.kept_view(), View::new(5));
                let fin_reports: Vec<_> = out
                    .iter()
                    .filter(|o| matches!(o, Output::Report(Activity::Finalization(_))))
                    .collect();
                assert_eq!(
                    fin_reports.len(),
                    1,
                    "receipt_first={receipt_first}: must report certificate once"
                );
                assert!(
                    node.finalization(Participant::new(1), fin5.clone())
                        .is_empty()
                );
            }
        }
    }
}
