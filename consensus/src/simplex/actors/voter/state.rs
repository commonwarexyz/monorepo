use super::{
    super::Kind,
    round::{Round, VerifyRequest},
};
use crate::{
    History, Viewable,
    simplex::{
        Floor, Lookahead, Viewport,
        actors::span::MISSING_SPAN,
        elector::{Elector, Mode as _},
        metrics::{HandoffAbandonedReason, Leader, Timeout, TimeoutReason},
        scheme::Scheme,
        types::{
            Artifact, Context, Finalization, Finalize, Kind as CertificateKind, Notarization,
            Notarize, Nullification, Nullify, Proposal, Subject, Vote,
        },
    },
    types::{Epoch, Participant, Round as Rnd, TermLength, View, ViewDelta},
};
use commonware_cryptography::{Digest, certificate};
use commonware_runtime::{
    Clock, Metrics,
    telemetry::metrics::{Counter, CounterFamily, Gauge, GaugeExt, MetricsExt as _},
};
use commonware_utils::{Array, futures::Aborter};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    mem::{replace, take},
    sync::Arc,
    time::{Duration, SystemTime},
};
use tracing::{Span, debug, warn};

/// The view number of the genesis block.
const GENESIS_VIEW: View = View::zero();

/// Reasons a proposal's ancestry cannot yet produce a verification context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum ParentPayloadError {
    #[error("proposal view {proposal_view} is not after parent view {parent_view}")]
    ParentNotBeforeProposal {
        proposal_view: View,
        parent_view: View,
    },
    #[error(
        "intra-term proposal view {proposal_view} skips views between parent view {parent_view} and itself"
    )]
    IntraTermProposalSkipsViews {
        proposal_view: View,
        parent_view: View,
    },
    #[error(
        "proposal view {proposal_view} references parent view {parent_view} below last finalized view {last_finalized}"
    )]
    ParentBeforeFinalized {
        proposal_view: View,
        parent_view: View,
        last_finalized: View,
    },
    #[error(
        "proposal view {proposal_view} references parent view {parent_view} but view {missing_view} is not nullified"
    )]
    MissingNullification {
        proposal_view: View,
        parent_view: View,
        missing_view: View,
    },
    #[error(
        "proposal view {proposal_view} references parent view {parent_view} but the parent is not certified"
    )]
    ParentNotCertified {
        proposal_view: View,
        parent_view: View,
    },
}

impl ParentPayloadError {
    /// Returns whether the ancestry error permanently invalidates the proposal.
    const fn invalid_proposal(self) -> bool {
        match self {
            Self::ParentNotBeforeProposal { .. }
            | Self::IntraTermProposalSkipsViews { .. }
            | Self::ParentBeforeFinalized { .. } => true,
            Self::MissingNullification { .. } | Self::ParentNotCertified { .. } => false,
        }
    }
}

/// A proposal opportunity selected by the consensus state machine.
pub(super) enum ProposalRequest<D: Digest, N: Array> {
    /// A term-start proposal on the outgoing term's uncertified final view, requested through
    /// `prepare`.
    Prepare(Context<D, N>),
    /// A proposal on certified or intra-term ancestry, requested through `propose`.
    Propose(Context<D, N>),
}

impl<D: Digest, N: Array> ProposalRequest<D, N> {
    /// Returns whether this request prepares a pipelined handoff.
    pub(super) const fn is_handoff(&self) -> bool {
        matches!(self, Self::Prepare(_))
    }

    /// Returns the proposal context.
    pub(super) const fn context(&self) -> &Context<D, N> {
        match self {
            Self::Prepare(context) | Self::Propose(context) => context,
        }
    }

    /// Consumes the request and returns its proposal context.
    pub(super) fn into_context(self) -> Context<D, N> {
        match self {
            Self::Prepare(context) | Self::Propose(context) => context,
        }
    }
}

impl<D: Digest, N: Array> Viewable for ProposalRequest<D, N> {
    fn view(&self) -> View {
        self.context().view()
    }
}

/// Outcome of [State::try_verify].
pub enum Verify<S: certificate::Roster, D: Digest> {
    Ready(Context<D, S::Name>, Proposal<D>),
    Resolve {
        proposal: View,
        view: View,
        kind: Kind,
        target: S::Name,
    },
    Wait,
}

/// A certificate fetch justified by a blocked certification (see
/// [`State::certify_candidates`]).
pub struct CertificateFetch {
    /// View of the candidate that exposed the missing certificate.
    pub proposal: View,
    /// View whose notarization is needed.
    pub view: View,
}

/// Configuration for initializing [`State`].
pub struct Config<S: certificate::StatefulSigner, L: Elector<S>> {
    pub scheme: S,
    pub elector: L,
    pub epoch: Epoch,
    pub view_retention: ViewDelta,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    pub timeout_retry: Duration,
    pub skip_budget: u64,
}

/// Per-[Epoch] state machine.
///
/// Tracks proposals, local votes and certificate status for each view.
/// The [crate::simplex::actors::batcher] aggregates and verifies votes.
pub struct State<E: Clock + CryptoRng + Metrics, S: Scheme<D>, L: Elector<S>, D: Digest> {
    context: E,
    // Individual signature schemes own the committee keys. Share one roster across all views.
    scheme: Arc<S>,
    elector: L,
    epoch: Epoch,

    /// Cached term length and local optimistic-lookahead policy.
    lookahead: Lookahead,
    view_retention: ViewDelta,
    leader_timeout: Duration,
    certification_timeout: Duration,
    timeout_retry: Duration,
    skip_budget: u64,
    view: View,
    last_finalized: View,
    genesis: Option<D>,
    views: BTreeMap<View, Round<S, D>>,

    /// Monotone cursor for the oldest entered, unfinalized view (the anchor of
    /// the stall timeout). See [`Self::next_stall_timeout`].
    stall_anchor: View,

    /// Only the current view can retry a timeout. Replay restores the signed
    /// vote so a retry never spends a second signing slot.
    nullify_vote: Option<Box<Nullify<S>>>,

    /// Views for which we have voted to nullify.
    ///
    /// Used to enforce the term safety rule that suppresses later same-term
    /// finalize votes until a covering finalization is observed.
    nullify_views: BTreeSet<View>,

    /// Views for which we have nullification certificates. Used to answer term-level
    /// nullification queries efficiently (for parent validation and entry certificate fallback)
    /// without scanning all tracked rounds.
    nullification_views: BTreeSet<View>,

    /// Views with a local certification rejection not covered by finalization.
    /// A rejected view cannot support same-term descendant ancestry.
    /// Every entry remains above the retention floor, so [`Self::prune`] skips
    /// this set.
    failed_certifications: BTreeSet<View>,

    certification_candidates: BTreeSet<View>,
    outstanding_certifications: BTreeSet<View>,

    current_view: Gauge,
    tracked_views: Gauge,
    issuance_window_probes: Counter,
    timeouts: CounterFamily<Timeout>,
    nullifications: CounterFamily<Leader<S::Name>>,
}

impl<E: Clock + CryptoRng + Metrics, S: Scheme<D>, L: Elector<S>, D: Digest> State<E, S, L, D> {
    /// Returns true when `view` is within the optimistic *issuance* window:
    /// a directly-notarized anchor exists and `view` sits at most
    /// `optimistic_views` hops above the anchor's child (see
    /// [`Lookahead::issuance_floor`]).
    ///
    /// The scanned range spans at most `optimistic_views + 1` views, so
    /// reading the rounds directly is cheap and avoids maintaining a parallel
    /// index that could drift from them.
    fn in_issuance_window(&self, view: View) -> bool {
        let Some(floor) = self.lookahead.issuance_floor(view) else {
            return false;
        };
        // Genesis counts as a directly notarized anchor.
        if floor == GENESIS_VIEW {
            return true;
        }

        let mut probes = 0;
        let in_window = self.views.range(floor..view).any(|(_, round)| {
            probes += 1;
            round.is_directly_notarized()
        });
        self.issuance_window_probes.inc_by(probes);
        in_window
    }

    /// Returns true when `pending` is inside the optimistic issuance window
    /// opened by directly-notarized `anchor`.
    fn in_issuance_window_from(&self, anchor: View, pending: View) -> bool {
        anchor < pending
            && self
                .lookahead
                .issuance_floor(pending)
                .is_some_and(|floor| floor <= anchor)
    }

    /// Returns the lowest tracked view at or above `from`.
    ///
    /// A cursor keeps the forward scans in [`Self::try_propose`] and
    /// [`Self::try_verify`] allocation-free and lets their bodies take
    /// `&mut self`.
    fn next_tracked_view(&self, from: View) -> Option<View> {
        self.views.range(from..).next().map(|(&view, _)| view)
    }

    pub fn new(context: E, cfg: Config<S, L>) -> Self {
        let current_view = context.gauge("current_view", "current view");
        let tracked_views = context.gauge("tracked_views", "tracked views");
        let issuance_window_probes = context.counter(
            "issuance_window_probes",
            "rounds inspected for optimistic issuance anchors",
        );
        let timeouts = context.family("timeouts", "timed out views");
        let nullifications = context.family("nullifications", "nullifications");

        let lookahead = Lookahead::new(&cfg.elector.terms());
        Self {
            context,
            scheme: Arc::new(cfg.scheme),
            elector: cfg.elector,
            epoch: cfg.epoch,
            lookahead,
            view_retention: cfg.view_retention,
            leader_timeout: cfg.leader_timeout,
            certification_timeout: cfg.certification_timeout,
            timeout_retry: cfg.timeout_retry,
            skip_budget: cfg.skip_budget,
            view: GENESIS_VIEW,
            last_finalized: GENESIS_VIEW,
            genesis: None,
            views: BTreeMap::new(),
            stall_anchor: GENESIS_VIEW,
            nullify_vote: None,
            nullify_views: BTreeSet::new(),
            nullification_views: BTreeSet::new(),
            failed_certifications: BTreeSet::new(),
            certification_candidates: BTreeSet::new(),
            outstanding_certifications: BTreeSet::new(),
            current_view,
            tracked_views,
            issuance_window_probes,
            timeouts,
            nullifications,
        }
    }

    /// Seeds the state machine with the genesis payload and advances into view 1.
    pub fn set_genesis(&mut self, genesis: D) {
        self.genesis = Some(genesis);
        self.enter_view(GENESIS_VIEW.next());
        self.set_leader(GENESIS_VIEW.next(), None);
    }

    /// Seeds the state machine from the configured floor.
    pub fn set_floor(&mut self, floor: Floor<S, D>) -> Option<Finalization<S, D>> {
        match floor {
            Floor::Genesis(genesis) => {
                self.set_genesis(genesis);
                None
            }
            Floor::Finalized(finalization) => {
                self.add_finalization(&finalization);
                Some(finalization)
            }
        }
    }

    /// Returns the epoch managed by this state machine.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Returns the view currently being driven.
    pub const fn current_view(&self) -> View {
        self.view
    }

    /// Returns the highest finalized view we have observed.
    pub const fn last_finalized(&self) -> View {
        self.last_finalized
    }

    /// Returns the lowest view that must remain in memory to satisfy the activity timeout.
    pub const fn min_active(&self) -> View {
        self.viewport().floor()
    }

    /// Returns the term length of the elector.
    const fn term_length(&self) -> TermLength {
        self.lookahead.term_length
    }

    /// Returns the window of views this state machine tracks.
    const fn viewport(&self) -> Viewport {
        Viewport {
            finalized: self.last_finalized,
            current: self.view,
            view_retention: self.view_retention,
            lookahead: self.lookahead,
        }
    }

    /// Returns whether a vote for `pending` is tracked (see [Viewport::admits_vote]).
    pub fn admits_vote(&self, pending: View) -> bool {
        self.viewport().admits_vote(pending)
    }

    /// Returns whether a certificate for `pending` is tracked (see
    /// [Viewport::admits_certificate]).
    pub const fn admits_certificate(&self, pending: View) -> bool {
        self.viewport().admits_certificate(pending)
    }

    /// Returns whether `view` is eligible for locally emitted work under this
    /// node's lookahead policy.
    fn admits_outbound(&self, view: View) -> bool {
        self.lookahead.admits_outbound(self.view, view)
    }

    /// Returns true when the local signer is the participant with index `idx`.
    pub fn is_me(&self, idx: Participant) -> bool {
        self.scheme.me().is_some_and(|m| m.signer() == Some(idx))
    }

    /// Advances the view.
    fn enter_view(&mut self, view: View) -> bool {
        if view <= self.view {
            return false;
        }

        let now = self.context.current();
        let leader_deadline = now + self.leader_timeout;
        let certification_deadline = now + self.certification_timeout;
        let stall_deadline = self
            .elector
            .terms()
            .stall_timeout()
            .map(|timeout| now + timeout);

        let round = self.create_round(view);
        round.mark_entered(now);
        round.open_span();
        round.set_deadlines(leader_deadline, certification_deadline, stall_deadline);
        self.view = view;
        self.nullify_vote = None;

        // Update metrics
        let _ = self.current_view.try_set(view.get());
        true
    }

    /// Returns true if the round for `view` exists and has a leader.
    fn leader_is_set(&self, view: View) -> bool {
        self.views
            .get(&view)
            .is_some_and(|round| round.leader().is_some())
    }

    /// Sets the leader for the given view if it is not already set.
    fn set_leader(&mut self, view: View, certificate: Option<&S::Certificate>) {
        if self.leader_is_set(view) {
            return;
        }
        let leader = self
            .elector
            .elect(Rnd::new(self.epoch, view), L::Mode::input(certificate));
        self.create_round(view).set_leader(leader);
    }

    /// Copies the same-term stable leader into an optimistic successor whose leader is unset.
    /// Keeping an existing leader makes repeated inheritance idempotent.
    fn inherit_leader(&mut self, from: View, to: View) {
        if self.leader_is_set(to) {
            return;
        }
        let Some(leader) = self
            .views
            .get(&from)
            .and_then(|round| round.leader())
            .map(|leader| leader.idx)
        else {
            return;
        };
        self.create_round(to).set_leader(leader);
    }

    /// Ensures a round exists for the given view.
    fn create_round(&mut self, view: View) -> &mut Round<S, D> {
        self.views
            .entry(view)
            .or_insert_with(|| Round::new(Arc::clone(&self.scheme), Rnd::new(self.epoch, view)))
    }

    /// Returns the root span for `view`, or `MISSING_SPAN` if the view is not
    /// tracked or already decided.
    pub fn view_span(&self, view: View) -> &Span {
        self.views
            .get(&view)
            .map_or(&MISSING_SPAN, |round| round.span())
    }

    /// Closes the root span of every decided view (at or below the finalized
    /// view) so each view trace ends when the chain commits it rather than when
    /// the round is later pruned.
    pub fn close_decided_spans(&mut self) {
        for (_, round) in self.views.range_mut(..=self.last_finalized) {
            round.close_span();
        }
    }

    /// Returns the next timeout deadline and its reason.
    pub fn next_timeout(&mut self) -> (SystemTime, TimeoutReason) {
        let now = self.context.current();
        let timeout_retry = self.timeout_retry;
        let allow_latched_timeout = self.has_skip_budget();
        let round_timeout = {
            // The current round always has a pending timeout:
            // `Round::next_timeout` only returns `None` for rounds that are
            // finalized, broadcast a finalize, or are certified with a
            // proposal, and `certified` and `add_finalization` enter the next
            // view before a round reaches any of those states.
            let round = self
                .views
                .get_mut(&self.view)
                .expect("current round must exist");
            round
                .next_timeout(now, timeout_retry, allow_latched_timeout)
                .expect("current round must always have a timeout")
        };

        // Once the current view is retrying a nullify, retry cadence should be governed
        // by timeout_retry. An older expired same-term stall deadline may still
        // exist for the first unfinalized view in the term.
        if matches!(round_timeout.1, TimeoutReason::Retry) {
            return round_timeout;
        }

        // The stall anchor only overrides a round timeout that has not
        // itself expired: when both are due, the round's reason (e.g. a latched
        // LeaderNullify or InvalidProposal) is the more diagnostic label for
        // the nullify metric.
        self.next_stall_timeout()
            .filter(|&deadline| deadline <= round_timeout.0 && now < round_timeout.0)
            .map(|deadline| (deadline, TimeoutReason::StallTimeout))
            .unwrap_or(round_timeout)
    }

    /// Returns whether the current term has skip budget remaining.
    const fn has_skip_budget(&self) -> bool {
        let term_length = self.term_length();
        let first_unfinalized = self.last_finalized.next().term_index(term_length);
        let current = self.view.term_index(term_length);
        let spent = current
            .checked_sub(first_unfinalized)
            .expect("current term must not precede the first unfinalized term");
        spent < self.skip_budget
    }

    /// Returns the oldest entered, unfinalized view's stall deadline in
    /// the current term, advancing the cached anchor past skipped rounds.
    ///
    /// Returns `None` when no stall timeout is configured (rounds never
    /// arm a deadline).
    fn next_stall_timeout(&mut self) -> Option<SystemTime> {
        let term_start = self.view.term_start(self.term_length());
        let unfinalized_view = self.last_finalized.next().max(term_start);

        // The oldest unfinalized view may never have been entered (e.g., we
        // jumped past it by certifying a future notarization), and a skipped
        // round never acquires a deadline (views are entered in order), so we
        // anchor on the oldest entered, unfinalized view in the current term.
        // `stall_anchor` advances monotonically past skipped rounds,
        // keeping the scan amortized constant time (it always terminates by
        // the current view's round, which was entered).
        let start = self.stall_anchor.max(unfinalized_view);
        let (anchor, deadline) = self
            .views
            .range(start..=self.view)
            .find_map(|(view, round)| round.stall_deadline().map(|d| (*view, d)))?;
        self.stall_anchor = anchor;
        Some(deadline)
    }

    /// Returns `(is_retry, nullify)` for the current view. A different view, a finalize decision or
    /// an inability to sign yields `None`.
    ///
    /// When the leader is known, the first signed nullify vote increments the timeout counter for
    /// that leader and the `reason` from [`Self::next_timeout`]. Retries leave the counter
    /// unchanged.
    pub fn construct_nullify(
        &mut self,
        view: View,
        reason: TimeoutReason,
    ) -> Option<(bool, Nullify<S>)> {
        if view != self.view {
            return None;
        }
        let state = self.views.get_mut(&view).expect("current round must exist");
        if state.reserve_nullify()? {
            return Some((true, self.nullify_vote.as_deref()?.clone()));
        }

        // Signing can fail after the timeout has reserved the decision.
        let round = Rnd::new(self.epoch, view);
        let attestation = self
            .scheme
            .sign_after::<D>(Subject::Nullify { round }, self.last_finalized.get())?;
        let vote = Nullify { round, attestation };
        self.nullify_vote = Some(Box::new(vote.clone()));
        self.nullify_views.insert(view);
        if let Some(leader) = state.leader() {
            self.timeouts
                .get_or_create(&Timeout::new(&leader.key, reason))
                .inc();
        }
        Some((false, vote))
    }

    /// Returns the best certificate to help peers enter the current view.
    ///
    /// Finalization is strongest, then nullification, then notarization.
    ///
    /// With stable leaders, if the current view follows a skipped term, prefer
    /// a nullification from that term over a notarization at the previous view.
    /// The nullification is what proves the skipped views were abandoned, which
    /// is the evidence peers need to align on the same fork and enter the new
    /// term without timing out again while searching for skipped-view evidence.
    pub fn get_best_certificate(&self) -> Option<(View, CertificateKind)> {
        let prev = self
            .view
            .previous()
            .expect("we should never be in the genesis view");

        // The genesis view has no certificates.
        if prev == GENESIS_VIEW {
            return None;
        }

        // Check if there was a finalization in the previous view
        if self.views.get(&prev).is_some_and(Round::finalized) {
            return Some((prev, CertificateKind::Finalization));
        }

        // At a term boundary, prefer the highest nullification from the previous
        // term because it proves the skipped views were abandoned.
        if self.view.is_term_start(self.term_length())
            && let Some(view) = self.highest_nullification_in_term(prev)
        {
            return Some((view, CertificateKind::Nullification));
        }

        if self.has_notarization(prev) {
            return Some((prev, CertificateKind::Notarization));
        }

        warn!(%prev, "entry certificate not found");
        None
    }

    /// Inserts a notarization certificate and prepares the next view's leader.
    ///
    /// Does not advance into the next view until certification passes.
    /// Adds to certification candidates if successful.
    pub fn add_notarization(
        &mut self,
        notarization: &Notarization<S, D>,
    ) -> (bool, Option<S::Name>) {
        let view = notarization.view();
        self.set_leader(view.next(), Some(&notarization.certificate));
        let result = self.create_round(view).add_notarization(notarization);
        if result.0 {
            if view > self.last_finalized {
                self.certification_candidates.insert(view);
            }
            self.slide_optimistic_frontier(view);
        }
        result
    }

    /// Inserts a nullification certificate and advances to the first view of the next term.
    /// When `term_length` is 1 this is equivalent to advancing by one view.
    ///
    /// Unlike finalization, nullification does not cancel pending certification work for the
    /// same view. The next proposer may build on a certified notarization we haven't finished processing
    /// yet and stopping here could halt the network (stability relies on coming to a shared understanding
    /// of what can be considered a valid parent, otherwise two regions of the network could build on ancestries
    /// the other considers invalid with no way to resolve the conflict).
    pub fn add_nullification(&mut self, nullification: &Nullification<S>) -> bool {
        let view = nullification.view();

        // Skip to the start of the next term. This needs no finalization
        // guard: a nullification below `last_finalized` in an earlier term
        // targets a view at or below it (`enter_view` only advances), and one
        // in the same term cannot exist (see [Same-Term Vote
        // Safety](crate::simplex#same-term-vote-safety)).
        let next_view = view.next_term_start(self.term_length());
        self.enter_view(next_view);
        self.set_leader(next_view, Some(&nullification.certificate));

        // Count each leader's nullification once, including during replay.
        if !self.nullification_views.insert(view) {
            return false;
        }
        if let Some(leader) = self.views.get(&view).and_then(Round::leader) {
            self.nullifications.get_or_create_by(&leader.key).inc();
        }
        true
    }

    /// Inserts a finalization certificate, updates the finalized height, and advances the view.
    pub fn add_finalization(
        &mut self,
        finalization: &Finalization<S, D>,
    ) -> (bool, Option<S::Name>) {
        let view = finalization.view();
        if view > self.last_finalized {
            self.last_finalized = view;

            // Finalization overrides local certification rejections at or
            // below its view.
            self.failed_certifications = self.failed_certifications.split_off(&view.next());

            // Prune certification candidates at or below finalized view.
            // Finalization is definitive, so these certifications are no longer relevant.
            self.certification_candidates.retain(|v| *v > view);

            // Abort outstanding certifications at or below finalized view for the same reason.
            let keep = self.outstanding_certifications.split_off(&view.next());
            for v in replace(&mut self.outstanding_certifications, keep) {
                if let Some(round) = self.views.get_mut(&v) {
                    round.abort_certify();
                }
            }
        }

        self.enter_view(view.next());
        self.set_leader(view.next(), Some(&finalization.certificate));
        let result = self.create_round(view).add_finalization(finalization);
        if result.0 {
            self.wake_certification_child(view);
            self.slide_optimistic_frontier(view);
        }
        result
    }

    /// Returns true when an optimistic in-term `view` has locally usable
    /// ancestry for its immediate parent. Only meaningful inside
    /// [`Self::in_issuance_window`].
    ///
    /// This must use the same ancestry rule as proposal construction. A stricter
    /// rule can permanently lose a one-shot vote, while a looser rule can sign
    /// ancestry the local automaton rejected.
    ///
    /// One abstention is tolerated: a parent whose certification failed
    /// rejects the child's one-shot vote. A later parent finalization
    /// restores the ancestry but does not retry the vote: construction runs
    /// only for the view an event touches, and the finalization touches the
    /// parent. Reaching this case requires the network to finalize a proposal
    /// our automaton rejected, and that finalization proves a quorum advanced
    /// without our vote.
    fn optimistic_parent_ready(&self, view: View) -> bool {
        let Some(parent) = self.previous_in_term(view) else {
            return true;
        };

        self.optimistic_ancestry_payload(parent).is_some()
    }

    /// Construct a notarize vote for this view when we're ready to sign.
    pub fn construct_notarize(&mut self, view: View) -> Option<Notarize<S, D>> {
        // Certificates can create rounds arbitrarily far ahead. Do not vote
        // until the view is admissible under this node's lookahead policy.
        if !self.admits_outbound(view) {
            return None;
        }

        // Check round-local eligibility before the ancestry check, which
        // resolves the parent payload on every event.
        if !self.views.get(&view)?.can_construct_notarize() {
            return None;
        }

        // Same-term optimistic views recheck their parent here. Other views had their ancestry
        // checked before this call, since verification requires certified ancestry and
        // `proposed` validates a local build's parent. `verification_matches` below rechecks
        // the parent payload bound at that check, so a vote never signs ancestry that changed.
        if self.in_issuance_window(view) && !self.optimistic_parent_ready(view) {
            return None;
        }
        if !self.verification_matches(view) {
            return None;
        }
        let proposal = self
            .views
            .get_mut(&view)
            .and_then(|round| round.construct_notarize().cloned())?;
        self.prepare_optimistic_successor(view);

        // The round has reserved this vote. A verifier or exhausted signer cannot issue it on a
        // later attempt either.
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let attestation = self
            .scheme
            .sign_after::<D>(subject, self.last_finalized.get())?;
        Some(Notarize {
            proposal,
            attestation,
        })
    }

    /// Construct a finalize vote if the round provides a candidate and it is safe to do so.
    ///
    /// The term safety rule applies: a prior same-term nullify vote blocks the
    /// finalize vote unless an observed finalization covers it (see
    /// [Same-Term Vote Safety](crate::simplex#same-term-vote-safety)).
    ///
    /// Indirect notarization can make a view usable as ancestry, but does not
    /// replace the local certification requirement for finalization.
    pub fn construct_finalize(&mut self, view: View) -> Option<Finalize<S, D>> {
        // We don't need to finalize views that are already finalized.
        if view <= self.last_finalized {
            return None;
        }

        // Certificates can create rounds arbitrarily far ahead. Do not vote
        // until the view is admissible under this node's lookahead policy.
        if !self.admits_outbound(view) {
            return None;
        }

        // Blocked by a same-term nullify vote unless an observed finalization
        // covers it (proving that nullification can never form). The plain
        // comparison suffices for coverage: the nullify vote is at or above
        // term_start(view) and last_finalized < view, so a finalization at or
        // above the nullify vote necessarily lies in the same term.
        if let Some(nullified) = self
            .highest_local_nullify_in_term(view)
            .filter(|nullified| *nullified > self.last_finalized)
        {
            debug!(%view, %nullified, "withholding finalize vote due to same-term nullify");
            return None;
        }

        // Optimistic and pipelined handoff notarize votes can notarize a child
        // ahead of its parent's certification, and finalization must not run
        // ahead of that anchor. Certification already applies this, so it only
        // matters when replay restores a certified round without re-running
        // that precheck.
        let proposal = self.views.get(&view)?.proposal()?;
        if !self.explicit_parent_ready(proposal) {
            return None;
        }
        let proposal = self.views.get_mut(&view)?.construct_finalize()?.clone();

        // The finalize decision stands even if a verifier or exhausted signer cannot sign.
        let subject = Subject::Finalize {
            proposal: &proposal,
        };
        let attestation = self
            .scheme
            .sign_after::<D>(subject, self.last_finalized.get())?;
        Some(Finalize {
            proposal,
            attestation,
        })
    }

    /// Returns the proposal for `view` if it is eligible for forwarding
    /// (see [`Round::forwardable_proposal`]).
    pub fn forwardable_proposal(&self, view: View) -> Option<Proposal<D>> {
        self.views.get(&view)?.forwardable_proposal().cloned()
    }

    /// Applies a local vote and returns its recovery sequence, if any. Peer certificates
    /// cannot establish which signatures the local voter has already released.
    pub fn recover_artifact(&self, artifact: &Artifact<S, D>) -> Option<u64> {
        let attestation = match artifact {
            Artifact::Notarize(n) => &n.attestation,
            Artifact::Nullify(n) => &n.attestation,
            Artifact::Finalize(f) => &f.attestation,
            _ => return None,
        };

        // Check ownership even below the replay floor. A listener that opens a signer's partition
        // could otherwise prune the vote needed for recovery.
        assert!(
            self.is_me(attestation.signer),
            "journaled votes must belong to the local signer"
        );
        self.scheme.apply_signature(&attestation.signature)
    }

    /// Restores a local decision and any binding to the parent's payload.
    pub fn replay(&mut self, vote: &Vote<S, D>) {
        if let Vote::Nullify(n) = vote {
            // A lower view's nullification can skip this vote's view during replay.
            self.nullify_views.insert(n.view());
            if n.view() == self.view {
                self.nullify_vote = Some(Box::new(n.clone()));
            }
        }

        // Replay visits parents before children. A parent round without a direct certificate still
        // holds our local vote's proposal, so the child's binding to that payload can be restored.
        //
        // A parent round that already holds a certificate retains only the certified payload, which
        // need not be the one the child was voted against. No binding is recorded for such a child,
        // so it is not checked against the local vote, and that certificate does not cancel a
        // handoff build that rests on the child. The build stops only once a nullification in its
        // term invalidates the ancestry or this node votes to nullify the view it waits in.
        let binding = if let Vote::Notarize(notarize) = vote {
            self.views
                .get(&notarize.proposal.parent)
                .filter(|parent| !parent.is_directly_notarized())
                .and_then(|parent| parent.proposal())
                .map(|parent| (notarize.proposal.clone(), parent.payload))
        } else {
            None
        };
        let round = self.create_round(vote.view());
        round.replay(vote);
        if let Some((proposal, parent_payload)) = binding {
            round.set_verifying(proposal, parent_payload);
        }
        if matches!(vote, Vote::Notarize(_)) {
            self.prepare_optimistic_successor(vote.view());
        }
    }

    /// Returns the leader index for `view` if we already entered it.
    pub fn leader_index(&self, view: View) -> Option<Participant> {
        self.views
            .get(&view)
            .and_then(|round| round.leader().map(|leader| leader.idx))
    }

    /// Returns how long ago the local node started work on `view` (see
    /// [`Round::elapsed_since_start`]), or None if the view is untracked or
    /// was never started.
    pub fn elapsed_since_start(&self, view: View) -> Option<Duration> {
        let now = self.context.current();
        self.views
            .get(&view)
            .and_then(|round| round.elapsed_since_start(now))
    }

    /// Returns time since first local view entry, or `None` if unrecorded.
    pub fn elapsed_since_entry(&self, view: View) -> Option<Duration> {
        let now = self.context.current();
        self.views
            .get(&view)
            .and_then(|round| round.elapsed_since_entry(now))
    }

    /// Requests an early timeout for `view` without changing the retry schedule.
    /// [`Self::next_timeout`] applies the latched reason when skip budget permits.
    /// A proposal without equivocation suppresses inactivity, even if it arrives
    /// after the hint. Other reasons take precedence over inactivity.
    ///
    /// [`Self::next_timeout`] only polls the current round, so views already
    /// advanced past are ignored: their latch would have no reader. Failures
    /// for tracked optimistic future views latch on their round without
    /// nullifying early. The buffered proposal suppresses the leader timeout
    /// and its verification request is consumed, so a dropped latch would
    /// stall the view until certification timeout once it becomes current.
    pub fn trigger_timeout(&mut self, view: View, reason: TimeoutReason) {
        if view < self.view {
            return;
        }

        let now = self.context.current();
        let Some(round) = self.views.get_mut(&view) else {
            return;
        };
        // An inactivity timeout is only a hint that the leader is silent; a
        // buffered unequivocated proposal proves the leader is active, so
        // ignore it (other timeout reasons still latch).
        if matches!(reason, TimeoutReason::Inactivity) && round.has_unequivocated_proposal() {
            return;
        }
        round.latch_timeout(now, reason);
    }

    /// Returns a proposal request for the lowest admissible tracked view ready to propose.
    /// The request identifies a pipelined handoff when applicable.
    pub(super) fn try_propose(&mut self) -> Option<ProposalRequest<D, S::Name>> {
        // Nothing above the next term start is admissible (see
        // [`Self::admits_outbound`]), so bound the scan rather than walking every
        // tracked future round (certificates can land arbitrarily far ahead).
        // Ascending order gives the current view precedence over optimistic work.
        let limit = self.view.next_term_start(self.term_length());
        let mut cursor = self.view;
        while let Some(view) = self.next_tracked_view(cursor) {
            if view > limit {
                break;
            }
            cursor = view.next();
            if view == GENESIS_VIEW {
                continue;
            }
            if !self.admits_outbound(view) {
                continue;
            }
            if !self
                .views
                .get(&view)
                .is_some_and(|round| round.should_propose())
            {
                continue;
            }

            // Resolve ancestry before claiming the one-shot build request so a
            // missing parent leaves the round eligible for a later retry.
            let (parent_view, parent_payload) = match self.find_parent(view) {
                Ok(parent) => parent,
                Err(missing) => {
                    debug!(%view, %missing, "missing parent during proposal");
                    continue;
                }
            };

            // A term start on an uncertified parent is a pipelined handoff. We wait at or below
            // that parent's view, so skip the handoff, without claiming the build request, while
            // we have voted to nullify the view we wait in. If the parent certifies after all,
            // the view becomes an ordinary candidate. The request must not be issued at all,
            // because a response that is ready on issue can be consumed before the actor
            // reconciles pending builds.
            let is_handoff = view.is_term_start(self.term_length())
                && !self.parent_certified((parent_view, parent_payload));
            if is_handoff && self.voted_nullify(self.view) {
                continue;
            }
            let Some(leader) = self
                .views
                .get_mut(&view)
                .and_then(|round| round.try_propose())
            else {
                continue;
            };
            let context = Context {
                round: Rnd::new(self.epoch, view),
                leader: leader.key,
                parent: (parent_view, parent_payload),
            };
            return Some(if is_handoff {
                ProposalRequest::Prepare(context)
            } else {
                ProposalRequest::Propose(context)
            });
        }
        None
    }

    /// Returns whether `parent` has certified or finalized with exactly this payload.
    pub(super) fn parent_certified(&self, (view, payload): (View, D)) -> bool {
        self.explicit_ancestry_payload(view) == Some(&payload)
    }

    /// Returns whether we voted to nullify `view`.
    pub(super) fn voted_nullify(&self, view: View) -> bool {
        self.nullify_views.contains(&view)
    }

    /// Returns why a pending handoff build on `context` should stop, or `None` while its
    /// result may still be used.
    ///
    /// A build on an uncertified parent stops once its captured ancestry is no longer valid,
    /// even if no replacement parent is selectable yet. A nullification in the parent's term
    /// is one such case. The build also stops once we vote to nullify the view we are
    /// waiting in, at or below the parent. The application may verify other blocks only
    /// after the build completes, so the build could keep the parent, the view we wait in,
    /// or a fallback parent from certifying. The request then waits for the parent to certify
    /// and may proceed as an ordinary request. A candidate already held for its vote is kept.
    pub(super) fn pending_handoff_abandonment(
        &self,
        context: &Context<D, S::Name>,
    ) -> Option<HandoffAbandonedReason> {
        if self.parent_certified(context.parent) {
            return None;
        }
        if self.voted_nullify(self.view) {
            return Some(HandoffAbandonedReason::ParentNullify);
        }
        (!self.captured_parent_valid(context, self.find_parent(context.view())))
            .then_some(HandoffAbandonedReason::AncestryInvalidated)
    }

    /// Records a proposal built by the automaton if its captured parent remains
    /// valid.
    ///
    /// Proposal construction is asynchronous, so parent evidence may change while the automaton
    /// runs. The captured parent is accepted if it remains preferred for the view or is still valid
    /// ancestry for the completed proposal. Conflicting or invalidated ancestry is rejected.
    pub fn proposed(&mut self, context: &Context<D, S::Name>, payload: D) -> bool {
        if !self.captured_parent_valid(context, self.find_parent(context.view())) {
            return false;
        }

        // Record the proposal as locally verified after accepting its captured parent.
        let proposal = Proposal::new(context.round, context.parent.0, payload);
        if !self.record_proposed(proposal.clone()) {
            return false;
        }

        // Bind the captured parent payload, as replay does, so a conflicting parent
        // certificate invalidates the proposal as ancestry.
        if let Some(round) = self.views.get_mut(&proposal.view()) {
            assert_eq!(round.proposal(), Some(&proposal));
            round.set_verifying(proposal, context.parent.1);
        }
        true
    }

    /// Releases a request's build latch when its captured parent is no longer
    /// valid and a replacement parent is selectable. Returns whether the caller
    /// should drop the pending request.
    pub fn supersede_proposal_request(&mut self, context: &Context<D, S::Name>) -> bool {
        let preferred = self.find_parent(context.view());
        if preferred.is_err() || self.captured_parent_valid(context, preferred) {
            return false;
        }
        self.release_proposal_request(context.view());
        true
    }

    /// Releases the build latch of `view`, so [`Self::try_propose`] can request it again.
    pub(super) fn release_proposal_request(&mut self, view: View) {
        if let Some(round) = self.views.get_mut(&view) {
            round.clear_proposal_request();
        }
    }

    /// Returns whether the parent captured by `context` is still usable for its view.
    ///
    /// It is usable if it matches `preferred`, the result of [`Self::find_parent`] for the
    /// view, or if it is still valid ancestry for the view.
    fn captured_parent_valid(
        &self,
        context: &Context<D, S::Name>,
        preferred: Result<(View, D), View>,
    ) -> bool {
        preferred == Ok(context.parent)
            || self.parent_payload_for(context.view(), context.parent.0) == Ok(context.parent.1)
    }

    /// Records a proposal without applying ancestry checks.
    fn record_proposed(&mut self, proposal: Proposal<D>) -> bool {
        let now = self.context.current();
        self.views
            .get_mut(&proposal.view())
            .map(|round| round.proposed(now, proposal))
            .unwrap_or(false)
    }

    /// Sets a proposal received from the batcher (leader's first notarize vote).
    ///
    /// Returns true if the proposal should trigger verification, false otherwise.
    pub fn set_proposal(&mut self, view: View, proposal: &Proposal<D>) -> bool {
        self.prepare_optimistic_successor(view);
        self.create_round(view).set_proposal(proposal)
    }

    fn has_notarization(&self, view: View) -> bool {
        self.views.get(&view).is_some_and(Round::notarized)
    }

    /// Returns the ancestry fetch a verification error justifies, if any.
    ///
    /// A parent with a local notarization awaits certification. Inside the
    /// optimistic issuance window its votes may still be arriving. If we fall
    /// behind, the issuance anchor freezes and newer proposals leave the window
    /// (see [`Self::in_issuance_window`]), so missing parents are fetched again.
    fn resolve_ancestry(&self, err: &ParentPayloadError) -> Option<(View, Kind)> {
        match err {
            ParentPayloadError::MissingNullification { missing_view, .. } => {
                Some((*missing_view, Kind::Nullification))
            }
            ParentPayloadError::ParentNotCertified {
                proposal_view,
                parent_view,
            } => {
                // Verification can run before the resolver hears about the parent.
                if self.has_notarization(*parent_view) || self.in_issuance_window(*proposal_view) {
                    return None;
                }
                Some((*parent_view, Kind::Notarization))
            }
            _ => None,
        }
    }

    /// Returns work for the lowest locally admissible tracked proposal awaiting
    /// verification.
    ///
    /// Missing ancestry is requested from the proposal's elected leader
    /// (see [`Self::resolve_ancestry`] for when an error justifies a fetch).
    ///
    /// A proposal whose certification was requested is not sent for
    /// verification (see [`VerifyRequest::Withhold`]). Its ancestry is still
    /// resolved, since the certificates fetched for it can advance the view.
    pub fn try_verify(&mut self) -> Verify<S, D> {
        // Bound the scan as in [`Self::try_propose`].
        // Ascending order gives the current view precedence over optimistic work.
        let limit = self.view.next_term_start(self.term_length());
        let mut cursor = self.view;
        while let Some(view) = self.next_tracked_view(cursor) {
            if view > limit {
                break;
            }
            cursor = view.next();
            if !self.admits_outbound(view) {
                continue;
            }
            let Some((leader, proposal)) = self
                .views
                .get(&view)
                .and_then(|round| round.pending_verification())
            else {
                continue;
            };

            // Validate ancestry before claiming the request. Invalid structure
            // times out the view; missing evidence either waits for live
            // certification or produces one targeted fetch.
            let parent_payload = match self.parent_payload(&proposal) {
                Ok(parent_payload) => parent_payload,
                Err(err) => {
                    if err.invalid_proposal() {
                        warn!(round = ?proposal.round, ?err, "proposal failed verification");
                        self.trigger_timeout(view, TimeoutReason::InvalidProposal);
                        continue;
                    }
                    debug!(
                        %view,
                        ?proposal,
                        ?err,
                        "proposal exists but ancestry is not yet certified"
                    );
                    let Some((missing, kind)) = self.resolve_ancestry(&err) else {
                        continue;
                    };
                    if !self
                        .views
                        .get_mut(&view)
                        .expect("tracked round must exist")
                        .request(missing)
                    {
                        continue;
                    }
                    return Verify::Resolve {
                        proposal: proposal.view(),
                        view: missing,
                        kind,
                        target: leader.key,
                    };
                }
            };

            // Claim the round's single verification request. The claim retires the round from
            // later scans, and so from the invalid proposal timeout above, even when the request
            // is withheld because certification of the round was requested.
            let Some(round) = self.views.get_mut(&view) else {
                continue;
            };
            match round.request_verify() {
                VerifyRequest::Send => {}
                VerifyRequest::Withhold | VerifyRequest::Skip => continue,
            }
            round.set_verifying(proposal.clone(), parent_payload);
            return Verify::Ready(
                Context {
                    round: proposal.round,
                    leader: leader.key,
                    parent: (proposal.parent, parent_payload),
                },
                proposal,
            );
        }
        Verify::Wait
    }

    /// Returns true when a verification completion describes a proposal or
    /// parent we have since replaced, discarding the stale binding.
    ///
    /// A same-view certificate can replace the proposal while the request is in
    /// flight without advancing the voter. An optimistic child's parent can
    /// likewise be displaced before it certifies. In either case, the
    /// completion says nothing about the proposal and ancestry we now hold.
    ///
    /// A replacement proposal is certificate-backed and proceeds through
    /// certification. A proposal with a displaced parent still commits to its
    /// original parent, so it cannot be reverified under the replacement parent.
    /// The proposal's view resolves through a peer's notarization of that proposal
    /// or the timeout/nullification path.
    ///
    /// Discarding a stale rejection trades latency, not safety. Only parent
    /// displacement can delay the view until the certification timeout instead
    /// of an immediate nullify. The displacing certificate identifies the
    /// equivocating leader, whom the voter blocks. Each Byzantine leader can
    /// cause this delay at most once. Later views skip that leader at the leader
    /// timeout.
    fn verification_is_stale(&mut self, view: View) -> bool {
        if self.verification_matches(view) {
            return false;
        }
        if let Some(round) = self.views.get_mut(&view) {
            round.clear_verifying();
        }
        true
    }

    /// Returns whether a certificate replaced the proposal that the in-flight verification for
    /// `view` is bound to. The certificate's proposal proceeds through certification, so
    /// nothing uses a verdict for the replaced one.
    pub fn verification_superseded(&self, view: View) -> bool {
        self.views.get(&view).is_some_and(|round| {
            round
                .verifying()
                .is_some_and(|(verifying, _)| round.proposal() != Some(verifying))
        })
    }

    /// Marks proposal verification as complete when the peer payload validates.
    pub fn verified(&mut self, view: View) -> bool {
        if self.verification_is_stale(view) {
            return false;
        }
        self.views
            .get_mut(&view)
            .map(|round| round.verified())
            .unwrap_or(false)
    }

    /// Latches `reason` after the automaton rejected or dropped a proposal.
    ///
    /// Discards a stale verdict so it cannot forfeit the view after its
    /// proposal or resolved parent has been replaced.
    pub fn verification_failed(&mut self, view: View, reason: TimeoutReason) {
        if self.verification_is_stale(view) {
            return;
        }
        self.trigger_timeout(view, reason);
    }

    /// Store the abort handle for an in-flight certification request.
    pub fn set_certify_handle(&mut self, view: View, handle: Aborter) {
        let Some(round) = self.views.get_mut(&view) else {
            return;
        };
        round.set_certify_handle(handle);
        self.outstanding_certifications.insert(view);
    }

    /// Queues a blocked child when its required parent certifies or finalizes.
    fn wake_certification_child(&mut self, parent: View) {
        let child = parent.next();
        if child <= self.last_finalized {
            return;
        }
        let Some(round) = self.views.get(&child) else {
            return;
        };
        let Some(proposal) = round.proposal() else {
            return;
        };
        if !round.notarized() || self.required_certification_parent(proposal) != Some(parent) {
            return;
        }
        self.certification_candidates.insert(child);
    }

    /// Takes newly notarized or unblocked certification candidates and returns
    /// the proposals pending certification, plus the fetches that
    /// [`Self::certification_fetch`] derives for missing parent certificates.
    pub fn certify_candidates(&mut self) -> (Vec<Proposal<D>>, Vec<CertificateFetch>) {
        let candidates = take(&mut self.certification_candidates);
        let mut ready = Vec::new();
        let mut fetches = Vec::new();
        for view in candidates {
            if view <= self.last_finalized {
                continue;
            }

            let Some(proposal) = self
                .views
                .get(&view)
                .and_then(|round| round.proposal())
                .cloned()
            else {
                continue;
            };
            if let Err(err) = self.certification_parent_ready(&proposal) {
                if err.invalid_proposal() {
                    warn!(round = ?proposal.round, ?err, "proposal failed certification precheck");
                } else {
                    // Dormant candidates wake only through
                    // [`Self::wake_certification_child`]. Therefore,
                    // [`Self::certification_parent_ready`] may block only on an
                    // uncertified parent.
                    assert!(
                        matches!(err, ParentPayloadError::ParentNotCertified { .. }),
                        "blocked candidate has no wake: {err:?}"
                    );
                    fetches.extend(self.certification_fetch(&err));
                }
                continue;
            }

            if let Some(candidate) = self
                .views
                .get(&view)
                .and_then(|round| round.pending_certification())
            {
                ready.push(candidate);
            }
        }
        (ready, fetches)
    }

    /// Returns the fetch a blocked certification justifies, if any.
    ///
    /// A candidate whose parent is uncertified but notarized locally completes
    /// on its own: the parent's certification is already pending. Without the
    /// parent's notarization, no later event delivers it. Peers broadcast a
    /// certificate once, and the candidate's own certificate proves the votes
    /// that could form it have stopped circulating. The certificate must be
    /// fetched, or the voter can never certify another view in the term.
    fn certification_fetch(&self, err: &ParentPayloadError) -> Option<CertificateFetch> {
        let ParentPayloadError::ParentNotCertified {
            proposal_view,
            parent_view,
        } = err
        else {
            return None;
        };
        if self.has_notarization(*parent_view) {
            return None;
        }

        // A blocked certification asks any peer: the leader that withheld the
        // certificate may never answer, and any validator that certified the parent
        // holds its notarization. The untargeted request also widens a pending
        // leader-targeted verification request. The candidate remains dormant until
        // its parent arrives, so certification does not request it repeatedly.
        Some(CertificateFetch {
            proposal: *proposal_view,
            view: *parent_view,
        })
    }

    /// Records the application's verdict for a notarized proposal.
    pub fn certified(&mut self, view: View, is_success: bool) {
        // Finalization aborts outstanding certifications before pruning their rounds.
        let round = self
            .views
            .get_mut(&view)
            .expect("certifying an unknown view");
        assert!(
            round.notarized(),
            "notarization must exist for certified view"
        );
        round.certified(is_success);

        // Remove from outstanding since certification is complete
        self.outstanding_certifications.remove(&view);
        if !is_success && view > self.last_finalized {
            self.failed_certifications.insert(view);
        }

        if is_success {
            // Keep the stall deadline armed after certification so the
            // term-level timeout can still abandon a term that certifies but
            // never finalizes.
            self.enter_view(view.next());
            self.wake_certification_child(view);
        } else {
            self.trigger_timeout(view, TimeoutReason::FailedCertification);
        }
    }

    /// Drops tracked rounds below the activity horizon and stale safety-evidence indexes.
    ///
    /// The activity horizon retains all safety evidence that can still matter:
    /// gate-relevant nullify votes are above `last_finalized` (votes at or
    /// below it are healed by the covering finalization), and same-term vote
    /// safety guarantees no current-term nullification exists at or below
    /// `last_finalized`, so both sets only hold load-bearing entries above
    /// `min_active`.
    pub fn prune(&mut self) -> Vec<View> {
        let min = self.min_active();
        let kept = self.views.split_off(&min);
        let removed = replace(&mut self.views, kept).into_keys().collect();
        self.nullification_views = self.nullification_views.split_off(&min);
        self.nullify_views = self.nullify_views.split_off(&min);

        // Update metrics
        let _ = self.tracked_views.try_set(self.views.len());
        removed
    }

    /// Returns the commitments consensus holds on the selected branch through `parent`, the
    /// view a proposal or verification request builds on.
    pub fn parent_history(&self, parent: View) -> History<D> {
        self.history(parent, false)
    }

    /// Returns the commitments consensus holds on the selected branch below the certification
    /// candidate at `candidate`.
    pub fn certification_history(&self, candidate: View) -> History<D> {
        self.history(candidate, true)
    }

    /// Walks the selected branch from `start` down toward the finalized view.
    ///
    /// Returns the commitments in forward order, with consecutive re-proposals collapsed. The
    /// history is anchored if the walk reached the finalized or genesis anchor, and a suffix if
    /// it stopped at a missing or inconsistent link. `exclusive` leaves out the proposal at
    /// `start` itself, before re-proposals collapse.
    fn history(&self, start: View, exclusive: bool) -> History<D> {
        /// What the rounds already walked require of the view the walk is at.
        enum Link<P> {
            /// Nothing is required. The walk is at its start, or at a genesis parent its view
            /// identifies.
            Start,
            /// A local vote above was verified against this parent payload.
            Bound(P),
            /// The walk has passed a certificate, so only certificates select proposals.
            BelowCertificate,
        }

        // The commitments collected so far, newest first, and the view the walk is at. A payload
        // equal to the newest collected one is a re-proposal and adds nothing.
        let mut path = Vec::new();
        let mut push = |payload: D| {
            if path.last() != Some(&payload) {
                path.push(payload);
            }
        };
        let mut view = start;
        let mut link = Link::Start;

        // Follow the selected parent links until the walk reaches an anchor or a link it cannot
        // use. The loop yields whether it reached an anchor.
        let anchored = loop {
            // A view below the finalized view means the path did not pass through the
            // finalized view, so it has no anchor.
            if view < self.last_finalized {
                break false;
            }

            // Genesis has no round. Its payload anchors the history.
            if view == GENESIS_VIEW {
                push(self.genesis.expect("genesis must be present"));
                break true;
            }

            // Consensus tracks nothing at this view.
            let Some(round) = self.views.get(&view) else {
                break false;
            };

            // Select the proposal at this view, and the parent payload it expects below.
            let (proposal, next) = match (round.is_directly_notarized(), round.proposal()) {
                // A certificate names the proposal selected at this view. Every link below it
                // must be certificate-backed too, because a local vote at an earlier view may
                // name a proposal on another branch. A certificate names its parent's view, not
                // its payload, so it binds no payload below.
                (true, Some(proposal)) => (proposal, Some(Link::BelowCertificate)),

                // Above the first certificate, use the locally verified proposal once
                // notarization has been reserved. Signing can still fail. The parent
                // checked during verification binds the link below, except at genesis
                // where the view suffices. A replayed vote may have lost that binding
                // even when a successor still identifies the vote.
                (false, Some(proposal))
                    if !matches!(link, Link::BelowCertificate)
                        && round.broadcast_notarize()
                        && round.is_verified() =>
                {
                    match round.verifying() {
                        Some((_, parent)) => (proposal, Some(Link::Bound(*parent))),
                        None if proposal.parent == GENESIS_VIEW => (proposal, Some(Link::Start)),
                        None => (proposal, None),
                    }
                }

                // No other round selects a proposal, so the walk stops.
                _ => break false,
            };

            // A parent that is not below its view could never reach the anchor. A payload other
            // than the one the round above was verified against puts that round on another
            // branch.
            if proposal.parent >= view
                || matches!(link, Link::Bound(expected) if expected != proposal.payload)
            {
                break false;
            }

            // A certification candidate is not part of its own history.
            if !exclusive || view != start {
                push(proposal.payload);
            }

            // The finalized view anchors the history.
            if view == self.last_finalized {
                break true;
            }

            // Step to the parent view, carrying what this round requires there.
            let Some(next) = next else {
                break false;
            };
            view = proposal.parent;
            link = next;
        };

        // The walk collected the newest commitment first.
        path.reverse();
        if anchored {
            History::anchored(path)
        } else {
            History::suffix(path)
        }
    }

    // The `*_ancestry_payload` resolvers answer what payload a view may
    // contribute as ancestry. Verification and proposal go through
    // `ancestry_payload_for_child`, which picks the optimistic rule inside the
    // issuance window and the explicit rule outside it.
    //
    // `find_parent` adds the cross-term exception: a pipelined handoff may build
    // on the outgoing term's final view (`is_handoff_parent` decides when).
    //
    // The `*_parent_ready` predicates answer whether a proposal's required
    // parent is settled enough to act on. Certification and finalization
    // require `explicit_parent_ready`. Notarize issuance inside the optimistic
    // window uses `optimistic_parent_ready`, which delegates to
    // `optimistic_ancestry_payload` so issuance and proposal construction share
    // one ancestry rule.

    /// Returns the payload of `view`'s explicitly certified (or finalized)
    /// proposal, the strongest form of ancestry.
    fn explicit_ancestry_payload(&self, view: View) -> Option<&D> {
        if view == GENESIS_VIEW {
            return Some(self.genesis.as_ref().expect("genesis must be present"));
        }

        // Check for explicit certification
        self.views.get(&view)?.certified_payload()
    }

    /// Returns the highest view in `view`'s term, at or below `view`, with a
    /// tracked nullification certificate.
    fn highest_nullification_in_term(&self, view: View) -> Option<View> {
        self.nullification_views
            .range(view.covering_range(self.term_length()))
            .next_back()
            .copied()
    }

    /// Returns the highest view below `view` in `view`'s term that we voted to nullify.
    fn highest_local_nullify_in_term(&self, view: View) -> Option<View> {
        let term_start = view.term_start(self.term_length());
        self.nullify_views
            .range(term_start..view)
            .next_back()
            .copied()
    }

    /// Resolves `parent`'s payload under the ancestry rule `child` is
    /// entitled to: optimistic ancestry inside the issuance window, explicit
    /// certification outside it.
    fn ancestry_payload_for_child(&self, child: View, parent: View) -> Option<&D> {
        if self.in_issuance_window(child) {
            return self.optimistic_ancestry_payload(parent);
        }
        self.explicit_ancestry_payload(parent)
    }

    /// Returns true when `view` or a same-term predecessor has an unresolved
    /// local certification rejection. Intra-term proposals link every
    /// intermediate view. A term start instead requires explicit ancestry, or,
    /// for a pipelined handoff, a parent that passes this check in its own term.
    fn has_failed_optimistic_ancestry(&self, view: View) -> bool {
        self.failed_certifications
            .range(view.term_start(self.term_length())..=view)
            .next()
            .is_some()
    }

    /// Returns the leader of the term starting at `view`, elected before the
    /// certificate that unlocks it exists.
    ///
    /// Returns `None` when `view` does not start a term or the elector needs that
    /// certificate (see [`crate::simplex::elector::Dynamic`]).
    fn handoff_leader(&self, view: View) -> Option<Participant> {
        if !view.is_term_start(self.term_length()) {
            return None;
        }
        let input = L::Mode::early()?;
        Some(self.elector.elect(Rnd::new(self.epoch, view), input))
    }

    /// Returns whether `parent` can support a pipelined handoff. `parent` must
    /// end a term, the incoming leader must be the local signer, and the
    /// outgoing term must have no nullification.
    fn is_handoff_parent(&self, parent: View) -> bool {
        self.handoff_leader(parent.next())
            .is_some_and(|leader| self.is_me(leader))
            && self.highest_nullification_in_term(parent).is_none()
    }

    /// Returns the payload of a parent usable as *optimistic* ancestry: a
    /// certificate-backed payload when one exists, otherwise our own verified,
    /// unequivocated, notarize-broadcast proposal; recursively, so the whole
    /// uncertified chain rests on views we voted for ourselves.
    ///
    /// For an ancestor without a direct certificate, its recorded parent binding must
    /// also match the resolved parent payload.
    fn optimistic_ancestry_payload(&self, view: View) -> Option<&D> {
        if view == GENESIS_VIEW {
            return Some(self.genesis.as_ref().expect("genesis must be present"));
        }

        let round = self.views.get(&view)?;

        // The certificate selects the proposal even if the leader equivocated.
        if round.is_directly_notarized() {
            if self.has_failed_optimistic_ancestry(view) {
                return None;
            }
            return round.certificate_ancestry_payload();
        }

        // `view` may only be used as optimistic same-term ancestry when its
        // child is within the optimistic lookahead window, or as cross-term
        // ancestry when a pipelined handoff may build on it.
        if !self.in_issuance_window(view.next()) && !self.is_handoff_parent(view) {
            return None;
        }

        if !round.has_unequivocated_proposal()
            || !round.broadcast_notarize()
            || !round.is_verified()
        {
            return None;
        }

        let proposal = round.proposal()?;
        if proposal.parent < self.last_finalized {
            return None;
        }
        if let Some(missing_view) = self.first_unnullified_view(proposal.parent, proposal.view()) {
            debug!(%view, %missing_view, "optimistic ancestor missing nullification");
            return None;
        }
        let parent_payload = self.optimistic_ancestry_payload(proposal.parent)?;
        if let Some((_, expected_parent)) = round.verifying()
            && parent_payload != expected_parent
        {
            return None;
        }
        Some(&proposal.payload)
    }

    /// Pushes the optimistic frontier one view, so stable leaders can chain
    /// proposals. Same-term successors can be prepared when we sign a
    /// notarize vote or receive the leader's proposal.
    ///
    /// At a term end, the incoming leader stamps itself once it has voted for the
    /// outgoing view, so it can prepare a pipelined handoff before the certificate that
    /// unlocks the term exists. Other validators learn the incoming leader from that
    /// certificate. Stamping skips a view whose leader is already set, so repeated
    /// updates are idempotent.
    fn prepare_optimistic_successor(&mut self, view: View) {
        // Same-term successors inherit the current leader as soon as the
        // optimistic issuance window reaches them.
        let next = view.next();
        if self.in_issuance_window(next) {
            self.inherit_leader(view, next);
            return;
        }

        // Before the outgoing view notarizes, a pipelined handoff can build only on our own vote
        // (see [`Self::optimistic_ancestry_payload`]), so stamp the incoming leader only after we
        // broadcast it.
        if !self
            .views
            .get(&view)
            .is_some_and(|round| round.broadcast_notarize())
        {
            return;
        }
        if let Some(leader) = self
            .handoff_leader(next)
            .filter(|leader| self.is_me(*leader))
            && !self.leader_is_set(next)
        {
            self.create_round(next).set_leader(leader);
        }
    }

    /// Re-extends the optimistic frontier (the highest same-term view stamped
    /// with the term's stable leader, and so able to accept a proposal before
    /// its ancestry certifies) through the issuance window that `view`'s
    /// notarization just opened. Every direct anchor slides its own window when
    /// first inserted, so this walk is bounded by the triggering anchor alone.
    fn slide_optimistic_frontier(&mut self, view: View) {
        let mut frontier = view;
        let mut next = frontier.next();
        while self.in_issuance_window_from(view, next) {
            self.inherit_leader(frontier, next);
            frontier = next;
            next = frontier.next();
        }
    }

    fn verification_matches(&self, view: View) -> bool {
        // A recorded binding names the proposal and parent payload that were checked. A vote
        // or verification verdict applies only while both still match.
        let Some(round) = self.views.get(&view) else {
            return true;
        };
        let Some((verifying, parent_payload)) = round.verifying() else {
            return true;
        };
        let Some(proposal) = round.proposal() else {
            return false;
        };
        if proposal != verifying {
            return false;
        }

        // Our own pipelined handoff binds the uncertified parent that `find_parent` selects,
        // which `parent_payload` rejects until that parent certifies.
        self.parent_payload(proposal)
            .is_ok_and(|payload| payload == *parent_payload)
            || (self
                .leader_index(view)
                .is_some_and(|leader| self.is_me(leader))
                && self.find_parent(view) == Ok((proposal.parent, *parent_payload)))
    }

    fn previous_in_term(&self, view: View) -> Option<View> {
        if view == GENESIS_VIEW || view.is_term_start(self.term_length()) {
            return None;
        }
        Some(
            view.previous()
                .expect("non-genesis non-term-start views must have a predecessor"),
        )
    }

    /// Returns the first non-nullified view in the open interval (after, before).
    ///
    /// A nullification nullifies all views in the rest of its term.
    fn first_unnullified_view(&self, after: View, before: View) -> Option<View> {
        let mut cursor = after.next();
        while cursor < before {
            if self.highest_nullification_in_term(cursor).is_none() {
                return Some(cursor);
            }
            cursor = cursor.next_term_start(self.term_length());
        }
        None
    }

    /// Returns true if certification for the view was aborted due to finalization.
    #[cfg(test)]
    pub fn is_certify_aborted(&self, view: View) -> bool {
        self.views
            .get(&view)
            .is_some_and(|round| round.is_certify_aborted())
    }

    /// Finds the parent payload for a given view: the highest certified view
    /// below `view`, if it has no missing required nullification. When there is
    /// no certified view below `view`, the parent is the genesis view and the
    /// genesis payload. A pipelined handoff may instead use the outgoing
    /// term's final view as an uncertified parent.
    fn find_parent(&self, view: View) -> Result<(View, D), View> {
        if !view.is_term_start(self.term_length()) {
            let parent = view
                .previous()
                .expect("non-genesis views must have a previous view");
            let payload = self.ancestry_payload_for_child(view, parent);
            return payload
                .copied()
                .map(|payload| (parent, payload))
                .ok_or(parent);
        }

        // Find the highest certified view below `view`, or use genesis when none.
        let result = self
            .views
            .range(..view)
            .rev()
            .find_map(|(&v, round)| round.certified_payload().map(|p| (v, p)));
        let (candidate, payload) = match result {
            Some((v, p)) => (v, p),
            None => (
                GENESIS_VIEW,
                self.genesis
                    .as_ref()
                    .expect("genesis must be set when finding parent with no certified views"),
            ),
        };

        // If there are any missing nullifications, return an error.
        // Any lower certified views would also result in an error.
        if let Some(missing_view) = self.first_unnullified_view(candidate, view) {
            // A pipelined handoff may build on the outgoing term's final view before
            // it certifies. `optimistic_ancestry_payload` serves a directly notarized
            // view without checking `is_handoff_parent`, so check it here.
            let parent = view
                .previous()
                .expect("non-genesis views must have a previous view");
            if self.is_handoff_parent(parent)
                && let Some(payload) = self.optimistic_ancestry_payload(parent)
            {
                return Ok((parent, *payload));
            }
            return Err(missing_view);
        }

        // Return the valid parent
        Ok((candidate, *payload))
    }

    /// Returns the payload of the proposal's parent if:
    /// - It is less-than the proposal view.
    /// - It is greater-than-or-equal-to the last finalized view.
    /// - It is certified (or finalized, which implies certification).
    /// - All views between it and the proposal view have been nullified.
    fn parent_payload(&self, proposal: &Proposal<D>) -> Result<D, ParentPayloadError> {
        self.parent_payload_for(proposal.view(), proposal.parent)
    }

    /// Applies the [`Self::parent_payload`] rule to a `(view, parent)` pair, for callers
    /// without a completed proposal.
    fn parent_payload_for(&self, view: View, parent: View) -> Result<D, ParentPayloadError> {
        self.validate_parent_span(view, parent)?;

        // May return `None` if the parent view is not yet either:
        // - notarized and certified
        // - finalized
        let payload = self.ancestry_payload_for_child(view, parent);
        payload
            .copied()
            .ok_or(ParentPayloadError::ParentNotCertified {
                proposal_view: view,
                parent_view: parent,
            })
    }

    /// Returns whether certification may run for a proposal.
    ///
    /// Optimistic notarize votes can make a child notarized before its required
    /// parent has certified, but certification waits for explicit certified or
    /// finalized parent ancestry.
    ///
    /// See [`Self::required_certification_parent`] for the parent each proposal requires.
    fn certification_parent_ready(&self, proposal: &Proposal<D>) -> Result<(), ParentPayloadError> {
        let (view, parent) = (proposal.view(), proposal.parent);
        Self::ensure_parent_precedes(view, parent)?;

        let Some(required) = self.required_certification_parent(proposal) else {
            return Ok(());
        };

        // Gated proposals share the structural rules of verification.
        self.validate_parent_span(view, parent)?;

        if self.explicit_ancestry_payload(required).is_some() {
            return Ok(());
        }

        Err(ParentPayloadError::ParentNotCertified {
            proposal_view: view,
            parent_view: parent,
        })
    }

    /// Returns the parent whose explicit certification gates `proposal`.
    ///
    /// In-term proposals require their immediate predecessor. A term-start proposal
    /// that names its immediate predecessor also requires it once we, as the term's
    /// early-elected leader, have broadcast a notarize vote in its view, as the proposer
    /// of a pipelined handoff does before that predecessor certifies.
    ///
    /// The vote marks the round, not one proposal, so the gate also requires that we lead
    /// the term. An honest leader signs one proposal per view, so the gate covers only our
    /// own. Any other validator can vote for one proposal of an equivocating leader and
    /// then see a quorum notarize another that names the immediate predecessor. That
    /// certificate takes the exemption below, so the validator certifies it, and enters the
    /// next view, without first certifying a predecessor it may lack.
    ///
    /// The vote is journaled and the early election depends only on the round, so replay
    /// restores the gate without relying on the transient application decision. A
    /// journaled vote for an ordinary term-start proposal implies that its parent's
    /// certification or finalization was already durable, so the gate passes after
    /// replay.
    ///
    /// A term-start proposal outside this gate needs none: validators other than the
    /// proposer verify a term-start proposal only on explicitly certified ancestry, so
    /// its notarization includes a vote from an honest validator that certified the
    /// parent. This assumes a committee of at least two participants.
    ///
    /// In a one-participant committee, a node that did not vote, such as an observer, may
    /// certify a pipelined term-start child before its parent certifies anywhere. Finalization
    /// still requires the sole validator's finalize vote, which this gate holds until the
    /// parent certifies.
    fn required_certification_parent(&self, proposal: &Proposal<D>) -> Option<View> {
        let view = proposal.view();
        self.previous_in_term(view).or_else(|| {
            let previous = view.previous()?;
            (proposal.parent == previous
                && self
                    .handoff_leader(view)
                    .is_some_and(|leader| self.is_me(leader))
                && self
                    .views
                    .get(&view)
                    .is_some_and(|round| round.broadcast_notarize()))
            .then_some(previous)
        })
    }

    /// Returns true when the proposal's required parent is explicitly
    /// certified (or finalized).
    fn explicit_parent_ready(&self, proposal: &Proposal<D>) -> bool {
        self.required_certification_parent(proposal)
            .is_none_or(|parent| self.explicit_ancestry_payload(parent).is_some())
    }

    /// Ensures the parent view strictly precedes the proposal view.
    fn ensure_parent_precedes(view: View, parent: View) -> Result<(), ParentPayloadError> {
        if view <= parent {
            return Err(ParentPayloadError::ParentNotBeforeProposal {
                proposal_view: view,
                parent_view: parent,
            });
        }
        Ok(())
    }

    /// Validates the structural link between a proposal and its parent view.
    fn validate_parent_span(&self, view: View, parent: View) -> Result<(), ParentPayloadError> {
        Self::ensure_parent_precedes(view, parent)?;

        // Ignore any requests for outdated parent views.
        if parent < self.last_finalized {
            return Err(ParentPayloadError::ParentBeforeFinalized {
                proposal_view: view,
                parent_view: parent,
                last_finalized: self.last_finalized,
            });
        }

        // Check that intra-term proposals do not skip any views.
        if !view.is_term_start(self.term_length()) && view != parent.next() {
            return Err(ParentPayloadError::IntraTermProposalSkipsViews {
                proposal_view: view,
                parent_view: parent,
            });
        }

        // Check that required nullifications exist between the parent and proposal views.
        if let Some(missing_view) = self.first_unnullified_view(parent, view) {
            return Err(ParentPayloadError::MissingNullification {
                proposal_view: view,
                parent_view: parent,
                missing_view,
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Automaton as _,
        simplex::{
            elector::{Config as _, Dynamic, RoundRobin, RoundRobinElector, Terms},
            mocks,
            scheme::{
                ed25519,
                wots_c::{self, fallback},
            },
            types::{
                Finalization, Finalize, Notarization, Notarize, Nullification, Nullify, Proposal,
            },
        },
    };
    use commonware_codec::Encode as _;
    use commonware_cryptography::{
        Hasher as _,
        certificate::{Roster as _, mocks::Fixture},
        ed25519::{PrivateKey, PublicKey},
        sha256::{Digest as Sha256Digest, Sha256},
    };
    use commonware_cryptography_wots_c::{TreeLayout, WotsCBlake3W16};
    use commonware_macros::test_traced;
    use commonware_p2p::Recipients;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner, Supervisor as _, deterministic};
    use commonware_utils::{
        NZDuration, NZU32, NonZeroDuration, TestRng, futures::AbortablePool, non_empty,
    };
    use rstest::rstest;
    use std::{marker::PhantomData, sync::Arc, time::Duration};

    fn round_robin<S: certificate::Roster>(scheme: &S) -> RoundRobinElector<S> {
        <RoundRobin>::default().build(scheme.participants())
    }

    fn round_robin_with_term<S: certificate::Roster>(
        scheme: &S,
        term_length: TermLength,
        stall_timeout: NonZeroDuration,
        optimistic_views: ViewDelta,
    ) -> RoundRobinElector<S> {
        <RoundRobin>::default()
            .with_term(term_length, stall_timeout, optimistic_views)
            .build(scheme.participants())
    }

    fn test_genesis() -> Sha256Digest {
        Sha256Digest::from([0u8; 32])
    }

    /// Builds an epoch-9 proposal.
    fn fetch_proposal(view: u64, parent: u64, payload: u8) -> Proposal<Sha256Digest> {
        Proposal::new(
            Rnd::new(Epoch::new(9), View::new(view)),
            View::new(parent),
            Sha256Digest::from([payload; 32]),
        )
    }

    /// Notarizes and certifies view 1 so later views have certified ancestry.
    fn certify_first_view(
        state: &mut TestState,
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
    ) {
        let proposal = fetch_proposal(1, 0, 101);
        let notarization = build_notarization(verifier, schemes, &proposal);
        assert!(state.add_notarization(&notarization).0);
        let (ready, fetches) = state.certify_candidates();
        assert_eq!(ready.len(), 1);
        assert!(fetches.is_empty());
        state.certified(View::new(1), true);
    }

    fn build_notarization(
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
        proposal: &Proposal<Sha256Digest>,
    ) -> Notarization<ed25519::Scheme<PublicKey>, Sha256Digest> {
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal.clone()).expect("notarize"))
            .collect();
        Notarization::from_notarizes(verifier, non_empty![@votes.iter()], &Sequential)
            .expect("notarization")
    }

    fn build_nullification(
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
        round: Rnd,
    ) -> Nullification<ed25519::Scheme<PublicKey>> {
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round).expect("nullify"))
            .collect();
        Nullification::from_nullifies(verifier, non_empty![@&votes], &Sequential)
            .expect("nullification")
    }

    fn build_finalization(
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
        proposal: &Proposal<Sha256Digest>,
    ) -> Finalization<ed25519::Scheme<PublicKey>, Sha256Digest> {
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).expect("finalize"))
            .collect();
        Finalization::from_finalizes(verifier, non_empty![@votes.iter()], &Sequential)
            .expect("finalization")
    }

    #[test_traced]
    fn decided_views_close_their_view_span() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let epoch = Epoch::new(7);
            let mut state = State::new(
                context,
                Config {
                    scheme: verifier.clone(),
                    elector: round_robin(&verifier),
                    epoch,
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: verifier.participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            // Finalize view 2, advancing the finalized view and entering view 3.
            let finalize_view = View::new(2);
            let finalize_round = Rnd::new(epoch, finalize_view);
            let proposal =
                Proposal::new(finalize_round, GENESIS_VIEW, Sha256Digest::from([7u8; 32]));
            let finalization = build_finalization(&verifier, &schemes, &proposal);
            state.add_finalization(&finalization);
            assert_eq!(state.last_finalized(), finalize_view);

            // Finalizing does not close entered spans on its own; follow-up work
            // for an entered view can still run under the span until notification
            // completes. This finalization skips over view 2, so that prepared
            // future view never opened a span.
            assert!(!state.view_span(View::new(1)).is_none());
            assert!(state.view_span(finalize_view).is_none());
            assert!(!state.view_span(View::new(3)).is_none());

            // Closing decided spans releases every view at or below the
            // finalized view, while the active view keeps its span.
            state.close_decided_spans();
            assert!(state.view_span(View::new(1)).is_none());
            assert!(state.view_span(finalize_view).is_none());
            assert!(!state.view_span(View::new(3)).is_none());
        });
    }

    type TestState<S = ed25519::Scheme<PublicKey>> =
        State<deterministic::Context, S, RoundRobinElector<S>, Sha256Digest>;

    fn setup_state(
        context: &mut deterministic::Context,
        validators: usize,
        epoch: u64,
        view_retention: u64,
        term_length: u32,
        skip_budget: u64,
    ) -> (Fixture<ed25519::Scheme<PublicKey>>, TestState) {
        let namespace = b"ns".to_vec();
        let fixture = ed25519::fixture(
            context,
            &namespace,
            validators.try_into().expect("validator count fits in u32"),
        );
        let elector = match term_length {
            1 => round_robin(&fixture.verifier),
            _ => round_robin_with_term(
                &fixture.verifier,
                TermLength::new(NZU32!(term_length)),
                NZDuration!(Duration::from_secs(30)),
                ViewDelta::new(0),
            ),
        };
        let state = State::new(
            context.child("state"),
            Config {
                scheme: fixture.verifier.clone(),
                elector,
                epoch: Epoch::new(epoch),
                view_retention: ViewDelta::new(view_retention),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget,
            },
        );
        let mut state = state;
        state.set_genesis(test_genesis());
        (fixture, state)
    }

    /// Like [setup_state], but signs as `schemes[signer]` (rather than the
    /// verifier) and parameterizes `optimistic_views`.
    #[allow(clippy::too_many_arguments)]
    fn setup_state_with(
        context: &mut deterministic::Context,
        validators: usize,
        signer: usize,
        epoch: u64,
        view_retention: u64,
        term_length: TermLength,
        optimistic_views: ViewDelta,
        skip_budget: u64,
    ) -> (Fixture<ed25519::Scheme<PublicKey>>, TestState) {
        let namespace = b"ns".to_vec();
        let fixture = ed25519::fixture(
            context,
            &namespace,
            validators.try_into().expect("validator count fits in u32"),
        );
        let state = build_state(
            context.child("state"),
            fixture.schemes[signer].clone(),
            epoch,
            view_retention,
            term_length,
            optimistic_views,
            skip_budget,
        );
        (fixture, state)
    }

    /// Builds a voter with the supplied signer and a fresh genesis state.
    fn build_state<S: Scheme<Sha256Digest>>(
        context: deterministic::Context,
        scheme: S,
        epoch: u64,
        view_retention: u64,
        term_length: TermLength,
        optimistic_views: ViewDelta,
        skip_budget: u64,
    ) -> TestState<S> {
        let elector = if term_length == TermLength::ONE {
            round_robin(&scheme)
        } else {
            round_robin_with_term(
                &scheme,
                term_length,
                NZDuration!(Duration::from_secs(4)),
                optimistic_views,
            )
        };
        let mut state = State::new(
            context,
            Config {
                scheme,
                elector,
                epoch: Epoch::new(epoch),
                view_retention: ViewDelta::new(view_retention),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget,
            },
        );
        state.set_genesis(test_genesis());
        state
    }

    /// Proposes `payload` at view 1 (on top of genesis) and broadcasts our
    /// notarize vote for it, returning the proposal.
    fn propose_and_notarize_view1(state: &mut TestState, payload: u8) -> Proposal<Sha256Digest> {
        let proposal = Proposal::new(
            Rnd::new(state.epoch(), View::new(1)),
            GENESIS_VIEW,
            Sha256Digest::from([payload; 32]),
        );
        state.create_round(View::new(1));
        assert!(state.record_proposed(proposal.clone()));
        assert!(state.construct_notarize(View::new(1)).is_some());
        proposal
    }

    /// An elector that panics if asked to elect a leader without a certificate
    /// (past view 1). Optimistic successors must inherit the stable leader
    /// instead of running a fresh election.
    #[derive(Clone)]
    struct RequireCertificateElector<S> {
        term_length: TermLength,
        _phantom: PhantomData<S>,
    }

    impl<S: certificate::Roster> Elector<S> for RequireCertificateElector<S> {
        type Mode = Dynamic;

        fn terms(&self) -> Terms {
            Terms::stable(
                self.term_length,
                NZDuration!(Duration::from_secs(30)),
                ViewDelta::new(1),
            )
        }

        fn elect(&self, round: Rnd, certificate: Option<&S::Certificate>) -> Participant {
            assert!(
                certificate.is_some() || round.view() == View::new(1),
                "certificate required after view 1"
            );
            Participant::new(0)
        }
    }

    #[test]
    fn certificate_insertion_suppresses_duplicates() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let mut state = State::new(
                context,
                Config {
                    scheme: verifier.clone(),
                    elector: round_robin(&verifier),
                    epoch: Epoch::new(11),
                    view_retention: ViewDelta::new(6),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: verifier.participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            // Add notarization
            let notarize_view = View::new(3);
            let notarize_round = Rnd::new(Epoch::new(11), notarize_view);
            let notarize_proposal =
                Proposal::new(notarize_round, GENESIS_VIEW, Sha256Digest::from([50u8; 32]));
            let notarization = build_notarization(&verifier, &schemes, &notarize_proposal);
            assert!(state.add_notarization(&notarization).0);
            assert!(!state.add_notarization(&notarization).0);

            // Add nullification
            let nullify_view = View::new(4);
            let nullify_round = Rnd::new(Epoch::new(11), nullify_view);
            let nullification = build_nullification(&verifier, &schemes, nullify_round);
            assert!(state.add_nullification(&nullification));
            assert!(!state.add_nullification(&nullification));

            // Add finalization
            let finalize_view = View::new(5);
            let finalize_round = Rnd::new(Epoch::new(11), finalize_view);
            let finalize_proposal =
                Proposal::new(finalize_round, GENESIS_VIEW, Sha256Digest::from([51u8; 32]));
            let finalization = build_finalization(&verifier, &schemes, &finalize_proposal);
            assert!(state.add_finalization(&finalization).0);
            assert!(!state.add_finalization(&finalization).0);
        });
    }

    #[test]
    fn timeout_helpers_reuse_and_reset_deadlines() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture { schemes, .. } = ed25519::fixture(&mut context, &namespace, 4);
            let local_scheme = schemes[0].clone(); // leader of view 1
            let retry = Duration::from_secs(3);
            let cfg = Config {
                scheme: local_scheme.clone(),
                elector: round_robin(&local_scheme),
                epoch: Epoch::new(4),
                view_retention: ViewDelta::new(2),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: retry,
                skip_budget: local_scheme.participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            // Should return same deadline until something done
            let first = state.next_timeout();
            let second = state.next_timeout();
            assert_eq!(first, second, "cached timeout should be reused");

            // Timeout-mode nullify: first emission should not be marked as retry.
            let (was_retry, _) = state
                .construct_nullify(state.current_view(), TimeoutReason::LeaderTimeout)
                .expect("first timeout nullify should exist");
            assert!(!was_retry, "first timeout is not a retry");

            // Set retry deadline
            context.sleep(Duration::from_secs(2)).await;
            let later = context.current();

            // Confirm retry deadline is set
            let third = state.next_timeout();
            assert_eq!(
                third,
                (later + retry, TimeoutReason::Retry),
                "new retry scheduled after timeout"
            );

            // Confirm retry deadline remains set
            let fourth = state.next_timeout();
            assert_eq!(fourth, third, "retry deadline should be set");

            // Confirm works if later is far in the future
            context.sleep(Duration::from_secs(10)).await;
            let fifth = state.next_timeout();
            assert_eq!(
                fifth,
                (later + retry, TimeoutReason::Retry),
                "retry deadline should be set"
            );

            // Timeout-mode nullify: second emission should be marked as retry.
            let (was_retry, _) = state
                .construct_nullify(state.current_view(), TimeoutReason::Retry)
                .expect("retry timeout nullify should exist");
            assert!(was_retry, "subsequent timeout should be treated as retry");

            // Confirm retry deadline is set
            let sixth = state.next_timeout();
            let later = context.current();
            assert_eq!(
                sixth,
                (later + retry, TimeoutReason::Retry),
                "retry deadline should be set"
            );
        });
    }

    #[test]
    fn nullify_preserves_retry_backoff_after_first_timeout_vote() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes,
                participants,
                ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let retry = Duration::from_secs(3);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(30),
                view_retention: ViewDelta::new(2),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: retry,
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            let view = state.current_view();
            let (was_retry, _) = state
                .construct_nullify(view, TimeoutReason::LeaderTimeout)
                .expect("first timeout nullify should exist");
            assert!(!was_retry, "first timeout should not be marked as retry");

            let leader = state.leader_index(view).expect("leader must be set");
            let leader_key = &participants[leader.get() as usize];
            let label = Timeout::new(leader_key, TimeoutReason::LeaderTimeout);
            assert_eq!(
                state.timeouts.get_or_create(&label).get(),
                1,
                "first nullify should record a leader-timeout metric"
            );

            context.sleep(Duration::from_secs(2)).await;
            let now = context.current();
            let retry_deadline = state.next_timeout();
            assert_eq!(
                retry_deadline,
                (now + retry, TimeoutReason::Retry),
                "first retry should honor configured nullify backoff"
            );

            // Repeated timeout hints for the same view should not reset retry backoff.
            state.trigger_timeout(view, TimeoutReason::LeaderNullify);
            assert_eq!(
                state.next_timeout(),
                retry_deadline,
                "retry backoff should be preserved after repeated timeout hints"
            );
        });
    }

    #[test]
    fn nullify_records_reason_from_next_timeout() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes,
                participants,
                ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(31),
                view_retention: ViewDelta::new(2),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            // The latched reason is delivered through next_timeout (mirroring
            // the actor) and recorded by the nullify metric.
            let view = state.current_view();
            state.trigger_timeout(view, TimeoutReason::MissingProposal);
            let (_, reason) = state.next_timeout();
            assert_eq!(reason, TimeoutReason::MissingProposal);
            let (was_retry, _) = state
                .construct_nullify(view, reason)
                .expect("first timeout nullify should exist");
            assert!(!was_retry);

            let leader = state.leader_index(view).expect("leader must be set");
            let leader_key = &participants[leader.get() as usize];
            let missing = Timeout::new(leader_key, TimeoutReason::MissingProposal);
            let leader_timeout = Timeout::new(leader_key, TimeoutReason::LeaderTimeout);
            assert_eq!(state.timeouts.get_or_create(&missing).get(), 1);
            assert_eq!(state.timeouts.get_or_create(&leader_timeout).get(), 0);

            // Retries are governed by the retry cadence regardless of the
            // reason passed.
            let (_, reason) = state.next_timeout();
            assert_eq!(reason, TimeoutReason::Retry);
            let (was_retry, _) = state
                .construct_nullify(view, reason)
                .expect("retry timeout nullify should exist");
            assert!(was_retry);
            assert_eq!(state.timeouts.get_or_create(&missing).get(), 1);
        });
    }

    #[test]
    fn notarization_keeps_certification_timeout_pending_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(32),
                view_retention: ViewDelta::new(2),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            let view = state.current_view();
            let proposal = Proposal::new(
                Rnd::new(state.epoch(), view),
                GENESIS_VIEW,
                Sha256Digest::from([52u8; 32]),
            );

            // Proposal arrival clears leader timeout and leaves only the certification timeout.
            assert!(state.set_proposal(view, &proposal));
            let certification_deadline = state.next_timeout();
            assert_eq!(
                certification_deadline,
                (
                    context.current() + Duration::from_secs(2),
                    TimeoutReason::CertificationTimeout,
                )
            );

            // Receiving a notarization should not clear the certification timeout while certification is pending.
            let notarization = build_notarization(&verifier, &schemes, &proposal);
            let (added, equivocator) = state.add_notarization(&notarization);
            assert!(added);
            assert!(equivocator.is_none());
            assert_eq!(
                state.next_timeout(),
                certification_deadline,
                "certification timeout must continue to bound certification latency"
            );

            // If certification stalls beyond the certification timeout, timeout handling should fire immediately.
            context.sleep(Duration::from_secs(3)).await;
            assert!(
                state.next_timeout().0 <= context.current(),
                "stalled certification should leave the view timed out"
            );
        });
    }

    #[test]
    fn stall_timeout_tracks_oldest_unfinalized_view() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(3)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(33),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());
            let oldest_deadline = context.current() + Duration::from_secs(4);

            let certify_view = |state: &mut TestState,
                                schemes: &[ed25519::Scheme<PublicKey>],
                                verifier: &ed25519::Scheme<PublicKey>,
                                view: View,
                                parent: View,
                                payload: [u8; 32]| {
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(33), view),
                    parent,
                    Sha256Digest::from(payload),
                );
                assert!(state.set_proposal(view, &proposal));
                assert!(matches!(state.try_verify(), Verify::Ready(..)));
                assert!(state.verified(view));
                let notarization = build_notarization(verifier, schemes, &proposal);
                assert!(state.add_notarization(&notarization).0);
            };

            certify_view(
                &mut state,
                &schemes,
                &verifier,
                View::new(1),
                GENESIS_VIEW,
                [1u8; 32],
            );
            context.sleep(Duration::from_secs(1)).await;
            state.certified(View::new(1), true);
            assert_eq!(state.current_view(), View::new(2));

            certify_view(
                &mut state,
                &schemes,
                &verifier,
                View::new(2),
                View::new(1),
                [2u8; 32],
            );
            context.sleep(Duration::from_millis(1500)).await;
            state.certified(View::new(2), true);
            assert_eq!(state.current_view(), View::new(3));
            let v3_certification_deadline = context.current() + Duration::from_secs(2);

            let proposal_v3 = Proposal::new(
                Rnd::new(Epoch::new(33), View::new(3)),
                View::new(2),
                Sha256Digest::from([3u8; 32]),
            );
            assert!(state.set_proposal(View::new(3), &proposal_v3));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(3)));

            assert_eq!(
                state.next_timeout(),
                (oldest_deadline, TimeoutReason::StallTimeout,),
                "oldest unfinalized view in the term should drive the timeout"
            );

            context.sleep(Duration::from_secs(2)).await;
            // Once the round's own timeout has also expired, its reason takes
            // precedence over the older anchor (more diagnostic for metrics).
            assert_eq!(
                state.next_timeout(),
                (
                    v3_certification_deadline,
                    TimeoutReason::CertificationTimeout,
                )
            );
        });
    }

    #[test]
    fn stall_timeout_ignores_prior_terms() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(3)),
                    NZDuration!(Duration::from_secs(12)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(34),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(10),
                certification_timeout: Duration::from_secs(11),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            context.sleep(Duration::from_secs(3)).await;

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(34), View::new(1)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(4));
            let leader_deadline = context.current() + Duration::from_secs(10);

            // At this point the same-term deadline from view 1 has elapsed, but
            // the current view's leader deadline has not. If prior-term same-term
            // deadlines leaked, they would win here.
            context.sleep(Duration::from_millis(9500)).await;
            assert_eq!(
                state.next_timeout(),
                (leader_deadline, TimeoutReason::LeaderTimeout)
            );
        });
    }

    #[test]
    fn retry_takes_precedence_over_expired_same_term_timeout() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let retry = Duration::from_millis(3);
            let same_term_timeout = Duration::from_millis(30);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(3)),
                    NZDuration!(same_term_timeout),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(35),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_millis(10),
                certification_timeout: Duration::from_millis(20),
                timeout_retry: retry,
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());
            let oldest_deadline = context.current() + same_term_timeout;

            // Certify view 1 late enough that its same-term stall deadline expires
            // after we enter view 2, then ensure view 2 nullify retries are rate-limited.
            let view_1 = View::new(1);
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(35), view_1),
                GENESIS_VIEW,
                Sha256Digest::from([35u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal);
            assert!(state.add_notarization(&notarization).0);

            context.sleep(Duration::from_millis(25)).await;
            state.certified(view_1, true);
            assert_eq!(state.current_view(), View::new(2));

            context.sleep(Duration::from_millis(5)).await;
            assert_eq!(
                state.next_timeout(),
                (oldest_deadline, TimeoutReason::StallTimeout,)
            );

            let view_2 = state.current_view();
            let (was_retry, _) = state
                .construct_nullify(view_2, TimeoutReason::StallTimeout)
                .expect("same-term timeout should nullify current view");
            assert!(!was_retry);

            assert_eq!(
                state.next_timeout(),
                (context.current() + retry, TimeoutReason::Retry),
                "expired same-term deadline must not override nullify retry cadence"
            );
        });
    }

    #[test]
    fn local_nullify_preserves_stall_timeout() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let same_term_timeout = Duration::from_secs(4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(3)),
                    NZDuration!(same_term_timeout),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(36),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            let view_1 = state.current_view();
            let oldest_deadline = context.current() + same_term_timeout;

            // Mirror the actor's timeout sequence: trigger_timeout records the
            // reason (and must not disturb the stall deadline), then the
            // nullify vote is constructed.
            state.trigger_timeout(view_1, TimeoutReason::LeaderTimeout);
            let (was_retry, _) = state
                .construct_nullify(view_1, TimeoutReason::LeaderTimeout)
                .expect("first timeout nullify should exist");
            assert!(!was_retry);

            let proposal = Proposal::new(
                Rnd::new(Epoch::new(36), view_1),
                GENESIS_VIEW,
                Sha256Digest::from([36u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal);
            assert!(state.add_notarization(&notarization).0);

            context.sleep(same_term_timeout).await;
            state.certified(view_1, true);
            assert_eq!(state.current_view(), View::new(2));
            assert_eq!(
                state.next_timeout(),
                (oldest_deadline, TimeoutReason::StallTimeout,),
                "oldest unfinalized view should remain tracked after local nullify"
            );
        });
    }

    #[test]
    fn stall_timeout_survives_certificate_jump() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let stall_timeout = Duration::from_secs(4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(5)),
                    NZDuration!(stall_timeout),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(7),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());
            assert_eq!(state.current_view(), View::new(1));

            // Certify a notarization for view 7 (term [6,10]) while at view 1,
            // jumping straight to view 8. The oldest unfinalized view in the
            // new term (view 6) was never entered and has no deadline.
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(7), View::new(7)),
                GENESIS_VIEW,
                Sha256Digest::from([7u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal);
            assert!(state.add_notarization(&notarization).0);
            let entered = context.current();
            state.certified(View::new(7), true);
            assert_eq!(state.current_view(), View::new(8));

            // The stall timeout must anchor on the oldest entered,
            // unfinalized view in the term (view 8) rather than silently
            // disabling itself because view 6 has no deadline.
            assert_eq!(
                state.next_stall_timeout(),
                Some(entered + stall_timeout),
                "jumped-over views must not disable the stall timeout"
            );
        });
    }

    #[test]
    fn no_stall_deadline_when_unconfigured() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture { schemes, .. } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(33),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());
            let entered = context.current();

            // Without a configured stall timeout no round arms a stall
            // deadline, and only the per-view timeouts drive next_timeout.
            assert_eq!(state.next_stall_timeout(), None);
            assert_eq!(
                state.next_timeout(),
                (
                    entered + Duration::from_secs(1),
                    TimeoutReason::LeaderTimeout
                )
            );
        });
    }

    #[test]
    fn expired_latch_keeps_reason_over_expired_anchor() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture { schemes, .. } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(3)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(9),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(10),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            // Let the term's stall deadline expire, then latch an
            // event-driven timeout: the latched reason must not be relabeled
            // as StallTimeout by the older expired anchor.
            context.sleep(Duration::from_secs(5)).await;
            let view = state.current_view();
            state.trigger_timeout(view, TimeoutReason::LeaderNullify);
            let (_, reason) = state.next_timeout();
            assert_eq!(reason, TimeoutReason::LeaderNullify);
        });
    }

    #[test]
    fn expire_old_round_is_noop() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(12),
                view_retention: ViewDelta::new(3),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            // Expiring a non-current view should do nothing.
            let deadline_v1 = state.next_timeout();
            state.trigger_timeout(View::zero(), TimeoutReason::Inactivity);
            assert_eq!(state.current_view(), View::new(1));
            assert_eq!(state.next_timeout(), deadline_v1);
            assert!(
                !state.views.contains_key(&View::zero()),
                "old round should not be created when expire is ignored"
            );

            // Move to view 2 so view 1 becomes stale.
            let view_1 = View::new(1);
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(state.epoch(), view_1));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(2));

            let deadline_v2 = state.next_timeout();
            state.trigger_timeout(view_1, TimeoutReason::Inactivity);
            assert_eq!(state.current_view(), View::new(2));
            assert_eq!(state.next_timeout(), deadline_v2);
        });
    }

    #[test]
    fn inactivity_timeout_ignores_buffered_current_proposal() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let certification_timeout = Duration::from_secs(10);
            let mut state = State::new(
                context.child("state"),
                Config {
                    scheme: schemes[1].clone(),
                    elector: round_robin_with_term(
                        &schemes[1],
                        TermLength::new(NZU32!(5)),
                        NZDuration!(Duration::from_secs(20)),
                        ViewDelta::new(1),
                    ),
                    epoch: Epoch::new(15),
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout,
                    timeout_retry: Duration::from_secs(30),
                    skip_budget: schemes[1].participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            let parent = propose_and_notarize_view1(&mut state, 118);

            let finalization = build_finalization(&verifier, &schemes, &parent);
            assert!(state.add_finalization(&finalization).0);
            assert_eq!(state.current_view(), View::new(2));

            // A buffered, unverified proposal is enough to suppress the hint.
            let child = Proposal::new(
                Rnd::new(Epoch::new(15), View::new(2)),
                View::new(1),
                Sha256Digest::from([119u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));

            let now = context.current();
            state.trigger_timeout(View::new(2), TimeoutReason::Inactivity);

            let (deadline, reason) = state.next_timeout();
            assert_eq!(reason, TimeoutReason::CertificationTimeout);
            assert_eq!(deadline, now + certification_timeout);

            // The proposal only disproves the inactivity hypothesis: the
            // leader's own nullify still latches an immediate timeout.
            state.trigger_timeout(View::new(2), TimeoutReason::LeaderNullify);
            let (deadline, reason) = state.next_timeout();
            assert_eq!(reason, TimeoutReason::LeaderNullify);
            assert_eq!(deadline, now);
        });
    }

    /// An equivocated proposal is not acceptable evidence for suppressing
    /// the inactivity hint.
    #[test]
    fn inactivity_timeout_latches_on_equivocated_proposal() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                15,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );

            let parent = propose_and_notarize_view1(&mut state, 120);
            let finalization = build_finalization(&verifier, &schemes, &parent);
            assert!(state.add_finalization(&finalization).0);
            assert_eq!(state.current_view(), View::new(2));

            let child = |payload: u8| {
                Proposal::new(
                    Rnd::new(Epoch::new(15), View::new(2)),
                    View::new(1),
                    Sha256Digest::from([payload; 32]),
                )
            };
            assert!(state.set_proposal(View::new(2), &child(121)));
            assert!(!state.set_proposal(View::new(2), &child(122)));

            let now = context.current();
            state.trigger_timeout(View::new(2), TimeoutReason::Inactivity);
            let (deadline, reason) = state.next_timeout();
            assert_eq!(reason, TimeoutReason::Inactivity);
            assert_eq!(deadline, now);
        });
    }

    #[test]
    fn entering_next_view_resets_expired_timeout_state() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let leader_timeout = Duration::from_secs(1);
            let retry = Duration::from_secs(3);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(13),
                view_retention: ViewDelta::new(3),
                leader_timeout,
                certification_timeout: Duration::from_secs(2),
                timeout_retry: retry,
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            let view_1 = state.current_view();
            assert_eq!(view_1, View::new(1));

            // Force the current view into timeout mode and schedule a retry.
            state.trigger_timeout(view_1, TimeoutReason::LeaderTimeout);
            assert!(
                state.next_timeout().0 <= context.current(),
                "current view should be expired after timeout is triggered"
            );
            let (was_retry, _) = state
                .construct_nullify(view_1, TimeoutReason::LeaderTimeout)
                .expect("first timeout nullify should exist");
            assert!(!was_retry);
            let retry_deadline = state.next_timeout();
            assert_eq!(
                retry_deadline,
                (context.current() + retry, TimeoutReason::Retry),
                "timed-out view should schedule a retry"
            );

            // Advancing into the next view must install fresh deadlines instead of reusing
            // the expired/retrying state from the previous view.
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(state.epoch(), view_1));
            assert!(state.add_nullification(&nullification));

            let view_2 = state.current_view();
            assert_eq!(view_2, View::new(2));
            let next_deadline = state.next_timeout();
            assert_eq!(
                next_deadline,
                (
                    context.current() + leader_timeout,
                    TimeoutReason::LeaderTimeout
                ),
                "next view should start with a fresh leader timeout"
            );
            assert_ne!(
                next_deadline, retry_deadline,
                "next view must not inherit the previous view retry deadline"
            );
        });
    }

    #[test]
    fn skip_budget_allows_repeated_leaders() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_state_with(
                &mut context,
                2,
                0,
                7,
                10,
                TermLength::ONE,
                ViewDelta::zero(),
                3,
            );
            let Fixture {
                schemes, verifier, ..
            } = fixture;
            let first_leader = state.leader_index(View::new(1));

            for view in 1..=3 {
                let view = View::new(view);
                assert_eq!(state.current_view(), view);
                let now = context.current();
                state.trigger_timeout(view, TimeoutReason::Inactivity);
                assert_eq!(state.next_timeout(), (now, TimeoutReason::Inactivity));
                assert!(
                    !state
                        .construct_nullify(view, TimeoutReason::Inactivity)
                        .expect("skip nullify")
                        .0
                );
                let nullification =
                    build_nullification(&verifier, &schemes, Rnd::new(state.epoch(), view));
                assert!(state.add_nullification(&nullification));
            }

            assert_eq!(state.leader_index(View::new(3)), first_leader);

            let view = View::new(4);
            let now = context.current();
            state.trigger_timeout(view, TimeoutReason::Inactivity);
            assert_eq!(
                state.next_timeout(),
                (now + Duration::from_secs(1), TimeoutReason::LeaderTimeout)
            );
        });
    }

    #[test]
    fn skip_budget_counts_terms() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_state_with(
                &mut context,
                4,
                0,
                7,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::zero(),
                2,
            );
            let Fixture {
                schemes, verifier, ..
            } = fixture;
            for view in [View::new(1), View::new(6)] {
                assert_eq!(state.current_view(), view);
                let now = context.current();
                state.trigger_timeout(view, TimeoutReason::Inactivity);
                assert_eq!(state.next_timeout(), (now, TimeoutReason::Inactivity));
                assert!(
                    state
                        .construct_nullify(view, TimeoutReason::Inactivity)
                        .is_some()
                );
                let nullification =
                    build_nullification(&verifier, &schemes, Rnd::new(state.epoch(), view));
                assert!(state.add_nullification(&nullification));
            }

            let view = View::new(11);
            let now = context.current();
            state.trigger_timeout(view, TimeoutReason::Inactivity);
            assert_eq!(
                state.next_timeout(),
                (now + Duration::from_secs(1), TimeoutReason::LeaderTimeout)
            );
        });
    }

    #[test]
    fn finalization_restores_pending_skip() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_state(&mut context, 4, 9, 10, 1, 1);
            let Fixture {
                schemes, verifier, ..
            } = fixture;
            let proposal = Proposal::new(
                Rnd::new(state.epoch(), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([123u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal);
            assert!(state.add_notarization(&notarization).0);
            assert_eq!(state.certify_candidates().0, vec![proposal.clone()]);
            state.certified(View::new(1), true);
            assert_eq!(state.current_view(), View::new(2));

            let now = context.current();
            state.trigger_timeout(View::new(2), TimeoutReason::Inactivity);
            assert_eq!(
                state.next_timeout(),
                (now + Duration::from_secs(1), TimeoutReason::LeaderTimeout)
            );

            let finalization = build_finalization(&verifier, &schemes, &proposal);
            assert!(state.add_finalization(&finalization).0);
            assert_eq!(state.current_view(), View::new(2));
            assert_eq!(state.next_timeout(), (now, TimeoutReason::Inactivity));
        });
    }

    /// Enters view 2 with no skip budget and an inactivity hint for its leader.
    fn setup_deferred_inactivity(
        context: &mut deterministic::Context,
    ) -> (Fixture<ed25519::Scheme<PublicKey>>, TestState) {
        // Certifying view 1 before it finalizes uses the only skip.
        let (fixture, mut state) =
            setup_state_with(context, 4, 0, 9, 10, TermLength::ONE, ViewDelta::zero(), 1);
        certify_first_view(&mut state, &fixture.verifier, &fixture.schemes);
        assert_eq!(state.current_view(), View::new(2));

        // The leader still has time to propose.
        state.trigger_timeout(View::new(2), TimeoutReason::Inactivity);
        assert_eq!(
            state.next_timeout(),
            (
                context.current() + Duration::from_secs(1),
                TimeoutReason::LeaderTimeout
            )
        );
        (fixture, state)
    }

    #[test]
    fn deferred_inactivity_during_certification() {
        deterministic::Runner::default().start(|mut context| async move {
            let (fixture, mut state) = setup_deferred_inactivity(&mut context);
            let Fixture {
                schemes, verifier, ..
            } = fixture;
            let entered = context.current();

            // Recover the proposal from a quorum while view 1 is still unfinalized.
            let proposal = fetch_proposal(2, 1, 102);
            let view = proposal.view();
            let proof = build_notarization(&verifier, &schemes[1..], &proposal);
            assert!(state.add_notarization(&proof).0);
            assert_eq!(state.certify_candidates().0, vec![proposal.clone()]);
            let mut pool = AbortablePool::<()>::default();
            state.set_certify_handle(view, pool.push(futures::future::pending()));

            // Restoring the budget must leave time to finish certification.
            context.sleep(Duration::from_millis(10)).await;
            let parent = build_finalization(&verifier, &schemes, &fetch_proposal(1, 0, 101));
            assert!(state.add_finalization(&parent).0);
            assert_eq!(
                state.next_timeout(),
                (
                    entered + Duration::from_secs(2),
                    TimeoutReason::CertificationTimeout
                )
            );
            state.certified(view, true);
            assert_eq!(state.construct_finalize(view).unwrap().proposal, proposal);
        });
    }

    #[rstest]
    #[case::pending(None)]
    #[case::invalid(Some(TimeoutReason::InvalidProposal))]
    #[case::ignored(Some(TimeoutReason::IgnoredProposal))]
    fn deferred_inactivity_during_verification(#[case] failure: Option<TimeoutReason>) {
        deterministic::Runner::default().start(move |mut context| async move {
            let (fixture, mut state) = setup_deferred_inactivity(&mut context);
            let Fixture {
                schemes, verifier, ..
            } = fixture;
            let view = state.current_view();
            let entered = context.current();

            // Neither inactivity nor a rejection can skip view 2 yet.
            assert!(state.set_proposal(view, &fetch_proposal(2, 1, 102)));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            context.sleep(Duration::from_millis(10)).await;
            let now = context.current();
            if let Some(reason) = failure {
                state.verification_failed(view, reason);
            }
            let deadline = (
                entered + Duration::from_secs(2),
                TimeoutReason::CertificationTimeout,
            );
            assert_eq!(state.next_timeout(), deadline);

            // A rejection takes effect when the budget returns. A single
            // proposal still disproves inactivity while verification is pending.
            context.sleep(Duration::from_millis(10)).await;
            let parent = build_finalization(&verifier, &schemes, &fetch_proposal(1, 0, 101));
            assert!(state.add_finalization(&parent).0);
            if let Some(reason) = failure {
                assert_eq!(state.next_timeout(), (now, reason));
                return;
            }
            assert_eq!(state.next_timeout(), deadline);

            // A conflicting notarization makes the original hint eligible again.
            let conflict = build_notarization(&verifier, &schemes[1..], &fetch_proposal(2, 1, 103));
            assert!(state.add_notarization(&conflict).1.is_some());
            assert_eq!(state.next_timeout(), (entered, TimeoutReason::Inactivity));
        });
    }

    #[test]
    fn disabled_skip_defers_inactivity_to_leader_deadline() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (_, mut state) = setup_state(&mut context, 4, 7, 10, 1, 0);
            let view = state.current_view();
            let now = context.current();

            state.trigger_timeout(view, TimeoutReason::Inactivity);
            assert_eq!(
                state.next_timeout(),
                (now + Duration::from_secs(1), TimeoutReason::LeaderTimeout)
            );
        });
    }

    #[test]
    fn disabled_skip_defers_leader_nullify() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (_, mut state) = setup_state(&mut context, 4, 7, 10, 1, 0);
            let view = state.current_view();
            let now = context.current();
            let proposal = Proposal::new(
                Rnd::new(state.epoch(), view),
                GENESIS_VIEW,
                Sha256Digest::from([124u8; 32]),
            );
            assert!(state.set_proposal(view, &proposal));

            state.trigger_timeout(view, TimeoutReason::LeaderNullify);
            assert_eq!(
                state.next_timeout(),
                (
                    now + Duration::from_secs(2),
                    TimeoutReason::CertificationTimeout
                )
            );
        });
    }

    #[test]
    fn nullify_only_records_metric_once() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes,
                participants,
                ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(12),
                view_retention: ViewDelta::new(3),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            let view = state.current_view();
            let leader = state.leader_index(view).unwrap();
            let leader_key = &participants[leader.get() as usize];
            let label = Timeout::new(leader_key, TimeoutReason::LeaderNullify);

            // Fast-path trigger should not record metrics until we emit nullify.
            state.trigger_timeout(view, TimeoutReason::LeaderNullify);
            let expired_at = state.next_timeout();
            context.sleep(Duration::from_secs(1)).await;

            // Repeated timeout hints before emitting nullify should preserve the first timeout.
            state.trigger_timeout(view, TimeoutReason::LeaderTimeout);
            assert_eq!(
                state.next_timeout(),
                expired_at,
                "repeated timeout hints should not reset the expired deadline"
            );
            assert_eq!(state.timeouts.get_or_create(&label).get(), 0);

            // First emitted nullify should record the metric.
            let (was_retry, _) = state
                .construct_nullify(view, TimeoutReason::LeaderNullify)
                .expect("first timeout nullify should exist");
            assert!(!was_retry);
            assert_eq!(state.timeouts.get_or_create(&label).get(), 1);

            // Retries should not be counted as additional timed-out views.
            state.trigger_timeout(view, TimeoutReason::LeaderTimeout);
            let (was_retry, _) = state
                .construct_nullify(view, TimeoutReason::Retry)
                .expect("retry timeout nullify should exist");
            assert!(was_retry);
            assert_eq!(state.timeouts.get_or_create(&label).get(), 1);

            let retry_label = Timeout::new(leader_key, TimeoutReason::Retry);
            assert_eq!(state.timeouts.get_or_create(&retry_label).get(), 0);
        });
    }

    #[test]
    fn construct_nullify_current_view_only() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let local_scheme = schemes[0].clone();
            let cfg = Config {
                scheme: local_scheme.clone(),
                elector: round_robin(&local_scheme),
                epoch: Epoch::new(4),
                view_retention: ViewDelta::new(2),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: local_scheme.participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());
            let current = state.current_view();
            let next = current.next();

            // Non-current views are not eligible.
            assert!(
                state
                    .construct_nullify(next, TimeoutReason::LeaderTimeout)
                    .is_none()
            );

            // A timeout keeps its vote until the view changes.
            let (retry, vote) = state
                .construct_nullify(current, TimeoutReason::LeaderTimeout)
                .unwrap();
            assert!(!retry);
            assert_eq!(
                state.construct_nullify(current, TimeoutReason::Retry),
                Some((true, vote))
            );

            // The vote remains journaled, but only the decision is needed in the old round.
            let current_round = Rnd::new(Epoch::new(4), current);
            let current_nullification = build_nullification(&verifier, &schemes, current_round);
            assert!(state.add_nullification(&current_nullification));
            assert_eq!(state.current_view(), next);
            assert!(state.nullify_vote.is_none());
            assert!(state.nullify_views.contains(&current));

            // Past views remain ineligible even if they have a nullification certificate.
            assert!(
                state
                    .construct_nullify(current, TimeoutReason::LeaderTimeout)
                    .is_none()
            );

            // Timeout path on current view: first attempt then retry.
            let (was_retry, _) = state
                .construct_nullify(next, TimeoutReason::LeaderTimeout)
                .expect("first timeout nullify for current view should be emitted");
            assert!(!was_retry);
            let (was_retry, _) = state
                .construct_nullify(next, TimeoutReason::Retry)
                .expect("retry timeout nullify for current view should be emitted");
            assert!(was_retry);
        });
    }

    #[test]
    fn round_prunes_with_min_active() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(7),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            // Add initial rounds
            for view in 0..5 {
                state.create_round(View::new(view));
            }

            // Create finalization for view 20
            let proposal_a = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(20)),
                GENESIS_VIEW,
                Sha256Digest::from([1u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal_a);
            state.add_finalization(&finalization);

            // Update last finalize to be in the future
            let removed = state.prune();
            assert_eq!(
                removed,
                vec![
                    View::new(0),
                    View::new(1),
                    View::new(2),
                    View::new(3),
                    View::new(4)
                ]
            );
            assert_eq!(state.views.len(), 2); // 20 and 21
        });
    }

    #[test]
    fn parent_payload_returns_parent_digest() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let local_scheme = schemes[2].clone(); // leader of view 1
            let cfg = Config {
                scheme: local_scheme.clone(),
                elector: round_robin(&local_scheme),
                epoch: Epoch::new(4),
                view_retention: ViewDelta::new(2),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: local_scheme.participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            // Create proposal
            let parent_view = View::new(1);
            let parent_payload = Sha256Digest::from([1u8; 32]);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                parent_payload,
            );

            // Attempt to get parent payload without certificate
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(2)),
                parent_view,
                Sha256Digest::from([9u8; 32]),
            );
            assert_eq!(
                state.parent_payload(&proposal),
                Err(ParentPayloadError::ParentNotCertified {
                    proposal_view: View::new(2),
                    parent_view,
                })
            );

            // Add notarization certificate
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            state.add_notarization(&notarization);

            // The parent is still not certified.
            assert_eq!(
                state.parent_payload(&proposal),
                Err(ParentPayloadError::ParentNotCertified {
                    proposal_view: View::new(2),
                    parent_view,
                })
            );

            // Set certify handle then certify the parent
            let mut pool = AbortablePool::<()>::default();
            let handle = pool.push(futures::future::pending());
            state.set_certify_handle(parent_view, handle);
            state.certified(parent_view, true);
            assert_eq!(state.parent_payload(&proposal), Ok(parent_payload));
        });
    }

    #[test]
    fn parent_payload_errors_without_nullification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 5, 1, 4);

            // Create parent proposal and certificate
            let parent_view = View::new(1);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                Sha256Digest::from([2u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            state.add_notarization(&notarization);
            state.create_round(View::new(2));

            // Attempt to get parent payload
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(3)),
                parent_view,
                Sha256Digest::from([3u8; 32]),
            );
            assert_eq!(
                state.parent_payload(&proposal),
                Err(ParentPayloadError::MissingNullification {
                    proposal_view: View::new(3),
                    parent_view,
                    missing_view: View::new(2),
                })
            );
        });
    }

    #[test]
    fn parent_payload_uses_term_skip_nullification_anchors() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 20, 5, 4);

            let parent_view = View::new(3);
            let parent_payload = Sha256Digest::from([42u8; 32]);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                parent_payload,
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            state.add_notarization(&notarization);
            state.certified(parent_view, true);

            for v in [View::new(4), View::new(6)] {
                let nullification =
                    build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), v));
                assert!(state.add_nullification(&nullification));
            }

            // View 11 is the start of term 3, so the intra-term skip check does not apply.
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(11)),
                parent_view,
                Sha256Digest::from([7u8; 32]),
            );
            assert_eq!(state.parent_payload(&proposal), Ok(parent_payload));
        });
    }

    #[test]
    fn parent_payload_uses_term_skip_nullification_anchors_across_multiple_terms() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 20, 5, 4);

            let parent_view = View::new(3);
            let parent_payload = Sha256Digest::from([42u8; 32]);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                parent_payload,
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            state.add_notarization(&notarization);
            state.certified(parent_view, true);

            // Anchor the rest of term 1 (view 4) and both fully-skipped terms
            // 2 (views 6-10) and 3 (views 11-15) with one nullification each.
            for v in [View::new(4), View::new(6), View::new(11)] {
                let nullification =
                    build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), v));
                assert!(state.add_nullification(&nullification));
            }

            // View 16 is the start of term 4, two whole terms past the parent's.
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(16)),
                parent_view,
                Sha256Digest::from([7u8; 32]),
            );
            assert_eq!(state.parent_payload(&proposal), Ok(parent_payload));
        });
    }

    #[test]
    fn parent_payload_accepts_certified_parent_covered_by_nullification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 20, 5, 4);

            let parent_view = View::new(3);
            let parent_payload = Sha256Digest::from([42u8; 32]);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                parent_payload,
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            state.add_notarization(&notarization);
            state.certified(parent_view, true);

            // The parent view itself carries a nullification (covering the rest
            // of term 1) and term 2 is anchored at view 6.
            for v in [parent_view, View::new(6)] {
                let nullification =
                    build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), v));
                assert!(state.add_nullification(&nullification));
            }

            // View 11 is the start of term 3; the certified parent remains
            // acceptable even though it is itself covered by a nullification.
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(11)),
                parent_view,
                Sha256Digest::from([7u8; 32]),
            );
            assert_eq!(state.parent_payload(&proposal), Ok(parent_payload));
        });
    }

    #[test]
    fn parent_payload_reports_missing_term_anchor() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 20, 5, 4);

            let parent_view = View::new(3);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                Sha256Digest::from([9u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            state.add_notarization(&notarization);
            state.certified(parent_view, true);

            {
                let v = View::new(4);
                let nullification =
                    build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), v));
                assert!(state.add_nullification(&nullification));
            }

            // View 11 is a term start so the intra-term skip check does not apply,
            // but the nullification for term 2 (view 6) is missing.
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(11)),
                parent_view,
                Sha256Digest::from([10u8; 32]),
            );
            assert_eq!(
                state.parent_payload(&proposal),
                Err(ParentPayloadError::MissingNullification {
                    proposal_view: View::new(11),
                    parent_view,
                    missing_view: View::new(6),
                })
            );
        });
    }

    #[test]
    fn optimistic_views_zero_disables_intra_term_lookahead() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(0),
                4,
            );

            let parent = propose_and_notarize_view1(&mut state, 93);

            let parent_notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&parent_notarization).0);

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([94u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));

            // The parent is already here. Without lookahead, verification waits for
            // certification even before the resolver learns of the notarization.
            assert!(matches!(state.try_verify(), Verify::Wait));

            let child_notarization = build_notarization(&verifier, &schemes, &child);
            assert!(state.add_notarization(&child_notarization).0);
            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), View::new(1));

            state.certified(View::new(1), true);
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
        });
    }

    #[test]
    fn try_verify_requests_uncertified_cross_term_parent() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    participants,
                    schemes,
                    verifier,
                    ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Nullify term 1 to enter term 2 at view 6. One nullification
            // covers the rest of its term and sets the next term's leader.
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(9), View::new(3)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(6));

            // An older term-start parent requires a certificate at the proposer,
            // so request it from the elected leader.
            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(6)),
                View::new(2),
                Sha256Digest::from([44u8; 32]),
            );
            assert!(state.set_proposal(View::new(6), &child));
            let leader =
                participants[usize::from(state.leader_index(View::new(6)).unwrap())].clone();
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Notarization,
                    target,
                }
                    if proposal == View::new(6)
                        && view == View::new(2)
                        && target == leader
            ));

            // The round deduplicates the request while it is outstanding.
            assert!(matches!(state.try_verify(), Verify::Wait));

            // Certifying the fetched parent makes the proposal verifiable.
            let parent = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([43u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(2), true);
            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("proposal should verify once the parent certifies");
            };
            assert_eq!(ctx.parent, (View::new(2), parent.payload));
            assert_eq!(proposal, child);
        });
    }

    /// Once a proposal's certification is requested, its missing parent notarization is still
    /// requested from the proposal's leader. When its ancestry resolves, its verification request
    /// is claimed without being sent, and the same scan returns the next view's proposal.
    #[test]
    fn try_verify_only_resolves_ancestry_once_certification_requested() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    participants,
                    schemes,
                    verifier,
                    ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // View 6 starts term 2 and is notarized on parent 2 while we are in term 1. A term
            // start certifies without its parent, so its certification is requested.
            let child = fetch_proposal(6, 2, 44);
            let notarization = build_notarization(&verifier, &schemes, &child);
            assert!(state.add_notarization(&notarization).0);
            let (ready, fetches) = state.certify_candidates();
            assert_eq!(ready, vec![child.clone()]);
            assert!(fetches.is_empty());
            let mut pool = AbortablePool::<()>::default();
            state.set_certify_handle(View::new(6), pool.push(futures::future::pending()));

            // Nullifying term 1 enters view 6 and elects its leader. The parent's notarization
            // is requested from that leader.
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(9), View::new(3)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(6));
            let leader =
                participants[usize::from(state.leader_index(View::new(6)).unwrap())].clone();
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Notarization,
                    target,
                }
                    if proposal == View::new(6)
                        && view == View::new(2)
                        && target == leader
            ));

            // Certifying the parent resolves the ancestry.
            let parent = fetch_proposal(2, 1, 43);
            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(2), true);
            assert_eq!(state.parent_payload(&child), Ok(parent.payload));

            // The leader proposes view 7 on the notarized view 6.
            let successor = fetch_proposal(7, 6, 45);
            assert!(state.set_proposal(View::new(7), &successor));

            // One scan claims view 6's request without sending it and returns view 7's proposal.
            assert!(state.views[&View::new(6)].pending_verification().is_some());
            let Verify::Ready(_, proposal) = state.try_verify() else {
                panic!("the scan must reach view 7");
            };
            assert_eq!(proposal, successor);
            assert!(state.views[&View::new(6)].pending_verification().is_none());
            assert!(matches!(state.try_verify(), Verify::Wait));
        });
    }

    #[test]
    fn optimistic_child_certification_waits_for_parent() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            let parent = propose_and_notarize_view1(&mut state, 101);

            let parent_notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&parent_notarization).0);

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([102u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(2)));

            let child_notarization = build_notarization(&verifier, &schemes, &child);
            assert!(state.add_notarization(&child_notarization).0);

            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert!(
                candidates
                    .iter()
                    .any(|proposal| proposal.round.view() == View::new(1))
            );

            state.certified(View::new(1), false);

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(9), View::new(1)));
            assert!(state.add_nullification(&nullification));

            assert_eq!(
                state.find_parent(View::new(6)),
                Ok((GENESIS_VIEW, test_genesis()))
            );
            let next_term_proposal = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(6)),
                View::new(2),
                Sha256Digest::from([103u8; 32]),
            );
            assert_eq!(
                state.parent_payload(&next_term_proposal),
                Err(ParentPayloadError::ParentNotCertified {
                    proposal_view: View::new(6),
                    parent_view: View::new(2),
                })
            );
            assert!(state.certify_candidates().0.is_empty());
        });
    }

    /// Regression: certification must widen a targeted verification fetch for
    /// the same missing parent so any peer can answer it.
    #[test]
    fn certification_fetch_widens_targeted_verification_request() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    participants,
                    schemes,
                    verifier,
                    ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(0),
                4,
            );

            certify_first_view(&mut state, &verifier, &schemes);

            // Receive proposal(3) without notarization(2). Verification first
            // requests the parent only from the stable leader.
            let p3 = fetch_proposal(3, 2, 103);
            state.set_leader(View::new(3), None);
            assert!(state.set_proposal(View::new(3), &p3));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Notarization,
                    target,
                } if proposal == View::new(3)
                    && view == View::new(2)
                    && target == participants[2]
            ));

            // Notarization(3) triggers an untargeted request for the same
            // parent. This widens the in-flight resolver fetch.
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &p3))
                    .0
            );
            let (ready, fetches) = state.certify_candidates();
            assert!(ready.is_empty());
            assert_eq!(fetches.len(), 1);
            assert_eq!(fetches[0].proposal, View::new(3));
            assert_eq!(fetches[0].view, View::new(2));

            // The blocked candidate is dormant, so another pass emits nothing.
            let (ready, fetches) = state.certify_candidates();
            assert!(ready.is_empty());
            assert!(fetches.is_empty());

            // Delivering notarization(2) unblocks the chain. View 3 stays
            // blocked while view 2's certification is pending, without a
            // fetch: the notarization is already held.
            let p2 = fetch_proposal(2, 1, 102);
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &p2))
                    .0
            );
            let (ready, fetches) = state.certify_candidates();
            assert_eq!(ready.len(), 1);
            assert_eq!(ready[0].round.view(), View::new(2));
            assert!(fetches.is_empty());
            state.certified(View::new(2), true);

            let (ready, fetches) = state.certify_candidates();
            assert_eq!(ready.len(), 1);
            assert_eq!(ready[0].round.view(), View::new(3));
            assert!(fetches.is_empty());
        });
    }

    /// Regression: the fetch must fire even when the certificate gap is wider
    /// than the optimistic frontier. The fetch remains untargeted even when a
    /// same-term round records the stable leader.
    #[test]
    fn certify_candidates_fetches_across_wide_gap() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                20,
                TermLength::new(NZU32!(10)),
                ViewDelta::new(2),
                4,
            );

            // Certify view 1. The optimistic frontier assigns leaders only up
            // to view 3.
            certify_first_view(&mut state, &verifier, &schemes);

            // Receive notarization(6) without any of 2..=5. Views 5 and 6 sit
            // beyond the frontier, so neither round has a leader. The fetch
            // still fires and may be served by any peer.
            let p6 = fetch_proposal(6, 5, 106);
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &p6))
                    .0
            );
            // Precondition: the candidate's and parent's rounds are leaderless.
            assert!(!state.leader_is_set(View::new(6)));
            assert!(!state.leader_is_set(View::new(5)));
            let (ready, fetches) = state.certify_candidates();
            assert!(ready.is_empty());
            assert_eq!(fetches.len(), 1);
            assert_eq!(fetches[0].proposal, View::new(6));
            assert_eq!(fetches[0].view, View::new(5));
            // Confirm that a same-term round records the old leader.
            assert!(state.leader_index(View::new(2)).is_some());

            // Repair cascades one view at a time: delivering notarization(5)
            // exposes the next gap, again from a leaderless round.
            let p5 = fetch_proposal(5, 4, 105);
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &p5))
                    .0
            );
            let (ready, fetches) = state.certify_candidates();
            assert!(ready.is_empty());
            assert_eq!(fetches.len(), 1);
            assert_eq!(fetches[0].proposal, View::new(5));
            assert_eq!(fetches[0].view, View::new(4));
        });
    }

    /// Regression: a bare notarization for a term's final view can be the
    /// only artifact the voter holds from that term. It seeds a leader only
    /// for the next term's start, so no tracked round supplies the term's
    /// leader. The fetch must still fire.
    #[test]
    fn certify_candidates_fetches_term_end_without_leader() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                20,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Certify view 1 (term 1 spans views 1..=5).
            certify_first_view(&mut state, &verifier, &schemes);

            // Receive notarization(10), the final view of term 2, with no
            // other artifact from that term. No round in views 6..=10 has a
            // leader: the notarization seeds only view 11, term 3's start.
            let p10 = fetch_proposal(10, 9, 110);
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &p10))
                    .0
            );
            let (ready, fetches) = state.certify_candidates();
            assert!(ready.is_empty());
            assert_eq!(fetches.len(), 1);
            assert_eq!(fetches[0].proposal, View::new(10));
            assert_eq!(fetches[0].view, View::new(9));
        });
    }

    /// Certification exempts term-start candidates from the parent precheck
    /// unless this node, as the term's early-elected leader, broadcast a notarize vote in
    /// the candidate's view and the candidate names its immediate predecessor (see
    /// [`State::certification_parent_ready`]). A term-start proposal
    /// dispatches even when its cross-term parent is uncertified and the
    /// skipped views' nullifications are not held.
    #[test]
    fn certify_candidates_exempts_term_start_from_parent_precheck() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                20,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Term 2 starts at view 6. Its parent (view 1) is not certified
            // and no nullification for views 2..=5 is tracked.
            let term_start = fetch_proposal(6, 1, 61);
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &term_start))
                    .0
            );
            let (ready, fetches) = state.certify_candidates();
            assert_eq!(ready, vec![term_start]);
            assert!(fetches.is_empty());
        });
    }

    /// A certificate is adversarial input: a notarization whose proposal is
    /// structurally invalid must be dropped by certification, with no fetch
    /// and no requeue.
    #[test]
    fn certify_candidates_drops_malformed_candidates() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                20,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            certify_first_view(&mut state, &verifier, &schemes);

            // A parent at or above the proposal view.
            let bad_parent = fetch_proposal(2, 2, 60);
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &bad_parent))
                    .0
            );
            // An intra-term proposal that skips views 2 and 3.
            let skip = fetch_proposal(4, 1, 61);
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &skip))
                    .0
            );

            let (ready, fetches) = state.certify_candidates();
            assert!(ready.is_empty());
            assert!(fetches.is_empty());

            // Dropped, not requeued: a fetchless requeue would also return
            // empty outputs forever, so inspect the candidate set itself.
            assert!(state.certification_candidates.is_empty());
        });
    }

    /// The parent can time out with the fallback key after an optimistic child spends the last
    /// one-time key.
    #[test]
    fn optimistic_notarize_preserves_the_current_timeout() {
        deterministic::Runner::default().start(|mut context| async move {
            // Two keys cover one view. The next view is in the same leader's term.
            let Fixture {
                schemes, verifier, ..
            } = fallback::fixture::<WotsCBlake3W16, TreeLayout<1, 1>, PrivateKey, _>(
                &mut context,
                b"ns",
                Epoch::new(9),
                fallback::Policy::Counter,
                4,
                4,
            );
            let mut state = build_state(
                context.child("voter"),
                schemes[0].clone(),
                9,
                10,
                TermLength::new(NZU32!(2)),
                ViewDelta::new(1),
                4,
            );

            // Vote for both proposals before either one has a certificate.
            for proposal in [fetch_proposal(1, 0, 1), fetch_proposal(2, 1, 2)] {
                let view = proposal.view();
                assert!(state.set_proposal(view, &proposal));
                assert!(matches!(state.try_verify(), Verify::Ready(_, p) if p == proposal));
                assert!(state.verified(view));
                let vote = state.construct_notarize(view).unwrap();
                assert!(vote.verify(&mut context, &verifier, &Sequential));
            }

            // View 2 spent the last one-time key, so view 1 times out with the fallback key.
            assert_eq!(schemes[0].next_slot(), Some(2));
            assert_eq!(state.current_view(), View::new(1));
            let (_, timeout) = state
                .construct_nullify(View::new(1), TimeoutReason::CertificationTimeout)
                .expect("the current view must still be able to time out");
            assert!(matches!(
                timeout.attestation.signature.get(),
                Some(fallback::Proof::Fallback(_))
            ));
            assert!(timeout.verify::<_, Sha256Digest>(&mut context, &verifier, &Sequential));
            assert_eq!(schemes[0].next_slot(), Some(2));
        });
    }

    #[test]
    fn optimistic_views_bounds_chain_length() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (_, mut state) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );

            let first_payload = Sha256Digest::from([95u8; 32]);
            let first = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                first_payload,
            );
            state.create_round(View::new(1));
            assert!(state.record_proposed(first));

            let second = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([96u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &second));
            assert!(
                matches!(state.try_verify(), Verify::Wait),
                "future same-term verification should wait for local parent notarize"
            );
            assert!(state.construct_notarize(View::new(1)).is_some());

            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("future view should verify after local parent notarize");
            };
            assert_eq!(ctx.round.view(), View::new(2));
            assert_eq!(ctx.parent, (View::new(1), first_payload));
            assert_eq!(proposal, second);
            assert!(state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_some());

            let third = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(3)),
                View::new(2),
                Sha256Digest::from([97u8; 32]),
            );
            assert!(state.set_proposal(View::new(3), &third));
            // The second hop is outside the outbound window, so the scan
            // skips it without requesting its ancestry.
            assert!(
                matches!(state.try_verify(), Verify::Wait),
                "depth=1 should block a second optimistic hop"
            );
        });
    }

    #[test]
    fn optimistic_successor_inherits_leader_without_none_election() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture { verifier, .. } = ed25519::fixture(&mut context, &namespace, 4);
            let skip_budget = verifier.participants().len() as u64;
            let mut state = State::new(
                context,
                Config {
                    scheme: verifier,
                    elector: RequireCertificateElector {
                        term_length: TermLength::new(NZU32!(5)),
                        _phantom: PhantomData,
                    },
                    epoch: Epoch::new(99),
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget,
                },
            );
            state.set_genesis(test_genesis());

            let proposal = Proposal::new(
                Rnd::new(Epoch::new(99), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([9u8; 32]),
            );
            assert!(state.set_proposal(View::new(1), &proposal));
            assert!(
                state
                    .views
                    .get(&View::new(2))
                    .and_then(|round| round.leader())
                    .is_some()
            );
        });
    }

    #[test]
    fn catch_up_from_parent_finalization_allows_child_notarize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            let parent = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([111u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &parent);
            assert!(state.add_finalization(&finalization).0);
            assert_eq!(state.current_view(), View::new(2));

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([112u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));
            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("child should verify");
            };
            assert_eq!(proposal, child);
            assert_eq!(ctx.parent, (View::new(1), parent.payload));
            assert!(state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_some());
        });
    }

    #[test]
    fn catch_up_from_parent_certification_allows_child_notarize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            let parent = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([113u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(1), true);
            assert_eq!(state.current_view(), View::new(2));

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([114u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));
            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("child should verify");
            };
            assert_eq!(proposal, child);
            assert_eq!(ctx.parent, (View::new(1), parent.payload));
            assert!(state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_some());
        });
    }

    #[test]
    fn forwardable_proposal_tracks_certificate_state() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 13, 10, 1, 4);

            let view = View::new(1);
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(13), view),
                GENESIS_VIEW,
                Sha256Digest::from([116u8; 32]),
            );

            // Notarized: forwardable.
            let notarization = build_notarization(&verifier, &schemes, &proposal);
            assert!(state.add_notarization(&notarization).0);
            assert!(state.forwardable_proposal(view).is_some());

            // Our certification rejected it: not forwardable.
            state.certified(view, false);
            assert!(state.forwardable_proposal(view).is_none());

            // A subsequent nullification changes nothing.
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(13), view));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(2));
            assert!(state.forwardable_proposal(view).is_none());

            // A finalization overrides the local rejection.
            let finalization = build_finalization(&verifier, &schemes, &proposal);
            assert!(state.add_finalization(&finalization).0);
            assert!(state.forwardable_proposal(view).is_some());
        });
    }

    /// A certificate that displaces an ancestor does not supersede an in-flight verification.
    /// The verification's ancestry is usable again once its parent is notarized with the payload
    /// this validator voted for, and its verdict then counts.
    #[test]
    fn displaced_ancestor_does_not_supersede_verification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Verify and vote for P1 at view 1 and for its child C2 at view 2.
            let p1 = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([123u8; 32]),
            );
            let c2 = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([124u8; 32]),
            );
            for proposal in [&p1, &c2] {
                assert!(state.set_proposal(proposal.view(), proposal));
                assert!(matches!(state.try_verify(), Verify::Ready(..)));
                assert!(state.verified(proposal.view()));
                assert!(state.construct_notarize(proposal.view()).is_some());
            }

            // Request verification of D3, the child of C2 at view 3.
            let d3 = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(3)),
                View::new(2),
                Sha256Digest::from([125u8; 32]),
            );
            assert!(state.set_proposal(View::new(3), &d3));
            let Verify::Ready(ctx, _) = state.try_verify() else {
                panic!("D3 must be ready to verify");
            };
            assert_eq!(ctx.parent, (View::new(2), c2.payload));

            // A conflicting Q1 is notarized at view 1. The ancestry of D3 is unusable until its
            // parent is notarized, but D3 itself stands, so its verification is not superseded.
            let q1 = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([126u8; 32]),
            );
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &q1))
                    .0
            );
            assert!(state.parent_payload(&d3).is_err());
            assert!(!state.verification_superseded(View::new(3)));

            // C2 is notarized at view 2 and the ancestry of D3 is usable again. Its verdict
            // counts.
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &c2))
                    .0
            );
            assert_eq!(state.parent_payload(&d3), Ok(c2.payload));
            assert!(state.verified(View::new(3)));
            assert!(state.construct_notarize(View::new(3)).is_some());
        });
    }

    /// A notarization of the proposal under verification does not supersede that verification.
    /// Its verdict still counts, so this validator votes to notarize the notarized view.
    #[test]
    fn matching_notarization_does_not_supersede_verification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Request verification of P1 at view 1.
            let p1 = fetch_proposal(1, 0, 123);
            assert!(state.set_proposal(View::new(1), &p1));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));

            // P1 is notarized while its verification is in flight. The request stands.
            let notarization = build_notarization(&verifier, &schemes, &p1);
            assert!(state.add_notarization(&notarization).0);
            assert!(!state.verification_superseded(View::new(1)));

            // The verdict still counts.
            assert!(state.verified(View::new(1)));
            assert!(state.construct_notarize(View::new(1)).is_some());
        });
    }

    #[test]
    fn pending_optimistic_child_verification_rejects_replaced_parent_notarization() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            let parent_a = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([117u8; 32]),
            );
            assert!(state.set_proposal(View::new(1), &parent_a));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(1)));
            assert!(state.construct_notarize(View::new(1)).is_some());

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([118u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));
            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("child should verify");
            };
            assert_eq!(proposal, child);
            assert_eq!(ctx.parent, (View::new(1), parent_a.payload));

            let parent_b = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([119u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_b);
            let (added, equivocator) = state.add_notarization(&notarization);
            assert!(added);
            assert!(equivocator.is_some());
            assert_eq!(state.parent_payload(&child), Ok(parent_b.payload));
            assert!(!state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_none());
        });
    }

    /// A verification failure that arrives after the child's parent was
    /// replaced describes ancestry we no longer hold, so it must not latch.
    ///
    /// Latching would nullify the view over a verdict on the displaced parent,
    /// and the latch outlives the round's consumed verification request.
    #[test]
    fn failed_optimistic_child_verification_ignores_replaced_parent_verdict() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            let parent_a = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([120u8; 32]),
            );
            assert!(state.set_proposal(View::new(1), &parent_a));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(1)));
            assert!(state.construct_notarize(View::new(1)).is_some());

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([121u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));
            let Verify::Ready(ctx, _) = state.try_verify() else {
                panic!("child should verify");
            };
            assert_eq!(ctx.parent, (View::new(1), parent_a.payload));

            // The parent view certifies a conflicting payload while the child's
            // verification is still in flight.
            let parent_b = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([122u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_b);
            assert!(state.add_notarization(&notarization).0);
            assert_eq!(state.parent_payload(&child), Ok(parent_b.payload));

            // The automaton then rejects the child it verified against
            // parent_a. That verdict says nothing about parent_b.
            state.verification_failed(View::new(2), TimeoutReason::InvalidProposal);

            state.certified(View::new(1), true);
            assert_eq!(state.current_view(), View::new(2));
            assert!(!matches!(
                state.next_timeout(),
                (_, TimeoutReason::InvalidProposal)
            ));
        });
    }

    /// A verification failure that arrives after a certificate replaced the proposal says
    /// nothing about the replacement, even when both name the same parent, so it must not
    /// latch.
    #[test]
    fn failed_verification_ignores_replaced_proposal_verdict() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Request verification of A at view 1.
            let a = fetch_proposal(1, 0, 127);
            assert!(state.set_proposal(View::new(1), &a));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));

            // B, a conflicting proposal on the same parent, is notarized at view 1.
            let b = fetch_proposal(1, 0, 128);
            let notarization = build_notarization(&verifier, &schemes, &b);
            assert!(state.add_notarization(&notarization).0);

            // The automaton then rejects A. That verdict says nothing about B.
            state.verification_failed(View::new(1), TimeoutReason::InvalidProposal);
            assert!(!matches!(
                state.next_timeout(),
                (_, TimeoutReason::InvalidProposal)
            ));
        });
    }

    #[test]
    fn verified_optimistic_child_notarize_rejects_replaced_parent_finalization() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            let parent_a = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([120u8; 32]),
            );
            assert!(state.set_proposal(View::new(1), &parent_a));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(1)));
            assert!(state.construct_notarize(View::new(1)).is_some());

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([121u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));
            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("child should verify");
            };
            assert_eq!(proposal, child);
            assert_eq!(ctx.parent, (View::new(1), parent_a.payload));
            assert!(state.verified(View::new(2)));

            let parent_b = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([122u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &parent_b);
            let (added, equivocator) = state.add_finalization(&finalization);
            assert!(added);
            assert!(equivocator.is_some());
            assert_eq!(state.parent_payload(&child), Ok(parent_b.payload));
            assert!(state.construct_notarize(View::new(2)).is_none());
        });
    }

    #[test]
    fn failed_certification_blocks_optimistic_child_notarize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );

            let parent = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([116u8; 32]),
            );
            assert!(state.set_proposal(View::new(1), &parent));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(1)));
            assert!(state.construct_notarize(View::new(1)).is_some());

            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([117u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &child));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(2)));

            // Local certification rejects the parent and we nullify it. The
            // optimistic child must no longer be signable.
            state.certified(View::new(1), false);
            assert!(
                state
                    .construct_nullify(View::new(1), TimeoutReason::FailedCertification)
                    .is_some()
            );
            assert!(
                state.construct_notarize(View::new(2)).is_none(),
                "failed-certified parent must not unlock optimistic child notarize"
            );
            // The notarized child must also remain ineligible for certification.
            let child_notarization = build_notarization(&verifier, &schemes, &child);
            assert!(state.add_notarization(&child_notarization).0);
            assert!(state.certify_candidates().0.is_empty());

            // A finalization certificate for the parent overrides the local
            // rejection and restores it as usable ancestry.
            let finalization = build_finalization(&verifier, &schemes, &parent);
            assert!(state.add_finalization(&finalization).0);
            assert!(state.construct_notarize(View::new(2)).is_some());
            assert_eq!(state.certify_candidates().0, vec![child]);
        });
    }

    #[test]
    fn replayed_failed_ancestor_blocks_direct_descendant_until_finalization() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Directly notarize two consecutive views in the same term.
            let ancestor = fetch_proposal(1, 0, 116);
            let descendant = fetch_proposal(2, 1, 117);
            for proposal in [&ancestor, &descendant] {
                let notarization = build_notarization(&verifier, &schemes, proposal);
                assert!(state.add_notarization(&notarization).0);
            }

            // Restore a rejected certification for the ancestor. It must veto
            // the descendant's otherwise certificate-backed ancestry.
            state.certified(ancestor.view(), false);
            assert!(
                state
                    .optimistic_ancestry_payload(descendant.view())
                    .is_none()
            );

            // A descendant finalization covers the rejection and makes that
            // certificate usable again.
            let finalization = build_finalization(&verifier, &schemes, &descendant);
            assert!(state.add_finalization(&finalization).0);
            assert_eq!(
                state
                    .optimistic_ancestry_payload(descendant.view())
                    .copied(),
                Some(descendant.payload)
            );
        });
    }

    #[test]
    fn failed_certification_blocks_locally_proposed_optimistic_child_notarize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                2,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );

            let parent = propose_and_notarize_view1(&mut state, 118);
            let child_context = state
                .try_propose()
                .expect("optimistic child proposal should start")
                .into_context();
            assert_eq!(child_context.view(), View::new(2));
            assert_eq!(child_context.parent, (View::new(1), parent.payload));

            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(1), false);
            assert!(
                state
                    .construct_nullify(View::new(1), TimeoutReason::FailedCertification)
                    .is_some()
            );

            let child = Proposal::new(
                child_context.round,
                child_context.parent.0,
                Sha256Digest::from([119u8; 32]),
            );
            assert!(!state.proposed(&child_context, child.payload));

            // A build recorded despite the rejected parent must not be voted for either.
            assert!(state.record_proposed(child));
            assert!(
                state.construct_notarize(View::new(2)).is_none(),
                "failed-certified parent must block a locally proposed optimistic child"
            );
        });
    }

    #[test]
    fn same_term_notarize_respects_outbound_window() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (_, mut state) = setup_state_with(
                &mut context,
                4,
                0,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            for view in [View::new(1), View::new(2), View::new(3)] {
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(9), view),
                    view.previous().unwrap_or(GENESIS_VIEW),
                    Sha256Digest::from([view.get() as u8; 32]),
                );
                assert!(state.set_proposal(view, &proposal));
                assert!(state.verified(view));
                assert!(
                    state.construct_notarize(view).is_some(),
                    "view {view} is in the outbound window from current view 1"
                );
            }

            let view = View::new(4);
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(9), view),
                View::new(3),
                Sha256Digest::from([4u8; 32]),
            );
            assert!(state.set_proposal(view, &proposal));
            assert!(state.verified(view));
            assert!(
                state.construct_notarize(view).is_none(),
                "view 4 is outside the outbound window from current view 1"
            );
        });
    }

    #[test]
    fn certify_candidates_wait_for_parent_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );

            let parent = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([98u8; 32]),
            );
            let parent_notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&parent_notarization).0);

            let child = Proposal::new(
                Rnd::new(Epoch::new(9), View::new(2)),
                View::new(1),
                Sha256Digest::from([99u8; 32]),
            );
            let child_notarization = build_notarization(&verifier, &schemes, &child);
            assert!(state.add_notarization(&child_notarization).0);

            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), View::new(1));

            state.certified(View::new(1), true);
            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), View::new(2));
        });
    }

    #[test]
    fn blocked_certification_candidates_wake_parent_first() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(10)),
                ViewDelta::new(3),
                4,
            );

            // Certify view 1 so only view 2 is initially ready.
            certify_first_view(&mut state, &verifier, &schemes);

            // Deliver the remaining chain in reverse, leaving each descendant
            // blocked on its immediate parent.
            let proposals = [
                fetch_proposal(2, 1, 102),
                fetch_proposal(3, 2, 103),
                fetch_proposal(4, 3, 104),
            ];
            for proposal in proposals.iter().rev() {
                let notarization = build_notarization(&verifier, &schemes, proposal);
                assert!(state.add_notarization(&notarization).0);
            }

            // Each successful certification wakes only its immediate child.
            // More distant descendants remain dormant.
            for proposal in proposals {
                let (ready, fetches) = state.certify_candidates();
                assert_eq!(ready, vec![proposal.clone()]);
                assert!(fetches.is_empty());
                assert!(
                    state.certification_candidates.is_empty(),
                    "parent-blocked descendants must remain dormant"
                );
                state.certified(proposal.view(), true);
            }
        });
    }

    #[test]
    fn finalization_wakes_child_after_failed_parent_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            certify_first_view(&mut state, &verifier, &schemes);

            let parent = fetch_proposal(2, 1, 102);
            let child = fetch_proposal(3, 2, 103);
            for proposal in [&parent, &child] {
                let notarization = build_notarization(&verifier, &schemes, proposal);
                assert!(state.add_notarization(&notarization).0);
            }

            let (ready, fetches) = state.certify_candidates();
            assert_eq!(ready, vec![parent.clone()]);
            assert!(fetches.is_empty());
            assert!(state.certification_candidates.is_empty());

            state.certified(parent.view(), false);
            assert!(state.certify_candidates().0.is_empty());

            let finalization = build_finalization(&verifier, &schemes, &parent);
            assert!(state.add_finalization(&finalization).0);
            assert_eq!(state.certify_candidates().0, vec![child]);
        });
    }

    #[test]
    fn optimistic_frontier_slides_with_direct_notarization() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                10,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            propose_and_notarize_view1(&mut state, 98);

            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(10), View::new(2)),
                View::new(1),
                Sha256Digest::from([99u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal_v2));
            assert!(state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_some());

            assert!(state.views.contains_key(&View::new(3)));
            assert!(
                !state.views.contains_key(&View::new(4)),
                "issuance window should initially stop at view 3"
            );

            let notarization = build_notarization(&verifier, &schemes, &proposal_v2);
            assert!(state.add_notarization(&notarization).0);

            assert!(
                state.views.contains_key(&View::new(4)),
                "direct notarization should slide optimistic frontier"
            );
        });
    }

    #[test]
    fn optimistic_frontier_walk_does_not_scan_rounds() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                10,
                10,
                TermLength::new(NZU32!(131)),
                ViewDelta::new(64),
                4,
            );

            // Build the densest proposal prefix admitted from view 1. A
            // follower can receive these leader proposals while a quorum
            // withholds the corresponding certificates from it.
            for view in 1..=65 {
                let view = View::new(view);
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(10), view),
                    view.previous().unwrap_or(GENESIS_VIEW),
                    Sha256Digest::from([view.get() as u8; 32]),
                );
                assert!(state.set_proposal(view, &proposal));
            }

            // Deliver only the certificate at the end of the prefix. This
            // single direct anchor opens the remainder of the stable-leader
            // term, so extending it must not rediscover that same anchor for
            // each successor.
            let proposal = state
                .views
                .get(&View::new(65))
                .and_then(|round| round.proposal())
                .cloned()
                .expect("proposal must be tracked");
            let notarization = build_notarization(&verifier, &schemes, &proposal);
            let probes = state.issuance_window_probes.get();
            assert!(state.add_notarization(&notarization).0);

            // The anchor reaches every remaining in-term view and stops at the
            // next term start.
            for view in 66..=130 {
                assert!(
                    state.leader_index(View::new(view)).is_some(),
                    "view {view} must inherit the stable leader"
                );
            }
            assert!(state.leader_index(View::new(131)).is_none());

            // Frontier extension already knows the triggering direct anchor;
            // round scans would repeat work for every reached view.
            assert_eq!(state.issuance_window_probes.get(), probes);
        });
    }

    /// Regression: the frontier walk must start adjacent to the notarized
    /// view. Otherwise a far-future same-term round (created by an
    /// unbounded-future certificate) keeps the window the notarization just
    /// opened leaderless.
    #[test]
    fn optimistic_frontier_slides_despite_far_future_round() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                10,
                10,
                TermLength::new(NZU32!(20)),
                ViewDelta::new(2),
                4,
            );

            // A notarization for a far-future same-term view arrives first.
            let proposal_v10 = Proposal::new(
                Rnd::new(Epoch::new(10), View::new(10)),
                View::new(9),
                Sha256Digest::from([96u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal_v10);
            assert!(state.add_notarization(&notarization).0);

            // A notarization for view 1 must still open its own window.
            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(10), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([97u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal_v1);
            assert!(state.add_notarization(&notarization).0);

            for view in 2..=4u64 {
                assert!(
                    state.leader_index(View::new(view)).is_some(),
                    "view {view} must inherit the stable leader"
                );
            }
        });
    }

    #[test]
    fn indirect_notarization_still_requires_certification_for_finalize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                10,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );

            let parent = propose_and_notarize_view1(&mut state, 101);

            let descendant = Proposal::new(
                Rnd::new(Epoch::new(10), View::new(2)),
                View::new(1),
                Sha256Digest::from([102u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &descendant));
            assert!(state.verified(View::new(2)));

            let notarization = build_notarization(&verifier, &schemes, &descendant);
            let (added, equivocator) = state.add_notarization(&notarization);
            assert!(added);
            assert!(equivocator.is_none());
            assert_eq!(
                state.optimistic_ancestry_payload(View::new(1)).copied(),
                Some(Sha256Digest::from([101u8; 32]))
            );
            let round = state.views.get(&View::new(1)).expect("ancestor round");
            assert!(round.proposal().is_some());
            assert!(round.is_verified());

            // An indirect notarization is not enough for a finalize vote.
            assert!(state.construct_finalize(View::new(1)).is_none());

            // A direct notarization is still not enough: certification is the
            // remaining requirement.
            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);
            assert!(state.construct_finalize(View::new(1)).is_none());

            // Certification completes the requirement.
            state.certified(View::new(1), true);
            assert!(state.construct_finalize(View::new(1)).is_some());
        });
    }

    #[test]
    fn indirect_notarization_requires_verified_unequivocated_ancestors() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                11,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            propose_and_notarize_view1(&mut state, 111);

            let view2 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(2)),
                View::new(1),
                Sha256Digest::from([112u8; 32]),
            );
            state.create_round(View::new(2));
            assert!(state.record_proposed(view2));
            assert!(state.construct_notarize(View::new(2)).is_some());
            let conflicting_view2 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(2)),
                View::new(1),
                Sha256Digest::from([113u8; 32]),
            );
            assert!(!state.set_proposal(View::new(2), &conflicting_view2));

            let view3 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(3)),
                View::new(2),
                Sha256Digest::from([114u8; 32]),
            );
            assert!(state.set_proposal(View::new(3), &view3));
            assert!(state.verified(View::new(3)));
            let notarization = build_notarization(&verifier, &schemes, &view3);
            assert!(state.add_notarization(&notarization).0);

            assert!(state.optimistic_ancestry_payload(View::new(2)).is_none());
        });
    }

    #[test]
    fn optimistic_notarize_requires_parent_participation_within_term() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (_, mut state) = setup_state_with(
                &mut context,
                4,
                0,
                11,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            assert!(state.enter_view(View::new(2)));

            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(2)),
                View::new(1),
                Sha256Digest::from([118u8; 32]),
            );
            state.create_round(View::new(2));
            assert!(state.record_proposed(proposal_v2));
            assert!(state.construct_notarize(View::new(2)).is_none());

            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([119u8; 32]),
            );
            state.create_round(View::new(1));
            assert!(state.record_proposed(proposal_v1));
            assert!(state.construct_notarize(View::new(1)).is_some());
            assert!(state.construct_notarize(View::new(2)).is_some());
        });
    }

    /// Regression: a parent notarization certificate observed from the network
    /// (without our own notarize vote) must satisfy the optimistic parent gate.
    /// The actor constructs votes once per event, so the gate must pass at the
    /// child's verified event or the vote is permanently lost.
    #[test]
    fn optimistic_notarize_accepts_directly_notarized_parent() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                11,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Peers notarize view 1 without our participation.
            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([120u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes[1..], &proposal_v1);
            assert!(state.add_notarization(&notarization).0);

            // The optimistic child of the notarized view is immediately votable.
            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(2)),
                View::new(1),
                Sha256Digest::from([121u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal_v2));
            assert!(state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_some());
        });
    }

    /// A directly-notarized parent whose certification we rejected must not
    /// anchor an optimistic notarize vote (mirrors payload resolution).
    #[test]
    fn optimistic_notarize_blocks_on_parent_failed_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                11,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([122u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes[1..], &proposal_v1);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(1), false);

            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(2)),
                View::new(1),
                Sha256Digest::from([123u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal_v2));
            assert!(state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_none());
        });
    }

    /// A view whose only certificate is a finalization must anchor the
    /// issuance window, exactly as a notarized view does.
    #[test]
    fn finalization_anchors_optimistic_issuance_window() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                11,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );

            // View 1 is finalized without us ever seeing its notarization, so
            // it is the only possible anchor below the chain that follows.
            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([130u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal_v1);
            assert!(state.add_finalization(&finalization).0);
            assert!(!state.views.get(&View::new(1)).is_some_and(Round::notarized));

            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(2)),
                View::new(1),
                Sha256Digest::from([131u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal_v2));
            assert!(state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_some());

            // View 3 is inside the window only because view 1 anchors it
            // (`3 <= 1 + 1 + optimistic_views`); an anchor at genesis would
            // put it out of reach.
            let proposal_v3 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(3)),
                View::new(2),
                Sha256Digest::from([132u8; 32]),
            );
            assert!(state.set_proposal(View::new(3), &proposal_v3));
            assert!(state.verified(View::new(3)));
            assert!(
                state.construct_notarize(View::new(3)).is_some(),
                "finalized view 1 should anchor the issuance window"
            );
        });
    }

    /// Pruned rounds must not remain issuance anchors. A stale round below the
    /// activity floor would widen the issuance window past its bound.
    #[test]
    fn prune_drops_stale_optimistic_anchors() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                11,
                1,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            for (view, payload) in [(1u64, 140u8), (2, 141)] {
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(11), View::new(view)),
                    View::new(view - 1),
                    Sha256Digest::from([payload; 32]),
                );
                let notarization = build_notarization(&verifier, &schemes, &proposal);
                assert!(state.add_notarization(&notarization).0);
            }

            // View 4's window spans views 1..4, so the notarization at view 2
            // anchors it.
            assert!(state.in_issuance_window(View::new(4)));

            let proposal_v4 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(4)),
                View::new(3),
                Sha256Digest::from([142u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal_v4);
            assert!(state.add_finalization(&finalization).0);

            // Retention of 1 puts the activity floor at view 3.
            let removed = state.prune();
            assert_eq!(removed, vec![View::new(1), View::new(2)]);
            assert!(
                !state.in_issuance_window(View::new(4)),
                "pruned views must not anchor the issuance window"
            );
        });
    }

    /// An optimistic child may be notarized ahead of its parent's
    /// certification, but must not be finalized until the parent is explicitly
    /// certified.
    ///
    /// Marking the child certified while the parent is not cannot happen on the
    /// live path (`certification_parent_ready` gates it), so this drives
    /// [`State::certified`] directly to reproduce what journal replay restores.
    #[test]
    fn optimistic_finalize_blocks_on_uncertified_parent() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                11,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Peers notarize view 1; we never certify it.
            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([124u8; 32]),
            );
            let notarization_v1 = build_notarization(&verifier, &schemes[1..], &proposal_v1);
            assert!(state.add_notarization(&notarization_v1).0);

            // The optimistic child is votable and reaches a notarization.
            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(11), View::new(2)),
                View::new(1),
                Sha256Digest::from([125u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal_v2));
            assert!(state.verified(View::new(2)));
            assert!(state.construct_notarize(View::new(2)).is_some());
            let notarization_v2 = build_notarization(&verifier, &schemes, &proposal_v2);
            assert!(state.add_notarization(&notarization_v2).0);

            // A certified child alone does not authorize a finalize vote.
            state.certified(View::new(2), true);
            assert!(
                state.construct_finalize(View::new(2)).is_none(),
                "finalize must wait for the parent's explicit certification"
            );

            // Certifying the parent releases the gate.
            state.certified(View::new(1), true);
            assert!(state.construct_finalize(View::new(2)).is_some());
        });
    }

    #[test]
    fn failed_certification_still_nullifies_current_view() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                13,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );

            let proposal = Proposal::new(
                Rnd::new(Epoch::new(13), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([115u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal);

            assert!(state.add_notarization(&notarization).0);
            assert_eq!(state.current_view(), View::new(1));

            state.certified(View::new(1), false);

            let (is_retry, nullify) = state
                .construct_nullify(View::new(1), TimeoutReason::FailedCertification)
                .expect("failed certification should still nullify the current view");
            assert!(!is_retry);
            assert_eq!(nullify.view(), View::new(1));
            let (is_retry, nullify) = state
                .construct_nullify(View::new(1), TimeoutReason::Retry)
                .expect("failed certification nullify should allow retry");
            assert!(is_retry);
            assert_eq!(nullify.view(), View::new(1));
        });
    }

    #[test]
    fn nullification_sets_entry_certificate() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 20, 5, 4);

            let view = View::new(1);
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), view));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(6));
            assert_eq!(
                state.get_best_certificate(),
                Some((view, CertificateKind::Nullification))
            );
        });
    }

    #[test]
    fn entry_certificate_prioritizes_finalization_then_nullification_then_notarization() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 20, 1, 4);

            let view = View::new(1);
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), view),
                GENESIS_VIEW,
                Sha256Digest::from([17u8; 32]),
            );

            let notarization = build_notarization(&verifier, &schemes, &proposal);
            state.add_notarization(&notarization);
            state.certified(view, true);
            assert_eq!(
                state.get_best_certificate(),
                Some((view, CertificateKind::Notarization))
            );

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), view));
            assert!(state.add_nullification(&nullification));
            assert_eq!(
                state.get_best_certificate(),
                Some((view, CertificateKind::Nullification))
            );

            let finalization = build_finalization(&verifier, &schemes, &proposal);
            let _ = state.add_finalization(&finalization);
            assert_eq!(
                state.get_best_certificate(),
                Some((view, CertificateKind::Finalization))
            );
        });
    }

    #[test]
    fn parent_payload_returns_genesis_payload() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 5, 1, 4);

            // Add nullification certificate for view 1
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), View::new(1)));
            state.add_nullification(&nullification);

            // Get genesis payload
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(2)),
                GENESIS_VIEW,
                Sha256Digest::from([8u8; 32]),
            );
            let genesis = Sha256Digest::from([0u8; 32]);
            assert_eq!(state.parent_payload(&proposal), Ok(genesis));
        });
    }

    #[test]
    fn parent_payload_rejects_parent_before_finalized() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 5, 1, 4);

            // Add finalization
            let proposal_a = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(3)),
                GENESIS_VIEW,
                Sha256Digest::from([1u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal_a);
            state.add_finalization(&finalization);

            // Attempt to verify before finalized
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(4)),
                View::new(2),
                Sha256Digest::from([6u8; 32]),
            );
            assert_eq!(
                state.parent_payload(&proposal),
                Err(ParentPayloadError::ParentBeforeFinalized {
                    proposal_view: View::new(4),
                    parent_view: View::new(2),
                    last_finalized: View::new(3),
                })
            );
        });
    }

    #[test]
    fn parent_payload_rejects_intra_term_view_skip() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 20, 5, 4);

            // Certify view 1 so it can serve as a valid parent.
            let parent_view = View::new(1);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                Sha256Digest::from([1u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            state.add_notarization(&notarization);
            state.certified(parent_view, true);

            // Propose at view 3 with parent view 1. Both are within the same term
            // (term_length=5, term 1 = views 1-5), so view 3 is intra-term yet
            // skips view 2.
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(3)),
                parent_view,
                Sha256Digest::from([2u8; 32]),
            );
            assert_eq!(
                state.parent_payload(&proposal),
                Err(ParentPayloadError::IntraTermProposalSkipsViews {
                    proposal_view: View::new(3),
                    parent_view,
                })
            );
        });
    }

    #[test]
    fn try_verify_fast_paths_intra_term_view_skip() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let epoch = Epoch::new(1);
            let mut state = State::new(
                context.child("state"),
                Config {
                    scheme: verifier.clone(),
                    elector: round_robin_with_term(
                        &verifier,
                        TermLength::new(NZU32!(5)),
                        NZDuration!(Duration::from_secs(4)),
                        ViewDelta::new(2),
                    ),
                    epoch,
                    view_retention: ViewDelta::new(20),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout: Duration::from_secs(10),
                    timeout_retry: Duration::from_secs(30),
                    skip_budget: verifier.participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            // Notarize view 2 so the leader is set for view 3.
            let notarization_proposal = Proposal::new(
                Rnd::new(epoch, View::new(2)),
                GENESIS_VIEW,
                Sha256Digest::from([1u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &notarization_proposal);
            state.add_notarization(&notarization);
            assert!(state.leader_index(View::new(3)).is_some());

            // Inject a proposal at view 3 whose parent is view 1. Both are
            // in the same term (views 1-5), so this is an intra-term skip.
            let proposal = Proposal::new(
                Rnd::new(epoch, View::new(3)),
                View::new(1),
                Sha256Digest::from([2u8; 32]),
            );
            assert!(state.set_proposal(View::new(3), &proposal));

            let initial_deadline = state.next_timeout();
            assert!(initial_deadline.0 > context.current());

            // Permanent ancestry error in a non-current view should not emit
            // a nullify vote for that non-current view.
            assert!(matches!(state.try_verify(), Verify::Wait));
            assert!(
                state
                    .construct_nullify(View::new(3), TimeoutReason::LeaderTimeout)
                    .is_none()
            );
            assert_eq!(state.next_timeout(), initial_deadline);
        });
    }

    #[test]
    fn try_verify_fast_paths_parent_before_finalized() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let epoch = Epoch::new(1);
            let mut state = State::new(
                context.child("state"),
                Config {
                    scheme: verifier.clone(),
                    elector: round_robin(&verifier),
                    epoch,
                    view_retention: ViewDelta::new(5),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout: Duration::from_secs(10),
                    timeout_retry: Duration::from_secs(30),
                    skip_budget: verifier.participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            // Finalize view 3 so view 4 is current and any parent below 3 is permanently invalid.
            let finalized_view = View::new(3);
            let finalized_proposal = Proposal::new(
                Rnd::new(epoch, finalized_view),
                GENESIS_VIEW,
                Sha256Digest::from([1u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &finalized_proposal);
            state.add_finalization(&finalization);

            // Inject a proposal whose parent is below the finalized floor.
            let view = state.current_view();
            assert_eq!(view, View::new(4));
            let proposal = Proposal::new(
                Rnd::new(epoch, view),
                View::new(2),
                Sha256Digest::from([6u8; 32]),
            );
            assert!(state.set_proposal(view, &proposal));

            let initial_deadline = state.next_timeout();
            assert!(initial_deadline.0 > context.current());

            // Permanent ancestry errors should immediately expire the timeout.
            assert!(!matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.next_timeout().0 <= context.current());
        });
    }

    #[test]
    fn try_verify_waits_for_missing_parent_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture { verifier, .. } = ed25519::fixture(&mut context, &namespace, 4);
            let epoch = Epoch::new(1);
            let mut state = State::new(
                context.child("state"),
                Config {
                    scheme: verifier.clone(),
                    elector: round_robin(&verifier),
                    epoch,
                    view_retention: ViewDelta::new(5),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout: Duration::from_secs(10),
                    timeout_retry: Duration::from_secs(30),
                    skip_budget: verifier.participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            // Move into view 2 without certifying view 1 so the parent could still arrive later.
            assert!(state.enter_view(View::new(2)));

            // Inject a proposal whose parent is missing certification but is not permanently invalid.
            let proposal = Proposal::new(
                Rnd::new(epoch, View::new(2)),
                View::new(1),
                Sha256Digest::from([7u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal));

            let initial_deadline = state.next_timeout();
            assert!(initial_deadline.0 > context.current());

            // Missing parent certification should wait instead of forcing an immediate timeout.
            assert!(!matches!(state.try_verify(), Verify::Ready(..)));
            assert_eq!(state.next_timeout(), initial_deadline);
        });
    }

    /// Replaying a local notarize vote for a leader-owned proposal should
    /// restore the proposal as verified and suppress duplicate vote construction.
    #[test]
    fn replayed_local_notarize_restores_verified_leader_proposal() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            let epoch = Epoch::new(2);
            let view = View::new(2);
            let proposal = Proposal::new(
                Rnd::new(epoch, view),
                View::new(1),
                Sha256Digest::from([42u8; 32]),
            );
            let local_vote = Notarize::sign(&schemes[0], proposal.clone()).expect("notarize");

            let mut state = State::new(
                context,
                Config {
                    scheme: schemes[0].clone(),
                    elector: round_robin(&schemes[0]),
                    epoch,
                    view_retention: ViewDelta::new(5),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: schemes[0].participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            // Replay is ordered by view, so the parent's certificate and certification are
            // restored before the vote, leaving the vote on explicitly certified ancestry.
            let parent = Proposal::new(
                Rnd::new(epoch, View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([41u8; 32]),
            );
            let parent_notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&parent_notarization).0);
            state.certified(View::new(1), true);
            let _ = state.certify_candidates();
            assert_eq!(state.leader_index(view), Some(Participant::new(0)));

            // Replay our own notarize vote.
            state.replay(&Vote::Notarize(local_vote));

            // Proposal should be restored in the round.
            let round = state.views.get(&view).expect("replayed round must exist");
            assert_eq!(round.proposal(), Some(&proposal));

            // No duplicate notarize vote should be constructed.
            assert!(
                state.construct_notarize(view).is_none(),
                "replay should restore that we already emitted the local notarize vote"
            );

            // No verification request should be emitted (leader-owned).
            assert!(!matches!(state.try_verify(), Verify::Ready(..)));

            let notarization = build_notarization(&verifier, &schemes, &proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);

            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), view);
        });
    }

    #[test]
    fn replayed_local_notarize_restores_optimistic_child_verification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let epoch = Epoch::new(12);
            let elector = round_robin_with_term(
                &verifier,
                TermLength::new(NZU32!(5)),
                NZDuration!(Duration::from_secs(4)),
                ViewDelta::new(2),
            );
            // Use a non-leader so its local vote is the event that opens the
            // optimistic child.
            let leader_idx = usize::from(elector.elect(Rnd::new(epoch, View::new(1)), ()));
            let local_idx = (leader_idx + 1) % schemes.len();

            let config = |scheme: ed25519::Scheme<PublicKey>, elector| {
                let skip_budget = scheme.participants().len() as u64;
                Config {
                    scheme,
                    elector,
                    epoch,
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget,
                }
            };

            // Follow the live path through a local view-1 notarize vote and an
            // optimistic verification request for view 2.
            let mut live = State::new(
                context.child("live"),
                config(schemes[local_idx].clone(), elector.clone()),
            );
            live.set_genesis(test_genesis());

            let parent = Proposal::new(
                Rnd::new(epoch, View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([123u8; 32]),
            );
            assert!(live.set_proposal(View::new(1), &parent));
            assert!(matches!(live.try_verify(), Verify::Ready(..)));
            assert!(live.verified(View::new(1)));
            let local_vote = live
                .construct_notarize(View::new(1))
                .expect("local notarize vote");

            let child = Proposal::new(
                Rnd::new(epoch, View::new(2)),
                View::new(1),
                Sha256Digest::from([124u8; 32]),
            );
            assert!(live.set_proposal(View::new(2), &child));
            assert!(matches!(live.try_verify(), Verify::Ready(..)));

            // Rebuild from the durable vote and redeliver the child proposal,
            // matching the inputs available after restart.
            let mut restarted = State::new(
                context.child("restarted"),
                config(schemes[local_idx].clone(), elector),
            );
            restarted.set_genesis(test_genesis());
            restarted.replay(&Vote::Notarize(local_vote));
            assert!(restarted.set_proposal(View::new(2), &child));

            // Replay must restore the ancestry gate that admitted the child on
            // the live path.
            assert!(
                matches!(restarted.try_verify(), Verify::Ready(..)),
                "replayed local notarize should preserve optimistic child verification"
            );
        });
    }

    #[test]
    fn certify_external_candidates_for_leader_controlled_views() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            let epoch = Epoch::new(2);
            let view = View::new(2);
            let proposal = Proposal::new(
                Rnd::new(epoch, view),
                View::new(1),
                Sha256Digest::from([43u8; 32]),
            );

            let mut state = State::new(
                context,
                Config {
                    scheme: schemes[0].clone(),
                    elector: round_robin(&schemes[0]),
                    epoch,
                    view_retention: ViewDelta::new(5),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: schemes[0].participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());
            assert!(state.enter_view(view));
            state.set_leader(view, None);
            assert_eq!(state.leader_index(view), Some(Participant::new(0)));

            let notarization = build_notarization(&verifier, &schemes, &proposal);
            let (added, equivocator) = state.add_notarization(&notarization);
            assert!(added);
            assert!(equivocator.is_none());

            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0], proposal);
        });
    }

    /// Replay must preserve a conflict between the local vote and the notarized proposal.
    #[rstest]
    // A matching vote leaves the certified proposal eligible for finalization.
    #[case::matching_vote(false)]
    // Certification cannot clear evidence of leader equivocation.
    #[case::conflicting_vote(true)]
    fn replay_restores_conflict_state(#[case] conflicts: bool) {
        deterministic::Runner::default().start(move |mut context| async move {
            // The other three validators can notarize without our vote.
            let (fixture, mut state) = setup_state_with(
                &mut context,
                4,
                0,
                1,
                5,
                TermLength::ONE,
                ViewDelta::new(0),
                4,
            );
            let view = state.current_view();
            let round = Rnd::new(Epoch::new(1), view);
            let proposal = Proposal::new(round, GENESIS_VIEW, Sha256Digest::from([22u8; 32]));
            let proof = build_notarization(&fixture.verifier, &fixture.schemes[1..], &proposal);

            // Replay the local vote before certifying the notarized proposal.
            let local = if conflicts {
                Proposal::new(round, GENESIS_VIEW, Sha256Digest::from([21u8; 32]))
            } else {
                proposal.clone()
            };
            let vote = Notarize::sign(&fixture.schemes[0], local).unwrap();
            state.replay(&Vote::Notarize(vote));
            assert!(state.add_notarization(&proof).0);
            state.certified(view, true);

            // Check which proposal, if any, the voter signs.
            let finalized = state.construct_finalize(view).map(|vote| vote.proposal);
            assert_eq!(finalized, (!conflicts).then_some(proposal));
        });
    }

    /// Reproduces the restart equivocation trace at the state level: our
    /// replayed vote conflicts with the leader's re-forwarded proposal, then
    /// the network's finalization for the conflicting proposal arrives. The
    /// finalized proposal must drive parent lookups for the next view.
    #[test]
    fn restart_equivocation_parent_payload_tracks_finalized_proposal() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes,
                participants,
                verifier,
                ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let epoch = Epoch::new(1);
            let mut state = State::new(
                context.child("state"),
                Config {
                    scheme: schemes[1].clone(),
                    elector: round_robin(&verifier),
                    epoch,
                    view_retention: ViewDelta::new(5),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: schemes[1].participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            // The initial view is led by the equivocating leader (participant 2).
            let view = View::new(1);
            assert_eq!(state.current_view(), view);
            assert_eq!(state.leader_index(view), Some(Participant::new(2)));

            // Restart: replay our journaled notarize for the leader's first proposal.
            let proposal_x = Proposal::new(
                Rnd::new(epoch, view),
                GENESIS_VIEW,
                Sha256Digest::from([1u8; 32]),
            );
            let local_vote = Notarize::sign(&schemes[1], proposal_x).unwrap();
            state.replay(&Vote::Notarize(local_vote));

            // The rebuilt batcher re-forwards the leader's notarize, now
            // carrying the conflicting proposal.
            let proposal_y = Proposal::new(
                Rnd::new(epoch, view),
                GENESIS_VIEW,
                Sha256Digest::from([2u8; 32]),
            );
            assert!(!state.set_proposal(view, &proposal_y));

            // The rest of the network (the leader and the other two honest
            // participants) finalized the conflicting proposal.
            let others = [schemes[0].clone(), schemes[2].clone(), schemes[3].clone()];
            let finalization = build_finalization(&verifier, &others, &proposal_y);
            let (added, equivocator) = state.add_finalization(&finalization);
            assert!(added);
            assert_eq!(equivocator.unwrap(), participants[2]);

            // Verification of the next view's proposal must be offered the
            // finalized payload as the parent.
            let next = state.current_view();
            assert_eq!(next, View::new(2));
            let child = Proposal::new(Rnd::new(epoch, next), view, Sha256Digest::from([3u8; 32]));
            assert!(state.set_proposal(next, &child));
            let Verify::Ready(context, proposal) = state.try_verify() else {
                panic!("verification context missing");
            };
            assert_eq!(proposal, child);
            assert_eq!(context.parent, (view, proposal_y.payload));
        });
    }

    #[test]
    fn replay_restores_indirect_notarization_state() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let local_scheme = schemes[1].clone();
            let ancestor = Proposal::new(
                Rnd::new(Epoch::new(12), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([121u8; 32]),
            );
            let descendant = Proposal::new(
                Rnd::new(Epoch::new(12), View::new(2)),
                View::new(1),
                Sha256Digest::from([122u8; 32]),
            );

            let mut state = State::new(
                context.child("initial"),
                Config {
                    scheme: local_scheme.clone(),
                    elector: round_robin_with_term(
                        &local_scheme,
                        TermLength::new(NZU32!(5)),
                        NZDuration!(Duration::from_secs(4)),
                        ViewDelta::new(2),
                    ),
                    epoch: Epoch::new(12),
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: local_scheme.participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());
            state.create_round(View::new(1));
            assert!(state.record_proposed(ancestor));
            let local_vote = state
                .construct_notarize(View::new(1))
                .expect("local notarize vote");
            assert!(state.set_proposal(View::new(2), &descendant));
            assert!(state.verified(View::new(2)));
            let notarization = build_notarization(&verifier, &schemes, &descendant);
            assert!(state.add_notarization(&notarization).0);
            assert_eq!(
                state.optimistic_ancestry_payload(View::new(1)).copied(),
                Some(Sha256Digest::from([121u8; 32]))
            );

            let mut restarted = State::new(
                context.child("restarted"),
                Config {
                    scheme: local_scheme.clone(),
                    elector: round_robin_with_term(
                        &local_scheme,
                        TermLength::new(NZU32!(5)),
                        NZDuration!(Duration::from_secs(4)),
                        ViewDelta::new(2),
                    ),
                    epoch: Epoch::new(12),
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: local_scheme.participants().len() as u64,
                },
            );
            restarted.set_genesis(test_genesis());
            assert!(restarted.set_proposal(View::new(2), &descendant));
            assert!(restarted.verified(View::new(2)));
            restarted.add_notarization(&notarization);

            // The descendant certificate alone does not restore the ancestor:
            // optimistic ancestry needs our own replayed notarize vote.
            assert!(
                restarted
                    .optimistic_ancestry_payload(View::new(1))
                    .is_none()
            );

            restarted.replay(&Vote::Notarize(local_vote));
            assert_eq!(
                restarted.optimistic_ancestry_payload(View::new(1)).copied(),
                Some(Sha256Digest::from([121u8; 32]))
            );
        });
    }

    #[test]
    fn trigger_timeout_latches_optimistic_future_view() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_state_with(
                &mut context,
                4,
                0,
                14,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(1),
                4,
            );
            let Fixture {
                schemes, verifier, ..
            } = fixture;

            let parent = propose_and_notarize_view1(&mut state, 116);

            let future = Proposal::new(
                Rnd::new(Epoch::new(14), View::new(2)),
                View::new(1),
                Sha256Digest::from([117u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &future));
            assert_eq!(state.current_view(), View::new(1));

            // A verification failure for the optimistic future view latches on
            // its round without disturbing the current view's schedule or
            // nullifying the future view early.
            let initial_deadline = state.next_timeout();
            let latched_at = context.current();
            state.trigger_timeout(View::new(2), TimeoutReason::InvalidProposal);
            assert!(
                state
                    .construct_nullify(View::new(2), TimeoutReason::InvalidProposal)
                    .is_none()
            );
            assert_eq!(state.next_timeout(), initial_deadline);

            // Once the view becomes current, the latch fires immediately: the
            // buffered invalid proposal suppresses the leader timeout and its
            // verification request was consumed, so without the latch the view
            // would stall until certification timeout.
            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(1), true);
            assert_eq!(state.current_view(), View::new(2));
            assert_eq!(
                state.next_timeout(),
                (latched_at, TimeoutReason::InvalidProposal)
            );
            assert!(
                state
                    .construct_nullify(View::new(2), TimeoutReason::InvalidProposal)
                    .is_some()
            );
        });
    }

    /// A structurally invalid proposal for an optimistic future view must
    /// latch when we first look at it, not when the view becomes current.
    ///
    /// The buffered proposal suppresses the leader timeout and the round's
    /// verification request is consumed either way, so deferring the latch
    /// would stall the view until certification timeout.
    #[test]
    fn try_verify_latches_invalid_optimistic_future_proposal() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                15,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // The leader's view 1 proposal stamps the stable leader on view 2,
            // making it an optimistic future view we will look at.
            let parent = Proposal::new(
                Rnd::new(Epoch::new(15), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([150u8; 32]),
            );
            assert!(state.set_proposal(View::new(1), &parent));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));

            // View 2 skips view 1, which no future certificate can repair.
            let invalid = Proposal::new(
                Rnd::new(Epoch::new(15), View::new(2)),
                GENESIS_VIEW,
                Sha256Digest::from([151u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &invalid));
            assert_eq!(state.current_view(), View::new(1));

            let initial_deadline = state.next_timeout();
            let latched_at = context.current();
            assert!(matches!(state.try_verify(), Verify::Wait));

            // Latching a future view leaves the current view's schedule alone.
            assert_eq!(state.next_timeout(), initial_deadline);

            // Entering view 2 finds the latch already armed.
            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(1), true);
            assert_eq!(state.current_view(), View::new(2));
            assert_eq!(
                state.next_timeout(),
                (latched_at, TimeoutReason::InvalidProposal)
            );
        });
    }

    #[test]
    fn certification_lifecycle() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: verifier.clone(),
                elector: round_robin(&verifier),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: verifier.participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            // Helper to create notarization for a view
            let make_notarization = |view: View| {
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(1), view),
                    GENESIS_VIEW,
                    Sha256Digest::from([view.get() as u8; 32]),
                );
                build_notarization(&verifier, &schemes, &proposal)
            };

            // Helper to create finalization for a view
            let make_finalization = |view: View| {
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(1), view),
                    GENESIS_VIEW,
                    Sha256Digest::from([view.get() as u8; 32]),
                );
                build_finalization(&verifier, &schemes, &proposal)
            };

            let mut pool = AbortablePool::<()>::default();

            // Add notarizations for views 3-8
            for i in 3..=8u64 {
                state.add_notarization(&make_notarization(View::new(i)));
            }

            // All 6 views should be candidates
            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 6);

            // Set certify handles for views 3, 4, 5, 7 (NOT 6 or 8)
            for i in [3u64, 4, 5, 7] {
                let handle = pool.push(futures::future::pending());
                state.set_certify_handle(View::new(i), handle);
            }

            // Candidates empty (consumed by certify_candidates, handles block re-fetching)
            assert!(state.certify_candidates().0.is_empty());

            // Complete certification for view 7 (success)
            state.certified(View::new(7), true);

            // View 7 should not be aborted (it was certified successfully)
            assert!(!state.is_certify_aborted(View::new(7)));

            // Finalizing view 5 aborts the handles for views 3, 4, and 5.
            state.add_finalization(&make_finalization(View::new(5)));

            // Verify views 3, 4, 5 had their certification aborted
            assert!(state.is_certify_aborted(View::new(3)));
            assert!(state.is_certify_aborted(View::new(4)));
            assert!(state.is_certify_aborted(View::new(5)));

            // View 7 still not aborted (was certified, and 7 > 5)
            assert!(!state.is_certify_aborted(View::new(7)));

            // Views 6, 8 never had handles set, so they're not aborted (still Ready)
            assert!(!state.is_certify_aborted(View::new(6)));
            assert!(!state.is_certify_aborted(View::new(8)));

            // Candidates empty: 3-5 finalized, 6/8 consumed, 7 certified
            assert!(state.certify_candidates().0.is_empty());

            // Add view 9, should be returned as candidate
            state.add_notarization(&make_notarization(View::new(9)));
            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), View::new(9));

            // Set handle for view 9, add view 10
            let handle9 = pool.push(futures::future::pending());
            state.set_certify_handle(View::new(9), handle9);
            state.add_notarization(&make_notarization(View::new(10)));

            // View 10 returned (view 9 has handle)
            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), View::new(10));

            // Finalizing view 9 aborts its handle.
            state.add_finalization(&make_finalization(View::new(9)));
            assert!(state.is_certify_aborted(View::new(9)));

            // Add view 11, should be returned
            state.add_notarization(&make_notarization(View::new(11)));
            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), View::new(11));
        });
    }

    #[test]
    fn certify_candidates_skips_views_at_or_below_last_finalized() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            let make_notarization = |view: View| {
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(1), view),
                    GENESIS_VIEW,
                    Sha256Digest::from([view.get() as u8; 32]),
                );
                build_notarization(&verifier, &schemes, &proposal)
            };

            let make_finalization = |view: View| {
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(1), view),
                    GENESIS_VIEW,
                    Sha256Digest::from([view.get() as u8; 32]),
                );
                build_finalization(&verifier, &schemes, &proposal)
            };

            let stale_view = View::new(2);
            let live_view = View::new(3);

            state.add_notarization(&make_notarization(stale_view));
            state.add_notarization(&make_notarization(live_view));
            state.add_finalization(&make_finalization(stale_view));

            // Reinsert a stale candidate to exercise the defensive finalized-view guard.
            state.certification_candidates.insert(stale_view);
            assert_eq!(state.last_finalized(), stale_view);

            // The finalized round still reports a pending certification, so only
            // the finalized-view filter excludes it.
            assert!(
                state
                    .views
                    .get(&stale_view)
                    .expect("stale round must exist")
                    .pending_certification()
                    .is_some()
            );

            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), live_view);
        });
    }

    #[test]
    fn nullification_keeps_notarization_as_certification_candidate() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 10, 1, 4);

            let view = View::new(2);
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), view),
                GENESIS_VIEW,
                Sha256Digest::from([42u8; 32]),
            );

            let notarization = build_notarization(&verifier, &schemes, &proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), view));
            assert!(state.add_nullification(&nullification));

            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), view);
        });
    }

    #[test]
    fn nullification_does_not_abort_inflight_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 1, 10, 1, 4);

            let view = View::new(2);
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), view),
                GENESIS_VIEW,
                Sha256Digest::from([24u8; 32]),
            );

            let notarization = build_notarization(&verifier, &schemes, &proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);

            let candidates = state.certify_candidates().0;
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].round.view(), view);

            let mut pool = AbortablePool::<()>::default();
            let handle = pool.push(futures::future::pending());
            state.set_certify_handle(view, handle);

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), view));
            assert!(state.add_nullification(&nullification));
            assert!(!state.is_certify_aborted(view));

            // Late certification completion is still accepted until the view is finalized.
            state.certified(view, true);
            assert!(state.explicit_ancestry_payload(view).is_some());
        });
    }

    #[test]
    fn conflicting_parent_headers_share_payload_but_certify_notarized_proposal() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            // The state signs its own view-3 nullify below, so it needs a
            // signing scheme rather than setup_state's verifier.
            let mut state = State::new(
                context,
                Config {
                    scheme: schemes[1].clone(),
                    elector: round_robin(&verifier),
                    epoch: Epoch::new(1),
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: schemes[1].participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            // Certify view 1 so it remains an eligible parent.
            let certified_view = View::new(1);
            let certified_payload = Sha256Digest::from([31u8; 32]);
            let certified_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), certified_view),
                GENESIS_VIEW,
                certified_payload,
            );
            let certified_notarization =
                build_notarization(&verifier, &schemes, &certified_proposal);
            assert!(state.add_notarization(&certified_notarization).0);
            state.certified(certified_view, true);

            // Start certification for view 2, then nullify it before completion.
            let nullified_view = View::new(2);
            let nullified_payload = Sha256Digest::from([32u8; 32]);
            let nullified_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), nullified_view),
                certified_view,
                nullified_payload,
            );
            let nullified_notarization =
                build_notarization(&verifier, &schemes, &nullified_proposal);
            assert!(state.add_notarization(&nullified_notarization).0);
            assert_eq!(state.certify_candidates().0, vec![nullified_proposal]);
            let mut pool = AbortablePool::<()>::default();
            let handle = pool.push(futures::future::pending());
            state.set_certify_handle(nullified_view, handle);
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), nullified_view));
            assert!(state.add_nullification(&nullification));

            // The view-3 leader signs a header that reuses the honest block's
            // payload but declares the older certified parent.
            let view = View::new(3);
            assert_eq!(state.current_view(), view);
            assert_eq!(state.leader_index(view), Some(Participant::new(0)));
            let payload = Sha256Digest::from([33u8; 32]);
            let bad_proposal =
                Proposal::new(Rnd::new(Epoch::new(1), view), certified_view, payload);
            let good_proposal =
                Proposal::new(Rnd::new(Epoch::new(1), view), nullified_view, payload);
            assert_ne!(bad_proposal, good_proposal);
            assert_eq!(bad_proposal.payload, good_proposal.payload);
            assert!(Notarize::sign(&schemes[0], bad_proposal.clone()).is_some());

            assert!(state.set_proposal(view, &bad_proposal));
            let Verify::Ready(verify_context, verify_proposal) = state.try_verify() else {
                panic!("bad header should reach verification");
            };
            assert_eq!(verify_proposal, bad_proposal);
            assert_eq!(verify_context.parent, (certified_view, certified_payload));

            // The rejected header times out the view, so this validator
            // nullifies view 3 before the honest notarization arrives.
            state.trigger_timeout(view, TimeoutReason::InvalidProposal);
            let (retry, _) = state
                .construct_nullify(view, TimeoutReason::InvalidProposal)
                .expect("nullify");
            assert!(!retry);

            // The Byzantine leader and the other two honest validators form a
            // notarization for the header naming view 2, without this
            // validator's vote. A local nullify must not suppress the
            // certification dispatch.
            let good_votes: Vec<_> = [0usize, 2, 3]
                .into_iter()
                .map(|index| {
                    Notarize::sign(&schemes[index], good_proposal.clone()).expect("notarize")
                })
                .collect();
            let good_notarization = Notarization::from_notarizes(
                &verifier,
                non_empty![@good_votes.iter()],
                &Sequential,
            )
            .expect("notarization");
            let (added, equivocator) = state.add_notarization(&good_notarization);
            assert!(added);
            assert!(equivocator.is_some());
            assert_eq!(state.certify_candidates().0, vec![good_proposal]);
        });
    }

    #[test]
    fn nullification_then_late_certification_allows_child_to_build_on_parent() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            let local_scheme = schemes[0].clone();
            let cfg = Config {
                scheme: local_scheme.clone(),
                elector: round_robin(&local_scheme),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: local_scheme.participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            let parent_view = View::new(2);
            let child_view = parent_view.next();
            let payload = Sha256Digest::from([91u8; 32]);
            let proposal =
                Proposal::new(Rnd::new(Epoch::new(1), parent_view), GENESIS_VIEW, payload);

            let notarization = build_notarization(&verifier, &schemes, &proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), parent_view));
            assert!(state.add_nullification(&nullification));

            // With RoundRobin and 4 participants, epoch=1 implies view=3 leader is index 0 (our signer).
            assert_eq!(state.leader_index(child_view), Some(Participant::new(0)));

            // Before late certification arrives, we cannot build a child because parent ancestry
            // is still incomplete for this node.
            assert!(state.try_propose().is_none());

            // Late certification after nullification is still recorded.
            state.certified(parent_view, true);

            // Child proposal selection should build on the now-certified parent view.
            let propose_context = state
                .try_propose()
                .expect("child view should be able to build on certified parent")
                .into_context();
            assert_eq!(propose_context.round.view(), child_view);
            assert_eq!(propose_context.parent, (parent_view, payload));
        });
    }

    #[test]
    fn nullification_then_late_certification_unblocks_follower_verify() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            // With RoundRobin (epoch=1), child view=3 has leader index 0, so signer index 1 is a follower.
            let local_scheme = schemes[1].clone();
            let cfg = Config {
                scheme: local_scheme.clone(),
                elector: round_robin(&local_scheme),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: local_scheme.participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            let parent_view = View::new(2);
            let child_view = parent_view.next();
            let parent_payload = Sha256Digest::from([77u8; 32]);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                parent_payload,
            );

            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), parent_view));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), child_view);
            assert_eq!(state.leader_index(child_view), Some(Participant::new(0)));

            // Proposal at child view depends on the parent view.
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                parent_view,
                Sha256Digest::from([78u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));

            // Before late certification of parent, follower cannot verify this child proposal.
            assert!(!matches!(state.try_verify(), Verify::Ready(..)));

            // Late certification after nullification should unblock parent check for verification.
            state.certified(parent_view, true);
            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("verify context should exist");
            };
            assert_eq!(ctx.round.view(), child_view);
            assert_eq!(ctx.parent, (parent_view, parent_payload));
            assert_eq!(proposal, child_proposal);
        });
    }

    #[test]
    fn try_propose_requires_immediate_parent_within_term() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            let mut state = State::new(
                context,
                Config {
                    scheme: schemes[2].clone(),
                    elector: round_robin_with_term(
                        &schemes[2],
                        TermLength::new(NZU32!(5)),
                        NZDuration!(Duration::from_secs(4)),
                        ViewDelta::new(0),
                    ),
                    epoch: Epoch::new(1),
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: schemes[2].participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            let parent_view = View::new(1);
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                Sha256Digest::from([93u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);
            state.certified(parent_view, true);

            // Exercise the parent rule inside the term, before the term jump.
            state.nullification_views.insert(View::new(2));

            assert!(state.enter_view(View::new(3)));
            state.set_leader(View::new(3), None);
            assert_eq!(state.leader_index(View::new(3)), Some(Participant::new(2)));
            assert!(state.try_propose().is_none());
        });
    }

    #[test]
    fn try_propose_allows_cross_term_parent_at_term_start() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            let mut state = State::new(
                context,
                Config {
                    scheme: schemes[3].clone(),
                    elector: round_robin_with_term(
                        &schemes[3],
                        TermLength::new(NZU32!(5)),
                        NZDuration!(Duration::from_secs(4)),
                        ViewDelta::new(0),
                    ),
                    epoch: Epoch::new(1),
                    view_retention: ViewDelta::new(20),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: schemes[3].participants().len() as u64,
                },
            );
            state.set_genesis(test_genesis());

            let parent_view = View::new(3);
            let parent_payload = Sha256Digest::from([94u8; 32]);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                parent_payload,
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);
            state.certified(parent_view, true);

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), View::new(4)));
            assert!(state.add_nullification(&nullification));

            assert_eq!(state.current_view(), View::new(6));
            state.set_leader(View::new(6), None);
            assert_eq!(state.leader_index(View::new(6)), Some(Participant::new(3)));

            let proposal = state
                .try_propose()
                .expect("term-start proposal should use prior-term certified parent")
                .into_context();
            assert_eq!(proposal.round.view(), View::new(6));
            assert_eq!(proposal.parent, (parent_view, parent_payload));
        });
    }

    /// Certifies view 4 and verifies and votes for the term-1 leader's view-5
    /// proposal, leaving the state at the outgoing term's final view.
    ///
    /// Expects a 4-validator state with term length 5 in epoch 9. Returns the
    /// view-4 and view-5 proposals.
    fn prepare_term_boundary(
        state: &mut TestState,
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
    ) -> (Proposal<Sha256Digest>, Proposal<Sha256Digest>) {
        let certified = certify_view_4(state, verifier, schemes);
        assert_eq!(state.current_view(), View::new(5));

        let tip = fetch_proposal(5, 4, 65);
        assert!(state.set_proposal(View::new(5), &tip));
        assert!(matches!(state.try_verify(), Verify::Ready(..)));
        assert!(state.verified(View::new(5)));
        assert_eq!(state.leader_index(View::new(6)), None);
        assert!(state.construct_notarize(View::new(5)).is_some());
        (certified, tip)
    }

    /// Certifies view 4, the anchor before the outgoing term's final view, and
    /// returns its proposal.
    ///
    /// Drains the view-4 candidate: views 1-3 are untracked, so processing it
    /// later would request a parent fetch.
    fn certify_view_4(
        state: &mut TestState,
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
    ) -> Proposal<Sha256Digest> {
        let certified = fetch_proposal(4, 3, 64);
        let notarization = build_notarization(verifier, schemes, &certified);
        assert!(state.add_notarization(&notarization).0);
        state.certified(View::new(4), true);
        let _ = state.certify_candidates();
        certified
    }

    /// Notarizes a single participant's pipelined handoff: the outgoing tip
    /// at view 5 and the child built on it at view 6 before the tip certifies.
    fn notarize_single_participant_handoff(
        state: &mut TestState,
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
    ) -> (Proposal<Sha256Digest>, Proposal<Sha256Digest>) {
        certify_view_4(state, verifier, schemes);

        let context = state
            .try_propose()
            .expect("outgoing leader should propose the term tip")
            .into_context();
        let tip = fetch_proposal(5, 4, 65);
        assert!(state.proposed(&context, tip.payload));
        assert!(state.construct_notarize(View::new(5)).is_some());

        let context = state
            .try_propose()
            .expect("handoff proposal should use the uncertified tip")
            .into_context();
        let child = fetch_proposal(6, 5, 66);
        assert!(state.proposed(&context, child.payload));
        assert!(state.construct_notarize(View::new(6)).is_some());

        let tip_notarization = build_notarization(verifier, schemes, &tip);
        assert!(state.add_notarization(&tip_notarization).0);
        let child_notarization = build_notarization(verifier, schemes, &child);
        assert!(state.add_notarization(&child_notarization).0);
        (tip, child)
    }

    /// Verifies the peer `proposal` and returns our notarize vote for it as a journal entry.
    fn journaled_vote(
        state: &mut TestState,
        proposal: &Proposal<Sha256Digest>,
    ) -> Artifact<ed25519::Scheme<PublicKey>, Sha256Digest> {
        assert!(state.set_proposal(proposal.view(), proposal));
        assert!(matches!(state.try_verify(), Verify::Ready(..)));
        assert!(state.verified(proposal.view()));
        Artifact::Notarize(
            state
                .construct_notarize(proposal.view())
                .expect("notarize vote"),
        )
    }

    /// Votes for, notarizes, and certifies peer proposals at views 1 through `tip`, and returns
    /// the journal entries for each view's vote, notarization, and certification.
    fn certified_chain(
        state: &mut TestState,
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
        tip: u64,
    ) -> Vec<Artifact<ed25519::Scheme<PublicKey>, Sha256Digest>> {
        let mut journal = Vec::new();
        for view in 1..=tip {
            let proposal = fetch_proposal(view, view - 1, view as u8);
            journal.push(journaled_vote(state, &proposal));
            let notarization = build_notarization(verifier, schemes, &proposal);
            assert!(state.add_notarization(&notarization).0);
            state.certified(proposal.view(), true);
            journal.push(Artifact::Notarization(notarization));
            journal.push(Artifact::Certification(proposal.round, true));
        }
        journal
    }

    /// Builds the state of the validator signing as `scheme` by replaying `journal`, with the
    /// epoch-9, five-view-term configuration of the handoff tests. Like the voter's replay, it
    /// also applies each journaled notarization and certification.
    fn replayed_state(
        context: deterministic::Context,
        scheme: ed25519::Scheme<PublicKey>,
        journal: &[Artifact<ed25519::Scheme<PublicKey>, Sha256Digest>],
    ) -> TestState {
        let mut state = build_state(
            context,
            scheme,
            9,
            10,
            TermLength::new(NZU32!(5)),
            ViewDelta::new(2),
            4,
        );
        for artifact in journal {
            match artifact {
                Artifact::Notarize(vote) => state.replay(&Vote::Notarize(vote.clone())),
                Artifact::Notarization(notarization) => {
                    assert!(state.add_notarization(notarization).0);
                }
                Artifact::Certification(round, success) => {
                    state.certified(round.view(), *success);
                }
                _ => {}
            }
        }
        state
    }

    /// A notarization of a different view-5 proposal displaces the tip we voted for. Once a
    /// restart replays it, the handoff build captured on the displaced tip can record neither
    /// a proposal nor a vote, and after the replacement certifies, the view is proposed
    /// ordinarily on it.
    #[test]
    fn same_view_replacement_cannot_prepare_displaced_tip() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut live,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // As the incoming leader, we vote for the view-5 tip and request a handoff on it.
            // The other validators notarize a different view-5 proposal, which the journal
            // records before the restart.
            let mut journal = certified_chain(&mut live, &verifier, &schemes, 4);
            let tip = fetch_proposal(5, 4, 15);
            journal.push(journaled_vote(&mut live, &tip));
            let stale = live
                .try_propose()
                .expect("handoff request on the tip")
                .into_context();
            assert_eq!(stale.parent, (tip.view(), tip.payload));
            let replacement = fetch_proposal(5, 4, 25);
            let notarization = build_notarization(&verifier, &schemes[..3], &replacement);
            journal.push(Artifact::Notarization(notarization));

            // After the restart, the replacement is the preferred parent, so the build captured
            // on the displaced tip records nothing and earns no vote.
            let mut restarted =
                replayed_state(context.child("restarted"), schemes[3].clone(), &journal);
            assert_eq!(
                restarted.find_parent(View::new(6)),
                Ok((replacement.view(), replacement.payload))
            );
            assert!(!restarted.proposed(&stale, Sha256Digest::from([66u8; 32])));
            assert!(restarted.construct_notarize(View::new(6)).is_none());

            // Once the replacement certifies, the view is an ordinary proposal on it.
            restarted.certified(replacement.view(), true);
            let request = restarted
                .try_propose()
                .expect("ordinary request on the replacement");
            assert!(!request.is_handoff());
            assert_eq!(
                request.context().parent,
                (replacement.view(), replacement.payload)
            );
        });
    }

    /// Replay binds no parent payload to a replayed descendant vote, so after a restart a
    /// leader can prepare its handoff on a chain that a certified conflicting notarization
    /// already displaced. The candidate stays harmless: honest followers verify it against
    /// the certified chain and reject it, its proposal and vote occupy the view against a
    /// second build, and a further restart replays the vote instead of building again.
    #[test]
    fn replayed_descendant_without_binding_can_prepare_dead_chain() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes,
                    verifier,
                    participants,
                    ..
                },
                mut live,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // We vote for a4 and its optimistic child a5. A conflicting b4 notarization then
            // displaces a4, so a5 no longer serves as ancestry.
            let anchors = certified_chain(&mut live, &verifier, &schemes, 3);
            let a4 = fetch_proposal(4, 3, 14);
            let a5 = fetch_proposal(5, 4, 15);
            let a4_vote = journaled_vote(&mut live, &a4);
            let a5_vote = journaled_vote(&mut live, &a5);
            let b4 = fetch_proposal(4, 3, 24);
            let b4_notarization = build_notarization(&verifier, &schemes[..3], &b4);
            assert!(live.add_notarization(&b4_notarization).0);
            assert_eq!(live.optimistic_ancestry_payload(a5.view()), None);

            // The journal records the a5 vote after b4 certifies. Replay restores that vote
            // without binding a5's parent, so a5 serves as optimistic ancestry again and the
            // restarted leader prepares and votes for a handoff candidate c on it.
            let mut journal = anchors.clone();
            journal.extend([
                a4_vote,
                Artifact::Notarization(b4_notarization.clone()),
                Artifact::Certification(b4.round, true),
                a5_vote,
            ]);
            let mut restarted =
                replayed_state(context.child("restarted"), schemes[3].clone(), &journal);
            assert!(
                restarted
                    .views
                    .get(&a5.view())
                    .unwrap()
                    .verifying()
                    .is_none()
            );
            assert_eq!(restarted.explicit_ancestry_payload(a5.view()), None);
            assert_eq!(
                restarted.optimistic_ancestry_payload(a5.view()),
                Some(&a5.payload)
            );
            let request = restarted.try_propose().expect("handoff request on a5");
            assert!(request.is_handoff());
            assert_eq!(request.context().parent, (a5.view(), a5.payload));
            let history = restarted.parent_history(request.context().parent.0);
            assert_eq!(history.commitments().as_ref(), &[a5.payload]);
            assert!(!history.is_anchored());
            let contents = (request.context().round, a5.payload, 66u64).encode();
            let c = Proposal::new(
                request.context().round,
                a5.view(),
                Sha256::hash(&[&contents]),
            );
            assert!(restarted.proposed(request.context(), c.payload));
            let c_vote = restarted
                .construct_notarize(c.view())
                .expect("vote for the handoff candidate");
            assert_eq!(c_vote.proposal, c);

            // Once a conflicting b5 certifies, a build on it can neither replace c nor earn a
            // second vote for the view.
            let b5 = fetch_proposal(5, 4, 25);
            let b5_notarization = build_notarization(&verifier, &schemes[..3], &b5);
            assert!(restarted.add_notarization(&b5_notarization).0);
            restarted.certified(b5.view(), true);
            assert_eq!(
                restarted.explicit_ancestry_payload(a5.view()),
                Some(&b5.payload)
            );
            let alternate = Context {
                round: c.round,
                leader: participants[3].clone(),
                parent: (b5.view(), b5.payload),
            };
            restarted.proposed(&alternate, Sha256Digest::from([76u8; 32]));
            assert_eq!(restarted.views.get(&c.view()).unwrap().proposal(), Some(&c));
            assert!(restarted.construct_notarize(c.view()).is_none());

            // A follower that journaled only the certified chain verifies c against b5. The
            // application finds c built on a5 and rejects it, so the follower does not vote.
            let mut follower_journal: Vec<_> = anchors
                .into_iter()
                .filter(|artifact| !matches!(artifact, Artifact::Notarize(_)))
                .collect();
            follower_journal.extend([
                Artifact::Notarization(b4_notarization),
                Artifact::Certification(b4.round, true),
                Artifact::Notarization(b5_notarization),
                Artifact::Certification(b5.round, true),
            ]);
            let mut follower = replayed_state(
                context.child("follower"),
                schemes[1].clone(),
                &follower_journal,
            );
            assert!(follower.set_proposal(c.view(), &c));
            let Verify::Ready(ctx, received) = follower.try_verify() else {
                panic!("certified b5 ancestry should be supplied to verification")
            };
            assert_eq!(received, c);
            assert_eq!(ctx.parent, (b5.view(), b5.payload));
            assert_ne!(ctx.parent, request.context().parent);
            let relay = Arc::new(mocks::relay::Relay::new());
            let (application, mut mailbox) = mocks::application::Application::new(
                context.child("follower_application"),
                mocks::application::Config::<Sha256, _> {
                    relay: relay.clone(),
                    me: participants[1].clone(),
                    propose_latency: (0.0, 0.0),
                    verify_latency: (0.0, 0.0),
                    certify_latency: (0.0, 0.0),
                    should_certify: mocks::application::Certifier::Always,
                },
            );
            let application = application.start();
            relay.broadcast(&participants[3], Recipients::All, (c.payload, contents));
            let history = follower.parent_history(b5.view());
            assert!(!mailbox.verify(ctx, c.payload, history).await.unwrap());
            follower.verification_failed(c.view(), TimeoutReason::InvalidProposal);
            assert!(follower.construct_notarize(c.view()).is_none());
            application.abort();
            assert!(application.await.is_err());

            // Replaying the vote for c keeps a further restart from building or voting again.
            journal.push(Artifact::Notarize(c_vote));
            let mut restarted_again = replayed_state(
                context.child("restarted_again"),
                schemes[3].clone(),
                &journal,
            );
            assert!(restarted_again.try_propose().is_none());
            assert!(restarted_again.construct_notarize(c.view()).is_none());
        });
    }

    #[test]
    fn pipelined_handoff_proposes_on_uncertified_term_end() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let (_, tip) = prepare_term_boundary(&mut state, &verifier, &schemes);

            // Voting for the outgoing tip stamps the incoming term's leader.
            assert_eq!(state.leader_index(View::new(6)), Some(Participant::new(3)));

            // The incoming leader proposes on the uncertified tip while still
            // in the outgoing view.
            let ctx = state
                .try_propose()
                .expect("handoff proposal should use the uncertified tip")
                .into_context();
            assert_eq!(ctx.round.view(), View::new(6));
            assert_eq!(ctx.parent, (View::new(5), tip.payload));
            assert_eq!(state.current_view(), View::new(5));

            // The built proposal broadcasts its notarize vote immediately.
            let ours = fetch_proposal(6, 5, 66);
            assert!(state.proposed(&ctx, ours.payload));
            let notarize = state
                .construct_notarize(View::new(6))
                .expect("handoff proposal should notarize before the tip certifies");
            assert_eq!(notarize.proposal, ours);
            assert_eq!(state.current_view(), View::new(5));

            // The handoff completes once the tip certifies and the pipelined
            // proposal notarizes.
            let tip_notarization = build_notarization(&verifier, &schemes, &tip);
            assert!(state.add_notarization(&tip_notarization).0);
            state.certified(View::new(5), true);
            assert_eq!(state.current_view(), View::new(6));

            let ours_notarization = build_notarization(&verifier, &schemes, &ours);
            assert!(state.add_notarization(&ours_notarization).0);
            let (ready, fetches) = state.certify_candidates();
            assert!(fetches.is_empty());
            assert!(ready.iter().any(|p| p.round.view() == View::new(6)));
            state.certified(View::new(6), true);
            assert_eq!(state.current_view(), View::new(7));
        });
    }

    /// A handoff build is abandoned so it cannot delay the certification of its uncertified
    /// parent. Once the parent certifies, our vote to nullify the request's view leaves the
    /// build pending, and that nullify alone keeps the view from recording the built proposal
    /// or requesting another.
    #[test]
    fn pipelined_handoff_certified_parent_own_nullify_keeps_pending_build() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // As the incoming leader, we request a handoff on the uncertified view-5 tip.
            let (_, parent) = prepare_term_boundary(&mut state, &verifier, &schemes);
            let request = state.try_propose().expect("handoff request");
            assert!(request.is_handoff());
            let request = request.into_context();
            assert_eq!(request.view(), View::new(6));
            assert_eq!(request.parent.0, View::new(5));

            // The parent certifies, which enters the request's view, and we vote to nullify it.
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &parent))
                    .0
            );
            state.certified(parent.view(), true);
            assert_eq!(state.current_view(), request.view());
            assert!(
                state
                    .construct_nullify(request.view(), TimeoutReason::LeaderTimeout)
                    .is_some()
            );

            // The build is neither superseded nor abandoned, but the view records no proposal
            // and issues no further request.
            assert!(!state.supersede_proposal_request(&request));
            assert_eq!(state.pending_handoff_abandonment(&request), None);
            assert!(!state.proposed(&request, Sha256Digest::from([91; 32])));
            assert!(state.try_propose().is_none());
        });
    }

    /// A nullification of a handoff request's view, or a finalization or certified
    /// notarization in a later term, moves the voter past the request's view while the
    /// request's parent stays uncertified and the parent's term holds no nullification. Only
    /// leaving the view can then mark the request obsolete.
    #[test]
    fn pipelined_handoff_later_certificates_make_request_obsolete() {
        for advance in 0..3 {
            let runtime = deterministic::Runner::default();
            runtime.start(move |mut context| async move {
                let (
                    Fixture {
                        schemes, verifier, ..
                    },
                    mut state,
                ) = setup_state_with(
                    &mut context,
                    4,
                    3,
                    9,
                    10,
                    TermLength::new(NZU32!(5)),
                    ViewDelta::new(2),
                    4,
                );
                let (_, parent) = prepare_term_boundary(&mut state, &verifier, &schemes);
                let request = state.try_propose().expect("handoff request");
                assert!(request.is_handoff());
                let request = request.into_context();
                let peers = &schemes[..3];
                match advance {
                    // A nullification of the request's view skips to the next term start.
                    0 => {
                        let certificate = build_nullification(&verifier, peers, request.round);
                        assert!(state.add_nullification(&certificate));
                        assert_eq!(state.current_view(), View::new(11));
                    }
                    // A finalization in a later term.
                    1 => {
                        let proposal = fetch_proposal(11, 10, 91);
                        assert!(
                            state
                                .add_finalization(&build_finalization(&verifier, peers, &proposal))
                                .0
                        );
                        assert_eq!(state.current_view(), View::new(12));
                    }
                    // A notarization in a later term moves the voter only once it certifies.
                    2 => {
                        let proposal = fetch_proposal(11, 10, 91);
                        assert!(
                            state
                                .add_notarization(&build_notarization(&verifier, peers, &proposal))
                                .0
                        );
                        assert_eq!(state.current_view(), View::new(5));
                        let (ready, fetches) = state.certify_candidates();
                        assert!(ready.iter().any(|candidate| candidate == &proposal));
                        assert!(fetches.is_empty());
                        state.certified(proposal.view(), true);
                        assert_eq!(state.current_view(), View::new(12));
                    }
                    _ => unreachable!(),
                }

                // The voter left the request's view with the parent still uncertified and no
                // nullification in the parent's term.
                assert!(!state.parent_certified(request.parent));
                assert!(state.highest_nullification_in_term(parent.view()).is_none());
                assert!(request.view() < state.current_view());
            });
        }
    }

    #[test]
    fn pipelined_handoff_certification_waits_for_parent() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                1,
                0,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let (tip, child) = notarize_single_participant_handoff(&mut state, &verifier, &schemes);

            // Only the parent may cross the application certification barrier first.
            let (ready, fetches) = state.certify_candidates();
            assert!(fetches.is_empty());
            assert_eq!(ready, vec![tip]);

            state.certified(View::new(5), true);

            // Completing the cross-term parent wakes the blocked child.
            let (ready, fetches) = state.certify_candidates();
            assert!(fetches.is_empty());
            assert_eq!(ready, vec![child]);
        });
    }

    #[test]
    fn pipelined_handoff_certification_barrier_survives_restart() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                1,
                0,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            certify_view_4(&mut state, &verifier, &schemes);

            // The journal holds an early vote issued before the restart.
            let tip = fetch_proposal(5, 4, 65);
            let tip_vote = Notarize::sign(&schemes[0], tip.clone()).expect("tip vote");
            state.replay(&Vote::Notarize(tip_vote));
            let child = fetch_proposal(6, 5, 66);
            let child_vote = Notarize::sign(&schemes[0], child.clone()).expect("child vote");
            state.replay(&Vote::Notarize(child_vote));

            let tip_notarization = build_notarization(&verifier, &schemes, &tip);
            assert!(state.add_notarization(&tip_notarization).0);
            let child_notarization = build_notarization(&verifier, &schemes, &child);
            assert!(state.add_notarization(&child_notarization).0);

            // The replayed early vote retains the certification barrier: only
            // the parent may cross it first.
            let (ready, fetches) = state.certify_candidates();
            assert!(fetches.is_empty());
            assert_eq!(ready, vec![tip]);
            state.certified(View::new(5), true);

            // Completing the cross-term parent wakes the blocked child.
            let (ready, fetches) = state.certify_candidates();
            assert!(fetches.is_empty());
            assert_eq!(ready, vec![child]);
        });
    }

    /// In a single-validator network, our own vote completes the tip's notarization, so replay
    /// can restore that certificate before our vote for the pipelined child. The child must
    /// still wait for the tip to certify: only the tip is offered for certification first,
    /// and the child cannot be finalized before the tip certifies.
    #[test]
    fn singleton_certificate_before_child_vote_keeps_gate() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                1,
                0,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            certify_view_4(&mut state, &verifier, &schemes);

            // The journal holds the tip's vote and notarization before the child's vote, so
            // the child vote replays on a notarized but uncertified tip.
            let tip = fetch_proposal(5, 4, 65);
            let tip_vote = Notarize::sign(&schemes[0], tip.clone()).expect("tip vote");
            state.replay(&Vote::Notarize(tip_vote));
            let tip_notarization = build_notarization(&verifier, &schemes, &tip);
            assert!(state.add_notarization(&tip_notarization).0);
            let child = fetch_proposal(6, 5, 66);
            let child_vote = Notarize::sign(&schemes[0], child.clone()).expect("child vote");
            state.replay(&Vote::Notarize(child_vote));
            assert!(
                state
                    .views
                    .get(&child.view())
                    .unwrap()
                    .verifying()
                    .is_none()
            );
            let child_notarization = build_notarization(&verifier, &schemes, &child);
            assert!(state.add_notarization(&child_notarization).0);

            // Only the tip may cross the certification barrier first, and the child cannot
            // finalize before it does.
            let (ready, fetches) = state.certify_candidates();
            assert!(fetches.is_empty());
            assert_eq!(ready, vec![tip.clone()]);
            assert!(state.construct_finalize(child.view()).is_none());

            // Certifying the tip wakes the child.
            state.certified(tip.view(), true);
            let (ready, fetches) = state.certify_candidates();
            assert!(fetches.is_empty());
            assert_eq!(ready, vec![child]);
        });
    }

    /// Replays the journaled notarize vote of `schemes[signer]` for a term-start proposal at
    /// view 6 that names view 4, as a validator holding a nullification of view 5 may cast.
    /// Then adds the notarization of a conflicting view-6 proposal that names view 5, signed
    /// by the other validators, since an honest signer cannot vote for both proposals.
    ///
    /// That certificate includes a vote from an honest validator that certified view 5, so
    /// a validator that is not the incoming leader must certify it without first fetching
    /// and certifying view 5.
    fn certify_conflicting_term_start<L: Elector<ed25519::Scheme<PublicKey>>>(
        state: &mut State<deterministic::Context, ed25519::Scheme<PublicKey>, L, Sha256Digest>,
        signer: usize,
        verifier: &ed25519::Scheme<PublicKey>,
        schemes: &[ed25519::Scheme<PublicKey>],
    ) {
        let nullification =
            build_nullification(verifier, schemes, Rnd::new(Epoch::new(9), View::new(5)));
        assert!(state.add_nullification(&nullification));
        let ours = fetch_proposal(6, 4, 61);
        let vote = Notarize::sign(&schemes[signer], ours).expect("local notarize vote");
        state.replay(&Vote::Notarize(vote));

        let conflicting = fetch_proposal(6, 5, 62);
        let others: Vec<_> = schemes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != signer)
            .map(|(_, scheme)| scheme.clone())
            .collect();
        let notarization = build_notarization(verifier, &others, &conflicting);
        assert!(state.add_notarization(&notarization).0);
        let (ready, fetches) = state.certify_candidates();
        assert_eq!(ready, vec![conflicting]);
        assert!(fetches.is_empty());
    }

    /// Every validator other than the incoming leader of view 6 (participant 3) certifies
    /// the conflicting term start without its parent.
    #[test]
    fn term_start_gate_skips_non_leader_vote() {
        for signer in 0..3 {
            let runtime = deterministic::Runner::default();
            runtime.start(move |mut context| async move {
                let (
                    Fixture {
                        schemes, verifier, ..
                    },
                    mut state,
                ) = setup_state_with(
                    &mut context,
                    4,
                    signer,
                    9,
                    10,
                    TermLength::new(NZU32!(5)),
                    ViewDelta::new(2),
                    4,
                );
                assert_eq!(
                    state.handoff_leader(View::new(6)),
                    Some(Participant::new(3))
                );
                certify_conflicting_term_start(&mut state, signer, &verifier, &schemes);
            });
        }
    }

    /// A [`Dynamic`] elector elects no leader before the certificate that starts a term,
    /// so no local vote gates a term-start certificate.
    #[test]
    fn term_start_gate_skips_dynamic_elector() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, b"ns", 4);
            let mut state = State::new(
                context.child("state"),
                Config {
                    scheme: schemes[1].clone(),
                    elector: RequireCertificateElector {
                        term_length: TermLength::new(NZU32!(5)),
                        _phantom: PhantomData,
                    },
                    epoch: Epoch::new(9),
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: 4,
                },
            );
            state.set_genesis(test_genesis());
            certify_conflicting_term_start(&mut state, 1, &verifier, &schemes);
        });
    }

    #[test]
    fn pipelined_handoff_finalize_waits_for_parent_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                1,
                0,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            notarize_single_participant_handoff(&mut state, &verifier, &schemes);

            // A finalize vote requires the certified parent even when the
            // child is already certified.
            state.certified(View::new(6), true);
            assert!(state.construct_finalize(View::new(6)).is_none());

            state.certified(View::new(5), true);
            assert!(state.construct_finalize(View::new(6)).is_some());
        });
    }

    #[test]
    fn pipelined_handoff_replay_restores_early_leader() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Restore the certified anchor that precedes the outgoing vote in
            // the journal.
            certify_view_4(&mut state, &verifier, &schemes);
            assert_eq!(state.current_view(), View::new(5));

            // The outgoing vote is durable, but its derived incoming leader is
            // absent before replay.
            let tip = fetch_proposal(5, 4, 65);
            let local_vote = Notarize::sign(&schemes[3], tip.clone()).expect("local notarize vote");
            assert_eq!(state.leader_index(View::new(6)), None);

            // Replaying the vote must restore both the early leader and
            // the outgoing tip as usable handoff ancestry.
            state.replay(&Vote::Notarize(local_vote));
            assert_eq!(state.leader_index(View::new(6)), Some(Participant::new(3)));
            let ctx = state
                .try_propose()
                .expect("replayed outgoing vote should restore the handoff")
                .into_context();
            assert_eq!(ctx.round.view(), View::new(6));
            assert_eq!(ctx.parent, (View::new(5), tip.payload));

            // Completing the recovered request must still produce the
            // incoming term's notarize vote.
            let ours = fetch_proposal(6, 5, 66);
            assert!(state.proposed(&ctx, ours.payload));
            let notarize = state
                .construct_notarize(View::new(6))
                .expect("recovered handoff proposal should be votable");
            assert_eq!(notarize.proposal, ours);
        });
    }

    #[test]
    fn pipelined_handoff_child_replay_prevents_rebuild() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes,
                    participants,
                    verifier,
                    ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            let certified = certify_view_4(&mut state, &verifier, &schemes);
            let tip = fetch_proposal(5, 4, 65);
            let tip_vote = Notarize::sign(&schemes[3], tip).expect("tip vote");
            state.replay(&Vote::Notarize(tip_vote));

            let child = fetch_proposal(6, 5, 66);
            let child_vote = Notarize::sign(&schemes[3], child.clone()).expect("child vote");
            state.replay(&Vote::Notarize(child_vote));

            assert!(state.try_propose().is_none());
            assert!(state.construct_notarize(View::new(6)).is_none());

            // The other participants nullify the old tip, making the certified
            // view-4 ancestry independently admissible for the term start.
            let nullification = build_nullification(
                &verifier,
                &schemes[..3],
                Rnd::new(Epoch::new(9), View::new(5)),
            );
            assert!(state.add_nullification(&nullification));
            assert_eq!(
                state.parent_payload_for(View::new(6), View::new(4)),
                Ok(certified.payload)
            );
            assert!(state.try_propose().is_none());

            let alternate = Context {
                round: Rnd::new(Epoch::new(9), View::new(6)),
                leader: participants[3].clone(),
                parent: (View::new(4), certified.payload),
            };

            // The occupied slot ignores the conflicting proposal.
            state.proposed(&alternate, Sha256Digest::from([67u8; 32]));
            assert_eq!(
                state.views.get(&View::new(6)).and_then(Round::proposal),
                Some(&child)
            );
        });
    }

    /// The incoming leader's pipelined handoff rests on its own vote for the
    /// outgoing tip. A conflicting tip notarization kills that handoff, so a
    /// same-term successor must not build on it.
    #[test]
    fn pipelined_handoff_conflicting_parent_blocks_same_term_successor() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let (_, tip) = prepare_term_boundary(&mut state, &verifier, &schemes);

            let ctx = state
                .try_propose()
                .expect("handoff proposal should use the uncertified tip")
                .into_context();
            assert_eq!(ctx.parent, (View::new(5), tip.payload));
            let ours = fetch_proposal(6, 5, 66);
            assert!(state.proposed(&ctx, ours.payload));
            assert!(state.construct_notarize(View::new(6)).is_some());

            // The outgoing leader equivocated, and a conflicting tip notarizes and certifies.
            let conflict = fetch_proposal(5, 4, 75);
            let notarization = build_notarization(&verifier, &schemes[..3], &conflict);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(5), true);
            assert_eq!(state.current_view(), View::new(6));

            // Our view-6 proposal binds the displaced tip, so it is dead ancestry.
            let request = state
                .try_propose()
                .map(|r| (r.view(), r.is_handoff(), r.context().parent));
            assert_eq!(request, None, "proposed on a dead chain");
            assert_eq!(state.optimistic_ancestry_payload(View::new(6)), None);
        });
    }

    /// An elector whose fixed schedule gives participant 3 views 6 and 7.
    #[derive(Clone)]
    struct RepeatLeaderElector;

    impl<S: certificate::Roster> Elector<S> for RepeatLeaderElector {
        type Mode = crate::simplex::elector::Scheduled;

        fn terms(&self) -> Terms {
            Terms::rotating()
        }

        fn elect(&self, round: Rnd, _: ()) -> Participant {
            match round.view().get() {
                6 | 7 => Participant::new(3),
                v => Participant::new((v % 3) as u32),
            }
        }
    }

    /// With the same incoming leader for two consecutive terms, a conflicting
    /// outgoing tip must stop the second handoff from building on the dead first one.
    #[test]
    fn pipelined_handoff_conflicting_parent_blocks_consecutive_handoff() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, b"ns", 4);
            let mut state: State<_, _, RepeatLeaderElector, Sha256Digest> = State::new(
                context.child("state"),
                Config {
                    scheme: schemes[3].clone(),
                    elector: RepeatLeaderElector,
                    epoch: Epoch::new(9),
                    view_retention: ViewDelta::new(10),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: 4,
                },
            );
            state.set_genesis(test_genesis());

            // Certify view 4 and vote for the outgoing leader's view-5 tip.
            let anchor = fetch_proposal(4, 3, 64);
            let notarization = build_notarization(&verifier, &schemes, &anchor);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(4), true);
            let _ = state.certify_candidates();
            assert_eq!(state.current_view(), View::new(5));
            let tip = fetch_proposal(5, 4, 65);
            assert!(state.set_proposal(View::new(5), &tip));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(5)));
            assert!(state.construct_notarize(View::new(5)).is_some());

            // Pipelined handoff at view 6 on the uncertified tip.
            let ctx = state
                .try_propose()
                .expect("handoff proposal should use the uncertified tip")
                .into_context();
            assert_eq!(ctx.parent, (View::new(5), tip.payload));
            let ours = fetch_proposal(6, 5, 66);
            assert!(state.proposed(&ctx, ours.payload));
            assert!(state.construct_notarize(View::new(6)).is_some());

            // The outgoing leader equivocated, and a conflicting tip notarizes and certifies.
            let conflict = fetch_proposal(5, 4, 75);
            let notarization = build_notarization(&verifier, &schemes[..3], &conflict);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(5), true);
            assert_eq!(state.current_view(), View::new(6));

            // View 6 is dead. A view-7 request on it would forfeit view 7, whereas
            // waiting lets view 7 build on the certified conflicting tip once view 6
            // nullifies.
            let request = state
                .try_propose()
                .map(|r| (r.view(), r.is_handoff(), r.context().parent));
            assert_eq!(request, None, "proposed on a dead chain");
            assert_eq!(state.optimistic_ancestry_payload(View::new(6)), None);

            let nullification = build_nullification(
                &verifier,
                &schemes[..3],
                Rnd::new(Epoch::new(9), View::new(6)),
            );
            assert!(state.add_nullification(&nullification));
            let request = state.try_propose().map(|r| (r.view(), r.context().parent));
            assert_eq!(
                request,
                Some((View::new(7), (View::new(5), conflict.payload)))
            );
        });
    }

    #[test]
    fn pipelined_handoff_does_not_require_recovered_parent_leader() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Enter the outgoing term without reconstructing any of its rounds.
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(state.epoch(), View::new(5)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(6));

            // A bare notarization for the outgoing tip elects the incoming
            // leader, but does not reveal the outgoing leader.
            let tip = fetch_proposal(10, 9, 110);
            let notarization = build_notarization(&verifier, &schemes, &tip);
            assert!(state.add_notarization(&notarization).0);
            assert_eq!(state.leader_index(View::new(10)), None);
            assert_eq!(state.leader_index(View::new(11)), Some(Participant::new(0)));

            let request = state
                .try_propose()
                .expect("recovered tip should allow a handoff");
            assert!(request.is_handoff());
            let handoff = request.into_context();
            assert_eq!(handoff.round.view(), View::new(11));
            assert_eq!(handoff.parent, (View::new(10), tip.payload));
        });
    }

    #[test]
    fn pipelined_handoff_keeps_valid_fallback_after_late_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let (certified, tip) = prepare_term_boundary(&mut state, &verifier, &schemes);

            let tip_notarization = build_notarization(&verifier, &schemes, &tip);
            assert!(state.add_notarization(&tip_notarization).0);

            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(9), View::new(5)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(6));

            let request = state
                .try_propose()
                .expect("term-start proposal should use the certified fallback");
            assert!(matches!(request, ProposalRequest::Propose(_)));
            let ctx = request.into_context();
            assert_eq!(ctx.parent, (View::new(4), certified.payload));

            // Late certification makes the outgoing tip preferred, but the
            // captured fallback remains valid under the formed nullification.
            state.certified(View::new(5), true);
            let ours = fetch_proposal(6, 4, 66);
            assert!(!state.supersede_proposal_request(&ctx));
            assert!(state.proposed(&ctx, ours.payload));
            let notarize = state
                .construct_notarize(View::new(6))
                .expect("still-valid fallback should remain votable");
            assert_eq!(notarize.proposal, ours);
        });
    }

    #[test]
    fn pipelined_handoff_retries_after_parent_invalidation() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            // Prepare the outgoing tip and claim the incoming view's build on
            // that speculative parent.
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let (certified, _) = prepare_term_boundary(&mut state, &verifier, &schemes);

            let initial = state
                .try_propose()
                .expect("handoff proposal should use the outgoing tip")
                .into_context();
            assert_eq!(initial.parent.0, View::new(5));
            assert!(state.try_propose().is_none());

            // Abandoning the captured parent leaves the certified fallback
            // selectable, so supersession drops the pending build and releases
            // the incoming view to rebuild on certified ancestry.
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(9), View::new(5)));
            assert!(state.add_nullification(&nullification));
            assert!(state.supersede_proposal_request(&initial));

            // Re-resolving ancestry for the same incoming view selects the
            // certified fallback and still permits only one pending build.
            let retry = state
                .try_propose()
                .expect("superseded handoff should retry on certified ancestry");
            assert!(matches!(retry, ProposalRequest::Propose(_)));
            let retry = retry.into_context();
            assert_eq!(retry.round.view(), View::new(6));
            assert_eq!(retry.parent, (View::new(4), certified.payload));
            assert!(state.try_propose().is_none());

            // Completing the replacement build produces a vote on the
            // fallback branch.
            let rebuilt = fetch_proposal(6, 4, 67);
            assert!(state.proposed(&retry, rebuilt.payload));
            let notarize = state
                .construct_notarize(View::new(6))
                .expect("rebuilt proposal should be votable");
            assert_eq!(notarize.proposal, rebuilt);
        });
    }

    /// A build rejected because its parent failed local certification keeps the view's request
    /// claimed, even after a finalization makes that parent usable again, so the automaton is
    /// not asked to propose for that view again.
    #[test]
    fn rejected_build_keeps_single_propose_per_view() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Enter the local signer's term at view 6 on certified view-4 ancestry, then
            // propose and vote for the term start, which the peers notarize.
            let certified = certify_view_4(&mut state, &verifier, &schemes);
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(9), View::new(5)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(6));
            let start = state
                .try_propose()
                .expect("term start should be proposed on certified ancestry")
                .into_context();
            assert_eq!(start.parent, (View::new(4), certified.payload));
            let term_start = fetch_proposal(6, 4, 66);
            assert!(state.proposed(&start, term_start.payload));
            assert!(state.construct_notarize(View::new(6)).is_some());
            let notarization = build_notarization(&verifier, &schemes[..3], &term_start);
            assert!(state.add_notarization(&notarization).0);

            // The next view in the term is requested on the notarized term start.
            let request = state
                .try_propose()
                .expect("next view should be proposed on the notarized term start");
            assert!(matches!(request, ProposalRequest::Propose(_)));
            let ctx = request.into_context();
            assert_eq!(ctx.round.view(), View::new(7));
            assert_eq!(ctx.parent, (View::new(6), term_start.payload));

            // Local certification rejects the parent while the automaton is building, so the
            // build is neither superseded nor recorded.
            state.certified(View::new(6), false);
            let child = fetch_proposal(7, 6, 67);
            assert!(!state.supersede_proposal_request(&ctx));
            assert!(!state.proposed(&ctx, child.payload));

            // Finalizing the parent restores it as ancestry, but the view's request stays
            // claimed.
            let finalization = build_finalization(&verifier, &schemes, &term_start);
            assert!(state.add_finalization(&finalization).0);
            assert!(state.try_propose().is_none());
        });
    }

    #[test]
    fn pipelined_handoff_withholds_notarize_after_failed_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let (_, tip) = prepare_term_boundary(&mut state, &verifier, &schemes);

            let ctx = state
                .try_propose()
                .expect("handoff proposal should use the outgoing tip")
                .into_context();
            let ours = fetch_proposal(6, 5, 66);

            // Local certification rejects the tip while the application is building.
            let tip_notarization = build_notarization(&verifier, &schemes, &tip);
            assert!(state.add_notarization(&tip_notarization).0);
            state.certified(View::new(5), false);
            assert!(!state.proposed(&ctx, ours.payload));
            assert!(state.construct_notarize(View::new(6)).is_none());
        });
    }

    #[test]
    fn pipelined_handoff_withholds_notarize_after_equivocation() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            prepare_term_boundary(&mut state, &verifier, &schemes);

            let ctx = state
                .try_propose()
                .expect("handoff proposal should use the outgoing tip")
                .into_context();
            let ours = fetch_proposal(6, 5, 66);

            // The outgoing leader equivocates while the application is building.
            assert!(!state.set_proposal(View::new(5), &fetch_proposal(5, 4, 99)));
            assert!(!state.proposed(&ctx, ours.payload));
            assert!(state.construct_notarize(View::new(6)).is_none());
        });
    }

    #[test]
    fn pipelined_handoff_withholds_notarize_after_conflicting_parent_certificate() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let (_, tip) = prepare_term_boundary(&mut state, &verifier, &schemes);

            let proposal_context = state
                .try_propose()
                .expect("handoff proposal should use the outgoing tip")
                .into_context();
            assert_eq!(proposal_context.parent, (View::new(5), tip.payload));

            // A certificate from the other three validators replaces the tip
            // while our application is still building on the original payload.
            let conflicting = fetch_proposal(5, 4, 99);
            let notarization = build_notarization(&verifier, &schemes[..3], &conflicting);
            let (added, equivocator) = state.add_notarization(&notarization);
            assert!(added);
            assert!(equivocator.is_some());
            assert_eq!(state.current_view(), View::new(5));

            let ours = fetch_proposal(6, 5, 66);
            assert!(!state.proposed(&proposal_context, ours.payload));
            assert!(state.construct_notarize(View::new(6)).is_none());
        });
    }

    /// Which message reaches the follower first.
    enum Arrival {
        Proposal,
        Notarization,
    }

    /// A validator other than the incoming leader verifies the pipelined proposal only
    /// once the tip certifies, whether the proposal arrives before or after the tip's
    /// notarization.
    fn peer_verification_stays_explicit(arrival: Arrival) {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let (_, tip) = prepare_term_boundary(&mut state, &verifier, &schemes);

            // Only the incoming leader elects itself before the tip's certificate
            // exists, so only it receives a handoff request.
            assert_eq!(state.leader_index(View::new(6)), None);
            assert!(state.try_propose().is_none());

            // The tip's notarization identifies the incoming leader. A proposal
            // that arrives first must wait for it.
            let tip_notarization = build_notarization(&verifier, &schemes, &tip);
            let child = fetch_proposal(6, 5, 66);
            match arrival {
                Arrival::Proposal => {
                    assert!(state.set_proposal(View::new(6), &child));
                    assert!(matches!(state.try_verify(), Verify::Wait));
                    assert!(state.add_notarization(&tip_notarization).0);
                }
                Arrival::Notarization => {
                    assert!(state.add_notarization(&tip_notarization).0);
                    assert!(state.set_proposal(View::new(6), &child));
                }
            }

            // The local notarization rules out a fetch in either order.
            assert!(matches!(state.try_verify(), Verify::Wait));

            state.certified(View::new(5), true);
            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("proposal should verify once the tip certifies");
            };
            assert_eq!(ctx.parent, (View::new(5), tip.payload));
            assert_eq!(proposal, child);
        });
    }

    #[test]
    fn pipelined_handoff_keeps_peer_verification_explicit() {
        peer_verification_stays_explicit(Arrival::Notarization);
    }

    #[test]
    fn pipelined_handoff_keeps_early_peer_proposal_explicit() {
        peer_verification_stays_explicit(Arrival::Proposal);
    }

    #[test]
    fn pipelined_handoff_pipelines_rotating_terms() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (_, mut state) = setup_state_with(
                &mut context,
                4,
                3,
                9,
                10,
                TermLength::ONE,
                ViewDelta::new(0),
                4,
            );

            // With single-view terms, every view is a handoff: verifying and
            // voting for the view-1 proposal lets the view-2 leader propose
            // before view 1 notarizes.
            let first = fetch_proposal(1, 0, 67);
            assert!(state.set_proposal(View::new(1), &first));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(1)));
            assert!(state.construct_notarize(View::new(1)).is_some());

            let ctx = state
                .try_propose()
                .expect("handoff proposal should pipeline single-view terms")
                .into_context();
            assert_eq!(ctx.round.view(), View::new(2));
            assert_eq!(ctx.parent, (View::new(1), first.payload));
            assert_eq!(state.current_view(), View::new(1));
        });
    }

    /// One node's view of a split with a minimal quorum. The other three
    /// participants notarize views 3 and 4 optimistically while the
    /// certificate for view 2 never forms, so certification of the chain is
    /// blocked. A nullification for view 2 from the other half of the split
    /// skips the term, and we propose around the blocked chain. When view 2's
    /// notarization finally arrives, certification cascades parent-first, and
    /// a finalization for the chain tip clears the queue.
    #[test]
    fn late_parent_certificate_unblocks_notarized_chain_after_term_skip() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                3,
                1,
                20,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(3),
                4,
            );
            // Every certificate is minted by the other three participants: a
            // bare quorum that never includes our vote.
            let others = &schemes[..3];
            let epoch = Epoch::new(1);

            // Certify view 1 on genesis.
            let payload_v1 = Sha256Digest::from([1u8; 32]);
            let proposal_v1 =
                Proposal::new(Rnd::new(epoch, View::new(1)), GENESIS_VIEW, payload_v1);
            let notarization_v1 = build_notarization(&verifier, others, &proposal_v1);
            assert!(state.add_notarization(&notarization_v1).0);
            state.certified(View::new(1), true);

            // Views 3 and 4 notarize optimistically; view 2's certificate
            // never forms, so certification of the whole chain is blocked.
            let payload_v2 = Sha256Digest::from([2u8; 32]);
            let proposal_v2 =
                Proposal::new(Rnd::new(epoch, View::new(2)), View::new(1), payload_v2);
            let proposal_v3 = Proposal::new(
                Rnd::new(epoch, View::new(3)),
                View::new(2),
                Sha256Digest::from([3u8; 32]),
            );
            let proposal_v4 = Proposal::new(
                Rnd::new(epoch, View::new(4)),
                View::new(3),
                Sha256Digest::from([4u8; 32]),
            );
            for proposal in [&proposal_v3, &proposal_v4] {
                let notarization = build_notarization(&verifier, others, proposal);
                assert!(state.add_notarization(&notarization).0);
            }
            assert!(state.certify_candidates().0.is_empty());

            // The other half of the split nullified view 2. Its nullification
            // covers the rest of the term, and the term-start proposal builds
            // on certified view 1, around the blocked chain.
            let nullification =
                build_nullification(&verifier, others, Rnd::new(epoch, View::new(2)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(6));
            assert_eq!(state.leader_index(View::new(6)), Some(Participant::new(3)));
            let proposal = state
                .try_propose()
                .expect("term-start proposal should skip the blocked chain")
                .into_context();
            assert_eq!(proposal.parent, (View::new(1), payload_v1));

            // View 2's notarization finally arrives, and certification
            // cascades parent-first across the recovered chain.
            let notarization_v2 = build_notarization(&verifier, others, &proposal_v2);
            assert!(state.add_notarization(&notarization_v2).0);
            for view in [View::new(2), View::new(3)] {
                let candidates = state.certify_candidates().0;
                assert_eq!(candidates.len(), 1);
                assert_eq!(candidates[0].round.view(), view);
                state.certified(view, true);
            }

            // A finalization for the chain tip settles view 4 without waiting
            // for its pending certification.
            let finalization = build_finalization(&verifier, others, &proposal_v4);
            assert!(state.add_finalization(&finalization).0);
            assert!(state.certify_candidates().0.is_empty());
            assert_eq!(state.current_view(), View::new(6));
        });
    }

    #[test]
    fn late_nullification_unblocks_follower_verify() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);

            // With RoundRobin (epoch=1), view 3 leader is index 0, so signer index 1 is a follower.
            let local_scheme = schemes[1].clone();
            let cfg = Config {
                scheme: local_scheme.clone(),
                elector: round_robin(&local_scheme),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(10),
                certification_timeout: Duration::from_secs(10),
                timeout_retry: Duration::from_secs(30),
                skip_budget: local_scheme.participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            let parent_view = View::new(1);
            let blocked_view = parent_view.next();
            let child_view = blocked_view.next();
            let parent_payload = Sha256Digest::from([88u8; 32]);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                parent_payload,
            );

            // Certify the parent view, but leave the intermediate view missing its nullification.
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);
            state.certified(parent_view, true);

            // Move into the child view as a follower and inject a proposal that depends on view 1.
            assert!(state.enter_view(child_view));
            state.set_leader(child_view, None);
            assert_eq!(state.current_view(), child_view);
            assert_eq!(state.leader_index(child_view), Some(Participant::new(0)));

            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                parent_view,
                Sha256Digest::from([89u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));

            // Missing nullification should stall verification without expiring the timeout.
            let initial_deadline = state.next_timeout();
            assert!(initial_deadline.0 > context.current());
            assert!(!matches!(state.try_verify(), Verify::Ready(..)));
            assert_eq!(state.next_timeout(), initial_deadline);

            // Once the intermediate nullification arrives, the same proposal should become verifiable.
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), blocked_view));
            assert!(state.add_nullification(&nullification));

            let Verify::Ready(ctx, proposal) = state.try_verify() else {
                panic!("verify context should exist");
            };
            assert_eq!(ctx.round.view(), child_view);
            assert_eq!(ctx.parent, (parent_view, parent_payload));
            assert_eq!(proposal, child_proposal);
        });
    }

    /// Builds a follower state at view 3 (RoundRobin with epoch 1 elects
    /// index 0, so signer index 1 follows) for ancestry-resolution tests.
    fn setup_follower_state(
        context: &mut deterministic::Context,
    ) -> (Fixture<ed25519::Scheme<PublicKey>>, TestState) {
        let namespace = b"ns".to_vec();
        let fixture = ed25519::fixture(context, &namespace, 4);
        let local_scheme = fixture.schemes[1].clone();
        let cfg = Config {
            scheme: local_scheme.clone(),
            elector: round_robin(&local_scheme),
            epoch: Epoch::new(1),
            view_retention: ViewDelta::new(10),
            leader_timeout: Duration::from_secs(10),
            certification_timeout: Duration::from_secs(10),
            timeout_retry: Duration::from_secs(30),
            skip_budget: local_scheme.participants().len() as u64,
        };
        let mut state = State::new(context.child("state"), cfg);
        state.set_genesis(test_genesis());
        (fixture, state)
    }

    #[test]
    fn resolution_requests_first_missing_view() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_follower_state(&mut context);
            let expected_leader = fixture.participants[0].clone();
            let (schemes, verifier) = (fixture.schemes, fixture.verifier);

            // Certify view 2, entering view 3.
            let skipped_view = View::new(2);
            let skipped_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), skipped_view),
                GENESIS_VIEW,
                Sha256Digest::from([88u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &skipped_proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);
            state.certified(skipped_view, true);
            let child_view = View::new(3);
            state.set_leader(child_view, None);
            assert_eq!(state.current_view(), child_view);

            // A proposal that skips the certified view requires its leader's
            // Nullification(2).
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                View::new(1),
                Sha256Digest::from([89u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Nullification,
                    target,
                }
                    if proposal == child_view
                        && view == skipped_view
                        && target == expected_leader
            ));

            // The leader's preferred notarization is already known and does
            // not provide the nullification this proposal needs. It must
            // neither permit a vote nor create a request loop in the same
            // round.
            let (added, _) = state.add_notarization(&notarization);
            assert!(!added);
            assert!(matches!(state.try_verify(), Verify::Wait));
        });
    }

    #[test]
    fn resolution_requests_uncertified_parent() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_follower_state(&mut context);
            let (schemes, verifier) = (fixture.schemes, fixture.verifier);

            // Track nullifications for views 1 and 2, entering view 3.
            let parent_view = View::new(1);
            let nullification_1 =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), parent_view));
            assert!(state.add_nullification(&nullification_1));
            let nullification_2 =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), View::new(2)));
            assert!(state.add_nullification(&nullification_2));
            let child_view = View::new(3);
            assert_eq!(state.current_view(), child_view);

            // The leader must hold a certificate for the parent it named.
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                parent_view,
                Sha256Digest::from([90u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Notarization,
                    ..
                }
                    if proposal == child_view
                        && view == parent_view
            ));

            // The leader's preferred covering nullification does not certify
            // the named parent, so it must neither permit a vote nor create a
            // same-round request loop.
            assert!(!state.add_nullification(&nullification_1));
            assert!(matches!(state.try_verify(), Verify::Wait));
        });
    }

    #[test]
    fn resolution_silent_for_parent_below_floor() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_follower_state(&mut context);
            let (schemes, verifier) = (fixture.schemes, fixture.verifier);

            // Finalize view 2, entering view 3.
            let finalized_view = View::new(2);
            let finalized_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), finalized_view),
                GENESIS_VIEW,
                Sha256Digest::from([91u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &finalized_proposal);
            let (added, _) = state.add_finalization(&finalization);
            assert!(added);
            let child_view = View::new(3);
            assert_eq!(state.current_view(), child_view);

            // A proposal built below the finalization floor is invalid and
            // draws no request. An honest proposer reaches this state only
            // while holding a nullification that same-term vote safety rules
            // out alongside our finalization. There is no honest peer to
            // converge with.
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                View::new(1),
                Sha256Digest::from([92u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));
            assert!(matches!(state.try_verify(), Verify::Wait));
        });
    }

    #[test]
    fn resolution_starts_at_first_gap_before_displaced_certificate() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_follower_state(&mut context);
            let (schemes, verifier) = (fixture.schemes, fixture.verifier);

            // Certify view 3 from gossip without covering views 1 and 2. A
            // notarization needs no ancestry. Certification advances the view.
            // Then track a nullification for view 4 to reach view 5 as a
            // follower.
            let displaced_view = View::new(3);
            let displaced_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), displaced_view),
                View::new(1),
                Sha256Digest::from([95u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &displaced_proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);
            state.certified(displaced_view, true);
            let nullification_4 =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), View::new(4)));
            assert!(state.add_nullification(&nullification_4));
            let child_view = View::new(5);
            assert_eq!(state.current_view(), child_view);

            // Repair starts at the first missing view, independently of the
            // displaced certificate above it.
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                View::new(1),
                Sha256Digest::from([96u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Nullification,
                    ..
                }
                    if proposal == child_view
                        && view == View::new(2)
            ));
        });
    }

    #[test]
    fn resolution_rearms_in_next_round() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_follower_state(&mut context);
            let (schemes, verifier) = (fixture.schemes, fixture.verifier);

            // Certify view 2 and request its missing nullification at view 3.
            let skipped_view = View::new(2);
            let skipped_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), skipped_view),
                GENESIS_VIEW,
                Sha256Digest::from([97u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &skipped_proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);
            state.certified(skipped_view, true);
            state.set_leader(View::new(3), None);
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(3)),
                View::new(1),
                Sha256Digest::from([98u8; 32]),
            );
            assert!(state.set_proposal(View::new(3), &child_proposal));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    view,
                    kind: Kind::Nullification,
                    ..
                } if view == skipped_view
            ));

            // Advance two views (we lead view 4, so a proposal there would
            // not be verified) and encounter the same gap again. The new
            // round must emit the request afresh.
            for view in 3..=4 {
                let nullification = build_nullification(
                    &verifier,
                    &schemes,
                    Rnd::new(Epoch::new(1), View::new(view)),
                );
                assert!(state.add_nullification(&nullification));
            }
            let retry_view = View::new(5);
            assert_eq!(state.current_view(), retry_view);
            let retry_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), retry_view),
                View::new(1),
                Sha256Digest::from([99u8; 32]),
            );
            assert!(state.set_proposal(retry_view, &retry_proposal));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Nullification,
                    ..
                }
                    if proposal == retry_view
                        && view == skipped_view
            ));
        });
    }

    #[test]
    fn resolution_does_not_wait_for_local_conflict() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_follower_state(&mut context);
            let (schemes, verifier) = (fixture.schemes, fixture.verifier);

            // Track a notarization for view 2 without certifying it.
            let skipped_view = View::new(2);
            let skipped_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), skipped_view),
                GENESIS_VIEW,
                Sha256Digest::from([100u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &skipped_proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);
            let child_view = View::new(3);
            assert!(state.enter_view(child_view));
            state.set_leader(child_view, None);

            // The leader's proposal is enough evidence to request the missing
            // view. No conflicting local certificate is required.
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                View::new(1),
                Sha256Digest::from([101u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Nullification,
                    ..
                }
                    if proposal == child_view
                        && view == skipped_view
            ));

            // Certification does not duplicate the still-active request.
            state.certified(skipped_view, true);
            assert!(matches!(state.try_verify(), Verify::Wait));
        });
    }

    #[test]
    fn resolution_requests_named_parent_with_term_cover() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            // Stable leaders use three-view terms. A nullification covers the
            // rest of its term. The covering certificate for a parent may sit
            // at an earlier view.
            let (fixture, mut state) = setup_state(&mut context, 4, 1, 10, 3, 4);
            let (schemes, verifier) = (fixture.schemes, fixture.verifier);

            // A nullification at view 1 covers views 1..=3 and advances to
            // the next term start (view 4).
            let nullification_1 =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), View::new(1)));
            assert!(state.add_nullification(&nullification_1));
            let child_view = View::new(4);
            assert_eq!(state.current_view(), child_view);

            // A proposal built on covered, uncertified view 2 asks its leader
            // for that named parent.
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                View::new(2),
                Sha256Digest::from([102u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Notarization,
                    ..
                }
                    if proposal == child_view
                        && view == View::new(2)
            ));
        });
    }

    #[test]
    fn resolution_requests_absent_certificate() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (fixture, mut state) = setup_follower_state(&mut context);
            let (schemes, verifier) = (fixture.schemes, fixture.verifier);

            // Certify view 1 and move into view 3 with nothing for view 2.
            let parent_view = View::new(1);
            let parent_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), parent_view),
                GENESIS_VIEW,
                Sha256Digest::from([93u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &parent_proposal);
            let (added, _) = state.add_notarization(&notarization);
            assert!(added);
            state.certified(parent_view, true);
            let child_view = View::new(3);
            assert!(state.enter_view(child_view));
            state.set_leader(child_view, None);

            // The proposal identifies the leader that must hold the missing
            // certificate even when we hold no conflicting evidence.
            let child_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), child_view),
                parent_view,
                Sha256Digest::from([94u8; 32]),
            );
            assert!(state.set_proposal(child_view, &child_proposal));
            assert!(matches!(
                state.try_verify(),
                Verify::Resolve {
                    proposal,
                    view,
                    kind: Kind::Nullification,
                    ..
                }
                    if proposal == child_view
                        && view == View::new(2)
            ));
        });
    }

    #[test]
    fn only_notarize_before_nullify() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture { schemes, .. } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(5),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());
            let view = state.current_view();

            // Set proposal
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), view),
                GENESIS_VIEW,
                Sha256Digest::from([1u8; 32]),
            );
            state.set_proposal(view, &proposal);

            // We should not want to verify (already timeout)
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(view));

            // Timeout path emits a first-attempt nullify.
            let (retry, _) = state
                .construct_nullify(view, TimeoutReason::LeaderTimeout)
                .expect("timeout nullify should exist");
            assert!(!retry);

            // Attempt to notarize after timeout
            assert!(state.construct_notarize(view).is_none());
        });
    }

    #[test]
    fn nullification_skips_to_next_term_start() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(5)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(20),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            // We start in view 1 (first view of term [1,5]).
            assert_eq!(state.current_view(), View::new(1));

            // Nullify view 1: should skip to view 6 (start of next term [6,10]).
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), View::new(1)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(
                state.current_view(),
                View::new(6),
                "nullification in term should skip to next term start"
            );
        });
    }

    #[test]
    fn nullification_at_term_end_skips_correctly() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(3)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(20),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            // Term [1,3]. Advance to view 3 via finalization of view 1 and 2.
            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([10u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal_v1);
            state.add_finalization(&finalization);
            assert_eq!(state.current_view(), View::new(2));

            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(2)),
                View::new(1),
                Sha256Digest::from([11u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal_v2);
            state.add_finalization(&finalization);
            assert_eq!(state.current_view(), View::new(3));

            // Nullify view 3 (last view of term [1,3]). Should go to view 4 (start of [4,6]).
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), View::new(3)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(
                state.current_view(),
                View::new(4),
                "nullification at term end should advance to next term start"
            );
        });
    }

    #[test]
    fn term_length_one_nullification_advances_by_one() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin(&schemes[0]),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(10),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            assert_eq!(state.current_view(), View::new(1));

            // With term_length=1, nullification should advance by exactly 1.
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), View::new(1)));
            assert!(state.add_nullification(&nullification));
            assert_eq!(
                state.current_view(),
                View::new(2),
                "term_length=1 should advance by exactly one view"
            );
        });
    }

    #[test]
    fn term_safety_blocks_finalize_after_nullify() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(5)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(20),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            // View 1, first view of term [1,5].
            let view = state.current_view();
            assert_eq!(view, View::new(1));

            // Emit a timeout nullify vote for view 1.
            let (was_retry, _) = state
                .construct_nullify(view, TimeoutReason::LeaderTimeout)
                .expect("timeout nullify should exist");
            assert!(!was_retry);

            // View 1 notarizes and certifies (without finalizing), advancing
            // us to view 2 in the same term.
            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(1), view),
                GENESIS_VIEW,
                Sha256Digest::from([42u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal_v1);
            assert!(state.add_notarization(&notarization).0);
            state.certified(view, true);
            assert_eq!(state.current_view(), View::new(2));

            // View 2 is certified in the same term. Without an observed
            // finalization at or above the nullified view, the earlier local
            // nullify prevents a later finalize vote in the term.
            let view = View::new(2);
            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(1), view),
                View::new(1),
                Sha256Digest::from([43u8; 32]),
            );
            assert!(state.set_proposal(view, &proposal_v2));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(view));

            let notarization = build_notarization(&verifier, &schemes, &proposal_v2);
            assert!(state.add_notarization(&notarization).0);
            state.certified(view, true);

            assert!(
                state.construct_finalize(view).is_none(),
                "should not finalize a later view after nullifying in same term"
            );

            // The finalization for view 1 arrives late (e.g., selectively
            // withheld). Observing it unblocks the finalize vote for view 2.
            let finalization = build_finalization(&verifier, &schemes, &proposal_v1);
            state.add_finalization(&finalization);
            assert!(
                state.construct_finalize(view).is_some(),
                "late-arriving finalization at the nullified view should unblock the finalize vote"
            );
        });
    }

    #[test]
    fn same_term_nullify_does_not_block_notarize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(5)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(20),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            let view = state.current_view();
            let (was_retry, _) = state
                .construct_nullify(view, TimeoutReason::LeaderTimeout)
                .expect("timeout nullify should exist");
            assert!(!was_retry);

            // View 1 notarizes and certifies (no finalization is observed, so
            // a hypothetical notarize gate would still be blocked), advancing
            // us to view 2 in the same term.
            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(1), view),
                GENESIS_VIEW,
                Sha256Digest::from([42u8; 32]),
            );
            let notarization = build_notarization(&verifier, &schemes, &proposal_v1);
            assert!(state.add_notarization(&notarization).0);
            state.certified(view, true);
            assert_eq!(state.current_view(), View::new(2));

            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(2)),
                View::new(1),
                Sha256Digest::from([43u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal_v2));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(View::new(2)));

            assert!(
                state.construct_notarize(View::new(2)).is_some(),
                "same-term nullify should not block later notarize votes"
            );
        });
    }

    #[test]
    fn recovered_parent_finalization_allows_same_term_child_finalize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                1,
                20,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(0),
                4,
            );
            assert!(state.enter_view(View::new(2)));

            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(2)),
                View::new(1),
                Sha256Digest::from([44u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal_v2));

            let notarization = build_notarization(&verifier, &schemes, &proposal_v2);
            assert!(state.add_notarization(&notarization).0);
            state.certified(View::new(2), true);

            assert!(state.construct_finalize(View::new(2)).is_none());

            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([45u8; 32]),
            );
            let finalization_v1 = build_finalization(&verifier, &schemes, &proposal_v1);
            state.add_finalization(&finalization_v1);

            assert!(state.construct_finalize(View::new(2)).is_some());
        });
    }

    #[test]
    fn certified_child_without_parent_anchor_cannot_finalize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                0,
                1,
                20,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(0),
                4,
            );

            // Construct a defensive state the actor cannot persist: live
            // child certification is dispatched only after its parent anchor's
            // journal section has synced. The test bypasses that ordering to
            // prove the state-level finalize gate stays closed.
            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([50u8; 32]),
            );
            let notarization_v1 = build_notarization(&verifier, &schemes, &proposal_v1);
            assert!(state.add_notarization(&notarization_v1).0);

            // Replay the child's certification directly, without the parent
            // precheck that guards the production dispatch path.
            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(2)),
                View::new(1),
                Sha256Digest::from([51u8; 32]),
            );
            assert!(state.set_proposal(View::new(2), &proposal_v2));
            let notarization_v2 = build_notarization(&verifier, &schemes, &proposal_v2);
            assert!(state.add_notarization(&notarization_v2).0);
            state.certified(View::new(2), true);

            assert!(
                state.construct_finalize(View::new(2)).is_none(),
                "finalize must wait for the parent's explicit certification anchor"
            );

            // Supplying the missing parent anchor restores the valid state.
            state.certified(View::new(1), true);
            assert!(
                state.construct_finalize(View::new(2)).is_some(),
                "finalize should proceed once the parent is explicitly certified"
            );
        });
    }

    #[test]
    fn replay_restores_term_nullify_tracking_for_term_safety() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(5)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(20),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };

            // Helper that prepares a locally finalized parent at view 1 and a
            // certified child at view 2 within the same term.
            let build_finalizable_view_2 = |state: &mut State<_, _, _, _>| {
                let proposal_v1 = Proposal::new(
                    Rnd::new(Epoch::new(1), View::new(1)),
                    GENESIS_VIEW,
                    Sha256Digest::from([98u8; 32]),
                );
                assert!(state.set_proposal(View::new(1), &proposal_v1));
                assert!(matches!(state.try_verify(), Verify::Ready(..)));
                assert!(state.verified(View::new(1)));
                let notarization_v1 = build_notarization(&verifier, &schemes, &proposal_v1);
                assert!(state.add_notarization(&notarization_v1).0);
                state.certified(View::new(1), true);
                assert!(state.construct_finalize(View::new(1)).is_some());

                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(1), View::new(2)),
                    View::new(1),
                    Sha256Digest::from([99u8; 32]),
                );
                assert!(state.set_proposal(View::new(2), &proposal));

                let notarization = build_notarization(&verifier, &schemes, &proposal);
                assert!(state.add_notarization(&notarization).0);
                state.certified(View::new(2), true);
            };

            // Baseline: without replayed nullify, finalization is allowed at view 2.
            let mut baseline = State::new(context.child("baseline"), cfg);
            baseline.set_genesis(test_genesis());
            build_finalizable_view_2(&mut baseline);
            assert!(
                baseline.construct_finalize(View::new(2)).is_some(),
                "finalize should be allowed without prior nullify"
            );

            // Restarted state: replay local nullify at view 1, then restore the
            // same certified suffix via replay/local certification artifacts.
            let mut restarted = State::new(
                context.child("restarted"),
                Config {
                    scheme: schemes[0].clone(),
                    elector: round_robin_with_term(
                        &schemes[0],
                        TermLength::new(NZU32!(5)),
                        NZDuration!(Duration::from_secs(4)),
                        ViewDelta::new(0),
                    ),
                    epoch: Epoch::new(1),
                    view_retention: ViewDelta::new(20),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: schemes[0].participants().len() as u64,
                },
            );
            restarted.set_genesis(test_genesis());
            let nullify =
                Nullify::sign::<Sha256Digest>(&schemes[0], Rnd::new(Epoch::new(1), View::new(1)))
                    .expect("nullify");
            restarted.replay(&Vote::Nullify(nullify));

            let proposal_v1 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([98u8; 32]),
            );
            let local_notarize_v1 =
                Notarize::sign(&schemes[0], proposal_v1.clone()).expect("local notarize");
            restarted.replay(&Vote::Notarize(local_notarize_v1));
            let notarization_v1 = build_notarization(&verifier, &schemes, &proposal_v1);
            assert!(restarted.add_notarization(&notarization_v1).0);
            restarted.certified(View::new(1), true);

            let proposal_v2 = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(2)),
                View::new(1),
                Sha256Digest::from([99u8; 32]),
            );
            assert!(restarted.set_proposal(View::new(2), &proposal_v2));
            let notarization_v2 = build_notarization(&verifier, &schemes, &proposal_v2);
            assert!(restarted.add_notarization(&notarization_v2).0);
            restarted.certified(View::new(2), true);

            assert!(
                restarted.construct_finalize(View::new(2)).is_none(),
                "replayed nullify should restore term-safety lock after restart"
            );
        });
    }

    #[test]
    fn pruned_inert_nullify_does_not_block_finalize() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(20)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(2),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context.child("state"), cfg);
            state.set_genesis(test_genesis());

            let (was_retry, nullify) = state
                .construct_nullify(View::new(1), TimeoutReason::LeaderTimeout)
                .expect("timeout nullify should exist");
            assert!(!was_retry);
            let nullify_artifact = Vote::Nullify(nullify);

            let finalized_view = View::new(10);
            let finalized_proposal = Proposal::new(
                Rnd::new(Epoch::new(1), finalized_view),
                GENESIS_VIEW,
                Sha256Digest::from([10u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &finalized_proposal);
            state.add_finalization(&finalization);
            assert_eq!(state.last_finalized(), finalized_view);
            assert_eq!(state.min_active(), View::new(8));

            let removed = state.prune();
            assert!(removed.contains(&View::new(1)));

            let certify_view = |state: &mut TestState| {
                let view = View::new(11);
                let proposal = Proposal::new(
                    Rnd::new(Epoch::new(1), view),
                    finalized_view,
                    Sha256Digest::from([11u8; 32]),
                );
                assert!(state.set_proposal(view, &proposal));
                assert!(matches!(state.try_verify(), Verify::Ready(..)));
                assert!(state.verified(view));

                let notarization = build_notarization(&verifier, &schemes, &proposal);
                assert!(state.add_notarization(&notarization).0);
                state.certified(view, true);
                view
            };

            let view = certify_view(&mut state);

            // The finalization at view 10 covers the nullify at view 1, so the
            // finalize vote is unblocked (and pruning the nullified round must
            // not resurrect the block). Lock-relevant nullify votes are always
            // above last_finalized and thus above min_active, so pruning can
            // never remove an active lock.
            assert!(
                state.construct_finalize(view).is_some(),
                "inert same-term nullify must not block finalize after pruning"
            );

            let mut restarted = State::new(
                context.child("restarted"),
                Config {
                    scheme: schemes[0].clone(),
                    elector: round_robin_with_term(
                        &schemes[0],
                        TermLength::new(NZU32!(20)),
                        NZDuration!(Duration::from_secs(4)),
                        ViewDelta::new(0),
                    ),
                    epoch: Epoch::new(1),
                    view_retention: ViewDelta::new(2),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                    skip_budget: schemes[0].participants().len() as u64,
                },
            );
            restarted.set_genesis(test_genesis());
            restarted.replay(&nullify_artifact);
            restarted.add_finalization(&finalization);
            assert_eq!(restarted.last_finalized(), finalized_view);

            let view = certify_view(&mut restarted);
            assert!(
                restarted.construct_finalize(view).is_some(),
                "replayed inert nullify must remain inert after restart"
            );
        });
    }

    #[test]
    fn term_safety_allows_finalize_in_new_term_after_nullify() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(3)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(20),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            // Vote to nullify in term [1,3], activating the term safety lock.
            let view1 = View::new(1);
            let (was_retry, _) = state
                .construct_nullify(view1, TimeoutReason::LeaderTimeout)
                .expect("timeout nullify should exist");
            assert!(!was_retry);

            // Receive nullification certificate for view 1 and skip to next term start (view 4).
            let nullification =
                build_nullification(&verifier, &schemes, Rnd::new(Epoch::new(1), view1));
            assert!(state.add_nullification(&nullification));
            assert_eq!(state.current_view(), View::new(4));

            // Build, verify, notarize, and certify view 4 (term [4,6]).
            let view4 = View::new(4);
            let proposal_v4 = Proposal::new(
                Rnd::new(Epoch::new(1), view4),
                GENESIS_VIEW,
                Sha256Digest::from([55u8; 32]),
            );
            state.set_proposal(view4, &proposal_v4);
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(view4));

            let notarization = build_notarization(&verifier, &schemes, &proposal_v4);
            state.add_notarization(&notarization);
            state.certified(view4, true);

            // Finalization in a different term should not be blocked by the lock.
            assert!(
                state.construct_finalize(view4).is_some(),
                "finalize should be allowed in a new term after prior-term nullify"
            );
        });
    }

    #[test]
    fn same_leader_within_term() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let namespace = b"ns".to_vec();
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, &namespace, 4);
            let cfg = Config {
                scheme: schemes[0].clone(),
                elector: round_robin_with_term(
                    &schemes[0],
                    TermLength::new(NZU32!(3)),
                    NZDuration!(Duration::from_secs(4)),
                    ViewDelta::new(0),
                ),
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(20),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
                skip_budget: schemes[0].participants().len() as u64,
            };
            let mut state = State::new(context, cfg);
            state.set_genesis(test_genesis());

            // View 1 is in term [1,3]. Get its leader.
            let leader_v1 = state.leader_index(View::new(1)).unwrap();

            // Advance to view 2 via finalization.
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(1)),
                GENESIS_VIEW,
                Sha256Digest::from([10u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal);
            state.add_finalization(&finalization);
            assert_eq!(state.current_view(), View::new(2));

            let leader_v2 = state.leader_index(View::new(2)).unwrap();
            assert_eq!(
                leader_v1, leader_v2,
                "views within the same term should have the same leader"
            );

            // Advance to view 3.
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(2)),
                View::new(1),
                Sha256Digest::from([11u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal);
            state.add_finalization(&finalization);
            assert_eq!(state.current_view(), View::new(3));

            let leader_v3 = state.leader_index(View::new(3)).unwrap();
            assert_eq!(
                leader_v1, leader_v3,
                "last view in same term should have the same leader"
            );

            // Advance to view 4 (new term [4,6]).
            let proposal = Proposal::new(
                Rnd::new(Epoch::new(1), View::new(3)),
                View::new(2),
                Sha256Digest::from([12u8; 32]),
            );
            let finalization = build_finalization(&verifier, &schemes, &proposal);
            state.add_finalization(&finalization);
            assert_eq!(state.current_view(), View::new(4));

            // Leader of view 4 may differ since it's a new term (depends on election).
            // Just verify the leader is set.
            assert!(state.leader_index(View::new(4)).is_some());
        });
    }

    #[test]
    fn stateless_recovery_skips_signature_decoding() {
        deterministic::Runner::default().start(|mut context| async move {
            // A local timeout passes the journal ownership check.
            let (_, mut state) = setup_state_with(
                &mut context,
                4,
                0,
                1,
                20,
                TermLength::ONE,
                ViewDelta::zero(),
                4,
            );
            let (_, mut vote) = state
                .construct_nullify(state.current_view(), TimeoutReason::LeaderTimeout)
                .unwrap();

            // Forcing this signature during replay would fail.
            vote.attestation.signature =
                certificate::mocks::malformed::<ed25519::Scheme<PublicKey>>();
            assert_eq!(state.recover_artifact(&Artifact::Nullify(vote)), None);
        });
    }

    #[test]
    fn post_restart_nullify_retry_reuses_replayed_signature_without_burning_slot() {
        let runtime = deterministic::Runner::default();
        runtime.start(|context| async move {
            // Give each validator a fresh signing tree.
            let namespace = b"ns".to_vec();
            let mut rng_before = TestRng::new(42);
            let Fixture {
                schemes: schemes_before,
                ..
            } = wots_c::fixture::<WotsCBlake3W16, TreeLayout<2, 3>, _>(
                &mut rng_before,
                &namespace,
                4,
            );

            // Recreate the same validator keys with the signing slot reset to zero.
            let mut rng_after = TestRng::new(42);
            let Fixture {
                schemes: schemes_after,
                ..
            } = wots_c::fixture::<WotsCBlake3W16, TreeLayout<2, 3>, _>(
                &mut rng_after,
                &namespace,
                4,
            );

            // Keep the epoch and timeout schedule fixed across the restart.
            let make_cfg = |scheme: wots_c::Scheme<_, WotsCBlake3W16, TreeLayout<2, 3>>| Config {
                elector: round_robin(&scheme),
                skip_budget: scheme.participants().len() as u64,
                scheme,
                epoch: Epoch::new(1),
                view_retention: ViewDelta::new(20),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_secs(3),
            };

            // Start validator 0 at genesis so the same view can be replayed.
            let mut before = State::<_, _, _, Sha256Digest>::new(
                context.child("before"),
                make_cfg(schemes_before[0].clone()),
            );
            before.set_genesis(test_genesis());

            // The first timeout spends slot 0.
            let view = before.current_view();
            let (is_retry, first_nullify) = before
                .construct_nullify(view, TimeoutReason::LeaderTimeout)
                .expect("the first timeout must produce a nullify vote");
            assert!(!is_retry);
            assert_eq!(schemes_before[0].next_slot(), Some(1));

            // Restore both the next signing slot and the signed vote from the same artifact.
            let mut after = State::<_, _, _, Sha256Digest>::new(
                context.child("after"),
                make_cfg(schemes_after[0].clone()),
            );
            after.set_genesis(test_genesis());
            let artifact = Artifact::Nullify(first_nullify.clone());
            assert_eq!(after.recover_artifact(&artifact), Some(0));
            after.replay(&Vote::Nullify(first_nullify.clone()));
            assert_eq!(schemes_after[0].next_slot(), Some(1));

            // The first retry after replay must reuse the vote without spending slot 1.
            let (is_retry_after, retry_nullify) = after
                .construct_nullify(view, TimeoutReason::Retry)
                .expect("the retry must return the replayed nullify vote");
            assert!(is_retry_after);
            assert_eq!(retry_nullify, first_nullify);
            assert_eq!(schemes_after[0].next_slot(), Some(1));
        });
    }

    #[test]
    fn verifier_timeout_advances_to_retry_deadline() {
        let runtime = deterministic::Runner::default();
        runtime.start(|context| async move {
            // A verifier knows the committee roots but has no signing key.
            let namespace = b"ns".to_vec();
            let mut rng = TestRng::new(43);
            let Fixture { verifier, .. } =
                wots_c::fixture::<WotsCBlake3W16, TreeLayout<2, 3>, _>(&mut rng, &namespace, 4);

            // Give the leader timeout and retry interval distinct lengths.
            let mut state = State::<_, _, _, Sha256Digest>::new(
                context.child("verifier"),
                Config {
                    elector: round_robin(&verifier),
                    skip_budget: verifier.participants().len() as u64,
                    scheme: verifier,
                    epoch: Epoch::new(1),
                    view_retention: ViewDelta::new(20),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    timeout_retry: Duration::from_secs(3),
                },
            );
            state.set_genesis(test_genesis());

            // Use the leader deadline as the reference for the retry delay.
            let view = state.current_view();
            let (first_deadline, first_reason) = state.next_timeout();
            assert_eq!(first_reason, TimeoutReason::LeaderTimeout);

            // At the deadline the verifier has no nullify vote to send.
            context.sleep(Duration::from_secs(1)).await;
            assert!(state.construct_nullify(view, first_reason).is_none());

            // Even without a signature, the next poll must wait a full retry interval.
            let (retry_deadline, retry_reason) = state.next_timeout();
            assert_eq!(retry_reason, TimeoutReason::Retry);
            assert_eq!(retry_deadline, first_deadline + Duration::from_secs(3));
        });
    }

    /// Returns a history's commitments and whether it is anchored.
    fn parts(history: History<Sha256Digest>) -> (Vec<Sha256Digest>, bool) {
        (history.commitments().to_vec(), history.is_anchored())
    }

    /// Without local votes, a history holds the commitments above the highest view below its tip
    /// with no certificate, as a suffix. It is anchored once every link down to genesis is held,
    /// and a finalized candidate becomes its anchor.
    #[test]
    fn history_holds_commitments_above_first_gap() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 9, 10, 1, 4);

            // Build a chain of four proposals on genesis and notarize only the newest.
            let chain: Vec<_> = (1..=4)
                .map(|view| fetch_proposal(view, view - 1, view as u8))
                .collect();
            let payloads: Vec<_> = chain.iter().map(|proposal| proposal.payload).collect();
            let candidate = chain.last().unwrap();
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, candidate))
                    .0
            );

            // Each certificate that arrives extends the suffix down by one commitment. The
            // certification history leaves out the candidate.
            for missing in [3, 2, 1] {
                assert_eq!(
                    parts(state.parent_history(candidate.view())),
                    (payloads[missing..].to_vec(), false)
                );
                assert_eq!(
                    parts(state.certification_history(candidate.view())),
                    (payloads[missing..3].to_vec(), false)
                );
                let proposal = &chain[missing - 1];
                assert!(
                    state
                        .add_notarization(&build_notarization(&verifier, &schemes, proposal))
                        .0
                );
            }

            // With every link down to genesis held, both histories are anchored.
            let complete: Vec<_> = std::iter::once(test_genesis()).chain(payloads).collect();
            assert_eq!(
                parts(state.parent_history(candidate.view())),
                (complete.clone(), true)
            );
            assert_eq!(
                parts(state.certification_history(candidate.view())),
                (complete[..4].to_vec(), true)
            );

            // Finalizing the candidate makes it the anchor.
            assert!(
                state
                    .add_finalization(&build_finalization(&verifier, &schemes, candidate))
                    .0
            );
            assert_eq!(
                parts(state.parent_history(candidate.view())),
                (vec![candidate.payload], true)
            );
            assert_eq!(
                parts(state.certification_history(candidate.view())),
                (vec![], true)
            );
        });
    }

    /// A history follows each proposal's named parent past a notarized sibling, anchors at the
    /// finalized view after pruning, and is empty for a request parent below the finalized view.
    #[test]
    fn history_follows_selected_links_to_finalized_anchor() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 9, 0, 1, 4);

            // Notarize an anchor and a sibling on genesis, and a parent built on the anchor.
            let anchor = fetch_proposal(1, 0, 11);
            let sibling = fetch_proposal(2, 0, 12);
            let parent = fetch_proposal(3, 1, 13);
            for proposal in [&anchor, &sibling, &parent] {
                assert!(
                    state
                        .add_notarization(&build_notarization(&verifier, &schemes, proposal))
                        .0
                );
            }

            // The parent names the anchor, so the notarized sibling between them is skipped.
            assert_eq!(
                parts(state.parent_history(parent.view())),
                (vec![test_genesis(), anchor.payload, parent.payload], true)
            );

            // A finalization becomes the anchor, and pruning below it changes nothing.
            assert!(
                state
                    .add_finalization(&build_finalization(&verifier, &schemes, &anchor))
                    .0
            );
            state.prune();
            assert_eq!(
                parts(state.parent_history(parent.view())),
                (vec![anchor.payload, parent.payload], true)
            );

            // A request parent below the finalized view selects nothing.
            assert!(
                state
                    .add_finalization(&build_finalization(&verifier, &schemes, &parent))
                    .0
            );
            assert_eq!(parts(state.parent_history(anchor.view())), (vec![], false));
        });
    }

    /// Proposals this node built and voted for on uncertified parents join the history. With no
    /// certificate at either view, the history is still anchored at genesis.
    #[test]
    fn history_includes_optimistic_local_proposals() {
        deterministic::Runner::default().start(|mut context| async move {
            let (_, mut state) = setup_state_with(
                &mut context,
                4,
                2,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // This node proposes and votes at view 1, and the optimistic child builds on it.
            let first = propose_and_notarize_view1(&mut state, 21);
            let next = state
                .try_propose()
                .expect("optimistic child must be ready")
                .into_context();
            assert_eq!(
                parts(state.parent_history(next.parent.0)),
                (vec![test_genesis(), first.payload], true)
            );

            // Building on the uncertified parent records the parent payload the vote rests on.
            let second = fetch_proposal(2, 1, 22);
            assert!(state.proposed(&next, second.payload));
            assert_eq!(
                state.views.get(&second.view()).unwrap().verifying(),
                Some(&(second.clone(), next.parent.1))
            );
            assert!(state.construct_notarize(second.view()).is_some());
            assert!(!state.has_notarization(first.view()));
            assert!(!state.has_notarization(second.view()));
            assert_eq!(
                parts(state.parent_history(second.view())),
                (vec![test_genesis(), first.payload, second.payload], true)
            );
        });
    }

    /// Checks that a notarization, or a finalization when `finalized`, that replaces a voted
    /// ancestor stops the history above it.
    fn check_history_stops_at_replaced_ancestor(finalized: bool) {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // This node verifies and votes for an ancestor and a parent built on it.
            let ancestor = fetch_proposal(1, 0, 140);
            let parent = fetch_proposal(2, 1, 141);
            for (proposal, parent_payload) in
                [(&ancestor, test_genesis()), (&parent, ancestor.payload)]
            {
                // Verification binds each proposal to its parent's payload.
                assert!(state.set_proposal(proposal.view(), proposal));
                let Verify::Ready(context, verifying) = state.try_verify() else {
                    panic!("optimistic proposal must be ready");
                };
                assert_eq!(verifying, *proposal);
                assert_eq!(context.parent, (proposal.parent, parent_payload));
                assert!(state.verified(proposal.view()));

                // A verified proposal joins the history only once this node votes for it.
                assert_eq!(
                    parts(state.parent_history(proposal.view())),
                    (vec![], false)
                );
                assert!(state.construct_notarize(proposal.view()).is_some());
            }

            // Both votes form a history anchored at genesis.
            assert_eq!(
                parts(state.parent_history(parent.view())),
                (vec![test_genesis(), ancestor.payload, parent.payload], true)
            );

            // The other quorum can select a different ancestor without our vote.
            let selected = fetch_proposal(1, 0, 142);
            let quorum = [schemes[0].clone(), schemes[2].clone(), schemes[3].clone()];
            if finalized {
                assert!(
                    state
                        .add_finalization(&build_finalization(&verifier, &quorum, &selected))
                        .0
                );
            } else {
                assert!(
                    state
                        .add_notarization(&build_notarization(&verifier, &quorum, &selected))
                        .0
                );
            }

            // The parent's vote rests on the replaced ancestor, so the history stops above
            // the certificate.
            assert_eq!(
                parts(state.parent_history(parent.view())),
                (vec![parent.payload], false)
            );
        });
    }

    /// A notarization of another proposal at a voted ancestor's view stops the history above it.
    #[test]
    fn history_stops_at_replaced_ancestor() {
        check_history_stops_at_replaced_ancestor(false);
    }

    /// A finalization of another proposal at a voted ancestor's view stops the history above it.
    #[test]
    fn history_stops_at_finalized_replacement() {
        check_history_stops_at_replaced_ancestor(true);
    }

    /// A local vote stays in the history when a notarization of the ancestor it was verified
    /// against arrives, and a finalization of that ancestor becomes the anchor.
    #[test]
    fn history_rests_local_votes_on_matching_certificate() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // This node verifies and votes for an ancestor and a parent built on it.
            let ancestor = fetch_proposal(1, 0, 150);
            let parent = fetch_proposal(2, 1, 151);
            for proposal in [&ancestor, &parent] {
                assert!(state.set_proposal(proposal.view(), proposal));
                assert!(matches!(state.try_verify(), Verify::Ready(..)));
                assert!(state.verified(proposal.view()));
                assert!(state.construct_notarize(proposal.view()).is_some());
            }

            // The quorum notarizes the ancestor this node voted for, so the vote above it
            // still rests on the selected branch.
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &ancestor))
                    .0
            );
            assert_eq!(
                parts(state.parent_history(parent.view())),
                (vec![test_genesis(), ancestor.payload, parent.payload], true)
            );

            // Finalizing that ancestor makes it the anchor of the same history.
            assert!(
                state
                    .add_finalization(&build_finalization(&verifier, &schemes, &ancestor))
                    .0
            );
            assert_eq!(
                parts(state.parent_history(parent.view())),
                (vec![ancestor.payload, parent.payload], true)
            );
        });
    }

    /// A replayed vote identifies the selected tip. Without its parent binding,
    /// the walk includes the tip and stops there unless the parent is genesis.
    #[test]
    fn history_stops_at_replayed_vote_without_binding() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // Three proposals form a chain on genesis.
            let ancestor = fetch_proposal(1, 0, 144);
            let parent = fetch_proposal(2, 1, 145);
            let child = fetch_proposal(3, 2, 146);

            // A replayed vote on genesis needs no recorded binding.
            let vote = Notarize::sign(&schemes[1], ancestor.clone()).unwrap();
            state.replay(&Vote::Notarize(vote));
            assert_eq!(
                parts(state.parent_history(ancestor.view())),
                (vec![test_genesis(), ancestor.payload], true)
            );

            // Replay binds a vote to its parent round's proposal while that round holds no
            // certificate.
            let vote = Notarize::sign(&schemes[1], parent.clone()).unwrap();
            state.replay(&Vote::Notarize(vote));
            assert_eq!(
                parts(state.parent_history(parent.view())),
                (vec![test_genesis(), ancestor.payload, parent.payload], true)
            );

            // A certificate in the parent round prevents replay from recovering
            // the binding below the vote.
            let notarization = build_notarization(&verifier, &schemes, &parent);
            assert!(state.add_notarization(&notarization).0);
            let vote = Notarize::sign(&schemes[1], child.clone()).unwrap();
            state.replay(&Vote::Notarize(vote));
            assert_eq!(
                parts(state.parent_history(child.view())),
                (vec![child.payload], false)
            );

            // The vote's own certificate restores the link. Below it only certificates count.
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &child))
                    .0
            );
            assert_eq!(
                parts(state.parent_history(child.view())),
                (vec![parent.payload, child.payload], false)
            );
        });
    }

    #[test]
    fn history_keeps_the_parent_bound_by_a_replayed_successor() {
        deterministic::Runner::default().start(|mut context| async move {
            // A follower votes twice above the last certificate before restarting.
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut live,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );
            let mut journal = certified_chain(&mut live, &verifier, &schemes, 1);
            let two = fetch_proposal(2, 1, 2);
            let three = fetch_proposal(3, 2, 3);
            journal.push(journaled_vote(&mut live, &two));
            journal.push(journaled_vote(&mut live, &three));
            let mut state = replayed_state(context.child("restart"), schemes[1].clone(), &journal);

            // Vote 3 selects vote 2. The certificate at 1 may have displaced
            // the payload that vote 2 depended on.
            let four = fetch_proposal(4, 3, 4);
            assert!(state.set_proposal(four.view(), &four));
            let Verify::Ready(request, _) = state.try_verify() else {
                panic!("the replayed votes must allow optimistic verification");
            };
            assert_eq!(request.parent, (three.view(), three.payload));
            assert_eq!(
                parts(state.parent_history(request.parent.0)),
                (vec![two.payload, three.payload], false)
            );

            // A competing certificate cannot supply the parent selected by vote 3.
            let rival = fetch_proposal(2, 1, 44);
            let quorum = [schemes[0].clone(), schemes[2].clone(), schemes[3].clone()];
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &quorum, &rival))
                    .0
            );
            assert_eq!(
                parts(state.parent_history(three.view())),
                (vec![three.payload], false)
            );
        });
    }

    /// This node's vote leaves the history once a conflicting proposal arrives at its view, and a
    /// notarization selects the conflicting proposal even after this node declines to certify it.
    #[test]
    fn history_uses_only_unequivocated_votes_and_certificates() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                2,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // This node's own vote at view 1 forms a history anchored at genesis.
            let local = propose_and_notarize_view1(&mut state, 61);
            assert_eq!(
                parts(state.parent_history(local.view())),
                (vec![test_genesis(), local.payload], true)
            );

            // A conflicting proposal at the view leaves no unequivocated local vote.
            let selected = fetch_proposal(1, 0, 62);
            assert!(!state.set_proposal(selected.view(), &selected));
            assert_eq!(parts(state.parent_history(local.view())), (vec![], false));

            // A certificate selects its proposal, even after this node rejects certifying it.
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &schemes, &selected))
                    .0
            );
            state.certified(selected.view(), false);
            assert_eq!(
                parts(state.parent_history(selected.view())),
                (vec![test_genesis(), selected.payload], true)
            );
        });
    }

    /// Consecutive views that re-propose one payload contribute one commitment to parent and
    /// certification histories, while a payload repeated after a distinct one counts again.
    #[test]
    fn history_collapses_only_consecutive_reproposals() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 9, 10, 1, 4);

            // Notarize a chain where view 2 re-proposes view 1 and view 4 repeats that payload
            // after a distinct one.
            let first = fetch_proposal(1, 0, 41);
            let repeated = fetch_proposal(2, 1, 41);
            let distinct = fetch_proposal(3, 2, 42);
            let nonconsecutive = fetch_proposal(4, 3, 41);
            for proposal in [&first, &repeated, &distinct, &nonconsecutive] {
                assert!(
                    state
                        .add_notarization(&build_notarization(&verifier, &schemes, proposal))
                        .0
                );
            }

            // Only the consecutive re-proposal collapses.
            assert_eq!(
                parts(state.parent_history(repeated.view())),
                (vec![test_genesis(), first.payload], true)
            );
            assert_eq!(
                parts(state.parent_history(nonconsecutive.view())),
                (
                    vec![
                        test_genesis(),
                        first.payload,
                        distinct.payload,
                        nonconsecutive.payload
                    ],
                    true
                )
            );

            // A candidate is left out before re-proposals collapse, so a candidate that
            // re-proposes its parent keeps the parent's commitment.
            assert_eq!(
                parts(state.certification_history(repeated.view())),
                (vec![test_genesis(), first.payload], true)
            );
            assert_eq!(
                parts(state.certification_history(nonconsecutive.view())),
                (vec![test_genesis(), first.payload, distinct.payload], true)
            );
        });
    }

    /// A long run of views that re-propose one payload contributes one commitment, also when a
    /// view inside the run is the finalized anchor.
    #[test]
    fn history_collapses_long_reproposal_run() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 9, 10, 1, 4);

            // Notarize eight consecutive views that all re-propose one payload.
            let run: Vec<_> = (1..=8)
                .map(|view| fetch_proposal(view, view - 1, 51))
                .collect();
            for proposal in &run {
                assert!(
                    state
                        .add_notarization(&build_notarization(&verifier, &schemes, proposal))
                        .0
                );
            }
            let payload = run[0].payload;
            let tip = run.last().unwrap();

            // The run contributes one commitment above genesis.
            assert_eq!(
                parts(state.parent_history(tip.view())),
                (vec![test_genesis(), payload], true)
            );
            assert_eq!(
                parts(state.certification_history(tip.view())),
                (vec![test_genesis(), payload], true)
            );

            // Finalizing a view inside the run makes that commitment the anchor.
            assert!(
                state
                    .add_finalization(&build_finalization(&verifier, &schemes, &run[3]))
                    .0
            );
            assert_eq!(
                parts(state.parent_history(tip.view())),
                (vec![payload], true)
            );
            assert_eq!(
                parts(state.certification_history(tip.view())),
                (vec![payload], true)
            );
        });
    }

    /// A certified proposal whose parent is not below its view contributes nothing to a history.
    /// The fault bound rules out such a certificate, but nothing rejects one on arrival.
    #[test]
    fn history_stops_at_parent_not_below_view() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state(&mut context, 4, 9, 10, 1, 4);

            // Notarize a proposal whose parent is above its view, a child built on it, and a
            // proposal that names its own view as parent.
            let malformed = fetch_proposal(2, 3, 91);
            let child = fetch_proposal(4, 2, 92);
            let own_parent = fetch_proposal(5, 5, 93);
            for proposal in [&malformed, &child, &own_parent] {
                assert!(
                    state
                        .add_notarization(&build_notarization(&verifier, &schemes, proposal))
                        .0
                );
            }

            // Neither malformed proposal contributes, and the child's history stops above its
            // malformed parent.
            for proposal in [&malformed, &own_parent] {
                assert_eq!(
                    parts(state.parent_history(proposal.view())),
                    (vec![], false)
                );
            }
            assert_eq!(
                parts(state.parent_history(child.view())),
                (vec![child.payload], false)
            );
        });
    }

    /// A local vote counts in a parent history built on it, but not in the certification history
    /// of a notarized candidate above it. That history is anchored only once a certificate selects
    /// a proposal at the voted view.
    #[test]
    fn history_below_candidate_requires_certificates() {
        deterministic::Runner::default().start(|mut context| async move {
            let (
                Fixture {
                    schemes, verifier, ..
                },
                mut state,
            ) = setup_state_with(
                &mut context,
                4,
                1,
                9,
                10,
                TermLength::new(NZU32!(5)),
                ViewDelta::new(2),
                4,
            );

            // This node verifies and votes for a proposal at view 1.
            let local = fetch_proposal(1, 0, 130);
            assert!(state.set_proposal(local.view(), &local));
            assert!(matches!(state.try_verify(), Verify::Ready(..)));
            assert!(state.verified(local.view()));
            assert!(state.construct_notarize(local.view()).is_some());

            // The other quorum notarizes a term-start candidate on another proposal at the
            // view this node voted in.
            let quorum = [schemes[0].clone(), schemes[2].clone(), schemes[3].clone()];
            let selected = fetch_proposal(1, 0, 131);
            let candidate = fetch_proposal(6, 1, 132);
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &quorum, &candidate))
                    .0
            );

            // The local vote counts for a request built on it, but not below a certificate,
            // where it may name a proposal on another branch.
            assert_eq!(
                parts(state.parent_history(local.view())),
                (vec![test_genesis(), local.payload], true)
            );
            assert_eq!(
                parts(state.certification_history(candidate.view())),
                (vec![], false)
            );

            // Once the quorum notarizes its own proposal at view 1, the candidate's history is
            // anchored through it.
            assert!(
                state
                    .add_notarization(&build_notarization(&verifier, &quorum, &selected))
                    .0
            );
            assert_eq!(
                parts(state.certification_history(candidate.view())),
                (vec![test_genesis(), selected.payload], true)
            );
        });
    }
}
