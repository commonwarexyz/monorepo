use super::{
    Config, Mailbox,
    ingress::Message,
    state::{CertificateFetch, Config as StateConfig, ProposalRequest, State, Verify},
};
use crate::{
    CertifiableAutomaton, Handoff, LATENCY, Relay, Reporter, Viewable,
    simplex::{
        Floor, Plan,
        actors::{
            Kind, batcher,
            resolver::{self, Location, Update},
        },
        elector::Elector,
        metrics::{
            self, HandoffAbandoned, HandoffAbandonedReason, HandoffEvent, HandoffEventKind,
            Outbound, TimeoutReason,
        },
        scheme::Scheme,
        types::{
            Activity, Artifact, Certificate, Context, Finalize, Kind as CertificateKind,
            Notarization, Notarize, Nullify, Vote,
        },
    },
    types::{Round as Rnd, View},
};
use commonware_actor::mailbox;
use commonware_codec::Read;
use commonware_cryptography::{
    Digest,
    certificate::{Attester, Verifier},
};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Recipients, Sender, utils::codec::WrappedSender};
use commonware_runtime::{
    Clock, ContextCell, Handle, IoBufs, Metrics, ReadOptions, Spawner, Storage,
    buffer::paged::CacheRef,
    iobuf::EncodeExt as _,
    spawn_cell,
    telemetry::{
        metrics::{CounterFamily, Histogram, MetricsExt as _},
        traces::TracedExt as _,
    },
};
use commonware_storage::journal::{
    self,
    segmented::variable::{Config as JConfig, Journal},
};
use commonware_utils::{
    channel::oneshot,
    futures::{AbortablePool, rebind},
};
use core::{
    future::{Future, pending},
    panic,
};
use futures::{
    FutureExt as _, TryFutureExt as _,
    future::{BoxFuture, OptionFuture},
};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::{NonZeroU64, NonZeroUsize},
    pin::Pin,
    task::{self, Poll},
};
use tracing::{Instrument as _, Span, debug, info, info_span, trace, warn};

/// Waits until the signer has a key. Resolves to `false` once its refills have stopped.
type Refill = Box<dyn Fn() -> BoxFuture<'static, bool> + Send + Sync>;

/// A successful verdict needs the original notarization for the application.
struct Verdict<S: Verifier, D: Digest> {
    view: View,
    certified: Option<(Location, Notarization<S, D>)>,
}

/// Messages built and recorded during an event loop iteration, staged for
/// broadcast after the journal sync barrier (see [Actor::construct] and
/// [Actor::notify]).
struct Staged<S: Attester, D: Digest> {
    nullify: Option<(bool, Nullify<S>)>,
    certification: Option<Verdict<S, D>>,
    notarize: Option<Notarize<S, D>>,
    certificate: Option<(Certificate<S, D>, Location)>,
    finalize: Option<Finalize<S, D>>,
}

/// An outstanding request to the automaton.
struct Request<V: Viewable, F>(
    /// Attached context for the pending item. Must yield a view.
    V,
    /// Span tracking the request from issuance to processed response.
    Span,
    /// Pending response, or the retained state of a handoff request.
    F,
);

impl<V: Viewable, F> Viewable for Request<V, F> {
    fn view(&self) -> View {
        self.0.view()
    }
}

/// Adapter that polls an [Option<Request<V, F>>] in place.
struct Waiter<'a, V: Viewable, F>(&'a mut Option<Request<V, F>>);

impl<'a, V: Viewable, F: Future + Unpin> Future for Waiter<'a, V, F> {
    type Output = (V, Span, F::Output);

    fn poll(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let Waiter(slot) = self.get_mut();
        let res = match slot.as_mut() {
            Some(Request(_, _, receiver)) => match Pin::new(receiver).poll(cx) {
                Poll::Ready(res) => res,
                Poll::Pending => return Poll::Pending,
            },
            None => return Poll::Pending,
        };
        let Request(v, span, _) = slot.take().expect("request must exist");
        Poll::Ready((v, span, res))
    }
}

/// Unified response from a prepare or propose request.
enum ProposalResponse<D> {
    /// The response to a handoff request.
    Prepared(Handoff<D>),
    /// An ordinary candidate.
    Proposed(D),
    /// A held candidate released by parent certification. It was relayed when held, so only
    /// the [`Plan::Propose`] broadcast and the vote remain.
    Released(D),
}

/// Lifecycle of the pending proposal slot.
enum ProposalState<D> {
    /// The automaton is answering a handoff request.
    Preparing(oneshot::Receiver<Handoff<D>>),
    /// The automaton is answering an ordinary proposal request.
    Proposing(oneshot::Receiver<D>),
    /// A handoff without a pending build: the application responded with [`Handoff::Wait`],
    /// or we cancelled its build (see [`State::pending_handoff_abandonment`]). Once the exact
    /// parent certifies or finalizes, an ordinary request for the same context follows, unless
    /// we voted to nullify the request's view. A replacement parent can supersede it first.
    Waiting,
    /// A relayed candidate whose proposal broadcast and notarize vote require parent
    /// certification.
    ///
    /// Once its parent has certified, the select loop consumes the result only
    /// after the journal sync that follows that certification.
    Held(D),
    /// A handoff whose response closed. It forfeits the view once the exact parent
    /// certifies or finalizes, unless a replacement parent supersedes it first.
    Closed,
}

/// The proposal request pending or retained for the current or a future view, if any.
type PendingProposal<D, P> = Option<Request<ProposalRequest<D, P>, ProposalState<D>>>;

/// The verification request in flight for the current or an optimistic future view, if any.
type PendingVerification = Option<Request<Rnd, oneshot::Receiver<bool>>>;

/// Actor responsible for driving participation in the consensus protocol.
pub struct Actor<
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    S: Scheme<D>,
    L: Elector<S>,
    B: Blocker<Name = S::Name>,
    D: Digest,
    A: CertifiableAutomaton<Digest = D, Context = Context<D, S::Name>>,
    R: Relay,
    F: Reporter<Activity = Activity<S, D>>,
> {
    context: ContextCell<E>,
    state: State<E, S, L, D>,
    blocker: B,
    automaton: A,
    relay: R,
    reporter: F,
    floor: Option<Floor<S, D>>,

    certificate_config: <S::Certificate as Read>::Cfg,
    partition: String,
    views_per_section: NonZeroU64,
    replay_buffer: NonZeroUsize,
    write_buffer: NonZeroUsize,
    page_cache: CacheRef,
    journal: Option<Journal<E, Artifact<S, D>>>,
    dirty_view: Option<View>,
    last_signed: Option<(u64, View)>,
    // Set only for a signer that replenishes its keys. Other signers are always ready.
    pub(crate) refill: Option<Refill>,
    waiting_to_sign: BTreeSet<View>,

    // Keep the entry proof for timeout retries and one recent notarization for
    // certification. A late verdict can fetch the original proof by its offset.
    entry: Option<Certificate<S, D>>,
    recent: Option<Notarization<S, D>>,
    pending: BTreeMap<View, Location>,

    mailbox_receiver: mailbox::Receiver<Message<S, D>>,

    outbound_messages: CounterFamily<Outbound>,
    handoff_events: CounterFamily<HandoffEvent>,
    handoff_abandoned: CounterFamily<HandoffAbandoned>,
    notarization_latency: Histogram,
    finalization_latency: Histogram,
    notarization_latency_from_view_entry: Histogram,
    finalization_latency_from_view_entry: Histogram,
}

impl<
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    S: Scheme<D>,
    L: Elector<S>,
    B: Blocker<Name = S::Name>,
    D: Digest,
    A: CertifiableAutomaton<Digest = D, Context = Context<D, S::Name>>,
    R: Relay<Digest = D, Name = S::Name, Plan = Plan<S::Name>>,
    F: Reporter<Activity = Activity<S, D>>,
> Actor<E, S, L, B, D, A, R, F>
{
    pub fn new(context: E, cfg: Config<S, L, B, D, A, R, F>) -> (Self, Mailbox<S, D>) {
        // Initialize metrics
        let outbound_messages = context.family("outbound_messages", "number of outbound messages");
        let handoff_events = context.family(
            "handoff_events",
            "number of handoff lifecycle events, where one request can count several",
        );
        let handoff_abandoned = context.family(
            "handoff_abandoned",
            "number of handoff requests, candidates, and builds abandoned before the proposer votes",
        );
        let notarization_latency =
            context.histogram("notarization_latency", "notarization latency", LATENCY);
        let finalization_latency =
            context.histogram("finalization_latency", "finalization latency", LATENCY);

        // A certificate that is ready before this node enters its view has no entry time, so
        // the from-entry histograms take no sample for it.
        let notarization_latency_from_view_entry = context.histogram(
            "notarization_latency_from_view_entry",
            "leader seconds from first local view entry to local notarization certificate readiness",
            LATENCY,
        );
        let finalization_latency_from_view_entry = context.histogram(
            "finalization_latency_from_view_entry",
            "leader seconds from first local view entry to local finalization certificate readiness",
            LATENCY,
        );

        // Initialize store
        let (mailbox_sender, mailbox_receiver) =
            mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        let mailbox = Mailbox::new(mailbox_sender);
        let certificate_config = cfg.scheme.certificate_codec_config();
        let state = State::new(
            context.child("state"),
            StateConfig {
                scheme: cfg.scheme,
                elector: cfg.elector,
                epoch: cfg.epoch,
                view_retention: cfg.view_retention,
                leader_timeout: cfg.leader_timeout,
                certification_timeout: cfg.certification_timeout,
                timeout_retry: cfg.timeout_retry,
                skip_budget: cfg.skip_budget,
            },
        );
        (
            Self {
                context: ContextCell::new(context),
                state,
                blocker: cfg.blocker,
                automaton: cfg.automaton,
                relay: cfg.relay,
                reporter: cfg.reporter,
                floor: Some(cfg.floor),

                certificate_config,
                partition: cfg.partition,
                views_per_section: cfg.views_per_section,
                replay_buffer: cfg.replay_buffer,
                write_buffer: cfg.write_buffer,
                page_cache: cfg.page_cache,
                journal: None,
                dirty_view: None,
                last_signed: None,
                refill: None,
                waiting_to_sign: BTreeSet::new(),
                entry: None,
                recent: None,
                pending: BTreeMap::new(),

                mailbox_receiver,

                outbound_messages,
                handoff_events,
                handoff_abandoned,
                notarization_latency,
                finalization_latency,
                notarization_latency_from_view_entry,
                finalization_latency_from_view_entry,
            },
            mailbox,
        )
    }

    /// Returns the wall-clock seconds since we proposed in `view` (or entered
    /// it, when we led without a local proposal). None when we are not the
    /// view's leader or never started it (no meaningful sample).
    fn leader_elapsed(&self, view: View) -> Option<f64> {
        let elapsed = self.state.elapsed_since_start(view)?;
        let leader = self.state.leader_index(view)?;
        if !self.state.is_me(leader) {
            return None;
        }
        Some(elapsed.as_secs_f64())
    }

    /// Groups consecutive views into sections. Replay recognizes legacy journals
    /// because only a width of one maps a nonzero view to its own number.
    fn journal_section(&self, view: View) -> u64 {
        view.get() / self.views_per_section
    }

    /// Prunes inactive rounds and keeps the journal evidence needed to recover the signer.
    async fn prune_views(mut self) -> Self {
        for view in self.state.prune() {
            self.pending.remove(&view);
            debug!(
                %view,
                last_finalized = %self.state.last_finalized(),
                "pruned view"
            );
        }

        // A quorum can advance without us. The signer can still need a vote from a pruned round.
        let mut min = self.state.min_active();
        if let Some((_, view)) = self.last_signed {
            min = min.min(view);
        }

        // A skipped view or a newly synced vote can release a section even
        // when no in-memory round was evicted.
        let section = self.journal_section(min);
        if let Some(oldest) = self.journal.as_ref().and_then(Journal::oldest_section)
            && oldest < section
        {
            assert!(
                self.dirty_view.is_none(),
                "the journal must be synced before pruning"
            );
            let span = info_span!(
                "simplex.voter.journal.prune",
                epoch = self.state.epoch().traced(),
                min = min.traced()
            );
            rebind(&mut self.journal, |journal| {
                journal.prune(section).instrument(span)
            })
            .await
            .expect("unable to prune journal");
        }
        self
    }

    /// Keeps the view with the highest recovery sequence. A delayed vote can spend a higher
    /// slot in an earlier view, so journal order can differ from signing order.
    ///
    /// ```text
    /// signing order     nullify(2)    finalize(1)
    /// slot                   0             1
    /// per-view scan        second        first
    /// same-section scan    first         second
    /// ```
    fn apply_local_signature(&mut self, artifact: &Artifact<S, D>) {
        if let Some(sequence) = self.state.recover_artifact(artifact)
            && self
                .last_signed
                .is_none_or(|(highest, _)| sequence > highest)
        {
            self.last_signed = Some((sequence, artifact.view()));
        }
    }

    /// Appends a verified message to the journal.
    ///
    /// The append is not immediately durable. All appends in an event loop
    /// iteration target the view being processed and are synced together by
    /// [Self::sync_journal].
    async fn append_journal(mut self, artifact: Artifact<S, D>) -> (Self, Location) {
        self.apply_local_signature(&artifact);
        let view = artifact.view();
        let section = self.journal_section(view);
        let (offset, _) = rebind(&mut self.journal, |journal| {
            journal.append(section, &artifact)
        })
        .await
        .expect("unable to append to journal");
        match self.dirty_view {
            Some(dirty) => assert_eq!(
                dirty, view,
                "journal appends in one voter iteration must share a view"
            ),
            None => self.dirty_view = Some(view),
        }
        (self, Location { section, offset })
    }

    /// Syncs the journal section written by this iteration, if any.
    ///
    /// Called after construction and before publication so every appended artifact
    /// is durable by the end of the iteration. Proposal builds may start before
    /// this sync, but the voter consumes their responses and dispatches child
    /// certification only in the next iteration, so a durable child certification
    /// implies its parent anchor is durable. A single sync coalesces all appends.
    async fn sync_journal(mut self) -> Result<Self, journal::Error> {
        let Some(view) = self.dirty_view else {
            return Ok(self);
        };
        let span = info_span!(
            "simplex.voter.journal.sync",
            epoch = self.state.epoch().traced(),
            view = view.traced()
        );
        let section = self.journal_section(view);
        rebind(&mut self.journal, |journal| {
            journal.sync(section).instrument(span)
        })
        .await?;
        self.dirty_view = None;
        Ok(self)
    }

    /// Publishes a durable local vote to the batcher and every peer.
    ///
    /// Callers must first sync pending journal appends. Otherwise a restart may
    /// forget the vote and sign a conflicting one, allowing conflicting certificates.
    fn publish_vote<T: Sender>(
        &mut self,
        batcher: &mut batcher::Mailbox<S, D>,
        sender: &mut WrappedSender<T, Vote<S, D>>,
        vote: Vote<S, D>,
    ) {
        // Every nullify retry refreshes volatile batcher state. The first retry after
        // replay may be the batcher's first copy of the vote.
        batcher.constructed(vote.clone());

        // Update outbound metrics
        let metric = match &vote {
            Vote::Notarize(_) => metrics::Outbound::notarize(),
            Vote::Nullify(_) => metrics::Outbound::nullify(),
            Vote::Finalize(_) => metrics::Outbound::finalize(),
        };
        self.outbound_messages.get_or_create(metric).inc();

        // Broadcast vote
        sender.send(Recipients::All, vote, true);
    }

    /// Send a certificate to every peer.
    ///
    /// Callers must sync pending journal appends first (via [Self::sync_journal])
    /// so any state we advertise to the network survives a restart.
    fn broadcast_certificate<T: Sender>(
        &mut self,
        sender: &mut T,
        kind: CertificateKind,
        encoded: IoBufs,
    ) {
        let metric = match kind {
            CertificateKind::Notarization => metrics::Outbound::notarization(),
            CertificateKind::Nullification => metrics::Outbound::nullification(),
            CertificateKind::Finalization => metrics::Outbound::finalization(),
        };
        self.outbound_messages.get_or_create(metric).inc();

        // Broadcast certificate
        sender.send(Recipients::All, encoded, true);
    }

    /// Blocks an equivocator.
    fn block_equivocator(&mut self, equivocator: Option<S::Name>) {
        let Some(equivocator) = equivocator else {
            return;
        };
        commonware_p2p::block!(self.blocker, equivocator, "blocking equivocator");
    }

    /// Counts a handoff lifecycle event.
    fn record_handoff_event(&self, event: HandoffEventKind) {
        self.handoff_events
            .get_or_create(&HandoffEvent { event })
            .inc();
    }

    /// Counts a handoff request, candidate, or build abandoned before the proposer votes.
    fn record_handoff_abandoned(&self, reason: HandoffAbandonedReason) {
        self.handoff_abandoned
            .get_or_create(&HandoffAbandoned { reason })
            .inc();
    }

    /// Attempt to propose a new block.
    async fn try_propose(&mut self) -> PendingProposal<D, S::Name> {
        // Check if we are ready to propose
        let request = self.state.try_propose()?;
        let context = request.context().clone();

        // Request proposal from application
        let span = info_span!(
            parent: self.state.view_span(context.view()),
            "simplex.voter.propose",
            epoch = context.round.epoch().traced(),
            view = context.view().traced()
        );
        let state = async {
            debug!(
                round = ?context.round,
                handoff = request.is_handoff(),
                "requested proposal from automaton"
            );
            match &request {
                ProposalRequest::Prepare(_) => {
                    self.record_handoff_event(HandoffEventKind::Requested);
                    ProposalState::Preparing(self.automaton.prepare(context).await)
                }
                ProposalRequest::Propose(_) => {
                    ProposalState::Proposing(self.automaton.propose(context).await)
                }
            }
        }
        .instrument(span.clone())
        .await;
        Some(Request(request, span, state))
    }

    /// Attempt to verify a proposed block.
    #[allow(clippy::async_yields_async)]
    async fn try_verify(&mut self, resolver: &mut resolver::Inbox<E, S, D>) -> PendingVerification {
        // Check if we are ready to verify
        let (context, proposal) = match self.state.try_verify() {
            Verify::Ready(context, proposal) => (context, proposal),
            Verify::Resolve {
                proposal,
                view,
                kind,
                target,
            } => {
                resolver.resolve(proposal, view, kind, Some(target));
                return None;
            }
            Verify::Wait => return None,
        };

        // Request verification
        let span = info_span!(
            parent: self.state.view_span(context.view()),
            "simplex.voter.verify",
            epoch = context.round.epoch().traced(),
            view = context.view().traced()
        );
        let round = context.round;
        let receiver = async {
            debug!(?proposal, "requested proposal verification");
            self.automaton.verify(context, proposal.payload).await
        }
        .instrument(span.clone())
        .await;
        Some(Request(round, span, receiver))
    }

    /// Drops obsolete pending application requests and dispatches eligible new ones.
    async fn reconcile_application_requests(
        &mut self,
        resolver: &mut resolver::Inbox<E, S, D>,
        pending_propose: &mut PendingProposal<D, S::Name>,
        pending_verify: &mut PendingVerification,
    ) {
        // Retain requests for the current and optimistic future views. Drop requests for exited
        // views, a verification request whose proposal a certificate replaced, and a proposal
        // request whose captured parent is no longer valid once a replacement parent is
        // selectable. Certification of a view continues after its verification receiver is
        // dropped.
        let current_view = self.state.current_view();
        if let Some(request) = pending_propose.as_ref() {
            let reason = if request.view() < current_view {
                Some(HandoffAbandonedReason::ViewExit)
            } else if self.state.supersede_proposal_request(request.0.context()) {
                Some(HandoffAbandonedReason::AncestrySuperseded)
            } else {
                None
            };
            if let Some(reason) = reason {
                if request.0.is_handoff() {
                    self.record_handoff_abandoned(reason);
                }
                *pending_propose = None;
            }
        }
        if pending_verify.as_ref().is_some_and(|request| {
            request.view() < current_view || self.state.verification_superseded(request.view())
        }) {
            *pending_verify = None;
        }

        // Cancel a pending handoff build once State::pending_handoff_abandonment reports a reason.
        // Dropping the receiver cancels the build, and the request then waits (see
        // [`ProposalState::Waiting`]).
        if let Some(Request(ProposalRequest::Prepare(context), _, state)) = pending_propose.as_mut()
            && matches!(state, ProposalState::Preparing(_))
            && let Some(reason) = self.state.pending_handoff_abandonment(context)
        {
            self.record_handoff_abandoned(reason);
            *state = ProposalState::Waiting;
        }

        // Resolve a waiting or closed handoff once its exact parent certifies or finalizes.
        //
        // A waiting handoff releases its build latch, so the ordinary request below asks for the
        // same context on the certified parent. If we voted to nullify the request's view, no
        // proposal can be recorded there, so no ordinary request follows. A closed response
        // forfeits the view.
        //
        // Certification and finalization are recorded only in iterations that end with a journal
        // sync, and responses are polled only in later iterations, so nothing built on the
        // parent is consumed before its evidence is durable.
        if let Some(Request(request, _, state)) = pending_propose.as_ref()
            && matches!(state, ProposalState::Waiting | ProposalState::Closed)
            && self.state.parent_certified(request.context().parent)
        {
            let view = request.view();
            if matches!(state, ProposalState::Closed) {
                self.record_handoff_abandoned(HandoffAbandonedReason::ResponseClosed);
                self.state
                    .trigger_timeout(view, TimeoutReason::MissingProposal);
            } else {
                if self.state.voted_nullify(view) {
                    self.record_handoff_abandoned(HandoffAbandonedReason::ViewNullify);
                }
                self.state.release_proposal_request(view);
            }
            *pending_propose = None;
        }

        // State and Round prevent duplicate requests when both checkpoints
        // observe the same view.
        if pending_propose.is_none() {
            *pending_propose = self.try_propose().await;
        }
        if pending_verify.is_none() {
            *pending_verify = self.try_verify(resolver).await;
        }
    }

    /// Stage the current view's timeout vote. On retry, [Self::notify] sends the entry proof too.
    async fn timeout(mut self, reason: TimeoutReason) -> (Self, Option<(bool, Nullify<S>)>) {
        // A listener or a signer without a vote has nothing to broadcast.
        let view = self.state.current_view();
        let Some((retry, nullify)) = self.state.construct_nullify(view, reason) else {
            return (self, None);
        };

        // Journal the vote once. Retries reuse the signed bytes, including after replay.
        if !retry {
            (self, _) = self
                .append_journal(Artifact::Nullify(nullify.clone()))
                .await;
        }
        (self, Some((retry, nullify)))
    }

    /// Insert each certificate once. Only a new live insertion is journaled and broadcast.
    fn record_certificate(&mut self, certificate: &Certificate<S, D>) -> bool {
        let (added, equivocator) = match certificate {
            Certificate::Notarization(n) => self.state.add_notarization(n),
            Certificate::Nullification(n) => (self.state.add_nullification(n), None),
            Certificate::Finalization(f) => self.state.add_finalization(f),
        };
        self.block_equivocator(equivocator);
        added
    }

    /// Index the same record on live insertion and replay.
    fn index_certificate(&mut self, certificate: &Certificate<S, D>, location: Location) -> Update {
        // A late proof can improve a retry even if it did not advance the view.
        // A notarization can become the entry proof only once it certifies.
        if !matches!(certificate, Certificate::Notarization(_))
            && self.state.get_best_certificate() == Some((certificate.view(), certificate.kind()))
        {
            self.entry = Some(certificate.clone());
        }
        match certificate {
            Certificate::Notarization(n) => {
                // A late proof covered by finalization cannot receive a certification verdict.
                let view = n.view();
                if view > self.state.last_finalized() {
                    self.pending.insert(view, location);
                    self.recent = Some(n.clone());
                }
                Update::Notarization(view)
            }
            Certificate::Nullification(n) => Update::Nullification(n.view(), Some(location)),
            Certificate::Finalization(_) => Update::received(certificate),
        }
    }

    /// Replay visits a view's notarization before its verdict, so only live, delayed
    /// certification can miss the recent proof.
    async fn verdict(&mut self, view: View, success: bool) -> Verdict<S, D> {
        self.state.certified(view, success);
        let location = self
            .pending
            .remove(&view)
            .expect("missing notarization location");
        let recent = self.recent.take_if(|n| n.view() == view);
        if !success {
            return Verdict {
                view,
                certified: None,
            };
        }

        // A successful verdict needs the original proof for the report. A newer
        // notarization can displace it while the application decides.
        let notarization = if let Some(n) = recent {
            n
        } else {
            let journal = self
                .journal
                .as_ref()
                .expect("replayed verdict must follow its notarization");
            let artifact = journal
                .get(location.section, location.offset)
                .await
                .expect("unable to read notarization");
            let Artifact::Notarization(n) = artifact else {
                panic!("notarization location must name a notarization");
            };
            assert_eq!(n.view(), view);
            n
        };
        if self.state.get_best_certificate() == Some((view, CertificateKind::Notarization)) {
            self.entry = Some(Certificate::Notarization(notarization.clone()));
        }
        Verdict {
            view,
            certified: Some((location, notarization)),
        }
    }

    /// Resolves once the signer has a key, or to `false` once its refills have stopped.
    fn signing_ready(&self) -> impl Future<Output = bool> + Send + 'static {
        let wait = OptionFuture::from(self.refill.as_ref().map(|wait| wait()));
        async move { wait.await.unwrap_or(true) }
    }

    /// Check capacity before a round records its vote. On refill, reconsider
    /// the view against current evidence, including any late certification.
    fn can_sign(&mut self, view: View) -> bool {
        if self.signing_ready().now_or_never() == Some(true) {
            return true;
        }
        if self.state.tracks(view) {
            self.waiting_to_sign.insert(view);
        }
        false
    }

    /// Builds and records a notarize vote if the round provides a candidate.
    async fn prepare_notarize(mut self, view: View) -> (Self, Option<Notarize<S, D>>) {
        if !self.can_sign(view) {
            return (self, None);
        }
        let Some(notarize) = self.state.construct_notarize(view) else {
            return (self, None);
        };

        // Record the vote locally before sharing it.
        (self, _) = self
            .append_journal(Artifact::Notarize(notarize.clone()))
            .await;
        (self, Some(notarize))
    }

    /// Builds and records a finalize vote if the round provides a candidate.
    async fn prepare_finalize(mut self, view: View) -> (Self, Option<Finalize<S, D>>) {
        if !self.can_sign(view) {
            return (self, None);
        }
        let Some(finalize) = self.state.construct_finalize(view) else {
            return (self, None);
        };

        // Record the vote locally before sharing it.
        (self, _) = self
            .append_journal(Artifact::Finalize(finalize.clone()))
            .await;
        (self, Some(finalize))
    }

    /// Record leader-local latency at certificate readiness.
    fn observe_certificate(&self, certificate: &Certificate<S, D>) {
        let view = certificate.view();
        let (latency, from_entry) = match certificate {
            Certificate::Notarization(_) => (
                &self.notarization_latency,
                &self.notarization_latency_from_view_entry,
            ),
            Certificate::Finalization(_) => (
                &self.finalization_latency,
                &self.finalization_latency_from_view_entry,
            ),
            Certificate::Nullification(_) => return,
        };
        if let Some(elapsed) = self.leader_elapsed(view) {
            latency.observe(elapsed);
            if let Some(since_entry) = self.state.elapsed_since_entry(view) {
                from_entry.observe(since_entry.as_secs_f64());
            }
        }
    }

    /// Processes the automaton's response to a proposal request.
    ///
    /// `released` marks a held candidate whose relay was counted when it was held, so only its
    /// vote is counted here.
    ///
    /// Returns the view to notify if the proposal was recorded.
    fn process_proposed(
        &mut self,
        request: ProposalRequest<D, S::Name>,
        proposed: Result<D, oneshot::error::RecvError>,
        released: bool,
    ) -> Option<View> {
        // Try to use result
        let is_handoff = request.is_handoff();
        let context = request.into_context();
        let proposed = match proposed {
            Ok(proposed) => proposed,
            Err(err) => {
                debug!(?err, round = ?context.round, "failed to propose container");
                self.state
                    .trigger_timeout(context.view(), TimeoutReason::MissingProposal);
                return None;
            }
        };

        // If we have already moved past this view, drop the response as we
        // will not broadcast it. Proposals for the current or optimistic
        // future views are kept.
        if context.view() < self.state.current_view() {
            debug!(round = ?context.round, current = ?self.state.current_view(), "dropping requested proposal");
            return None;
        }

        if !self.state.proposed(&context, proposed) {
            if is_handoff {
                self.record_handoff_abandoned(HandoffAbandonedReason::IneligibleAtRecording);
            }
            warn!(round = ?context.round, "dropped our proposal");
            return None;
        }
        let view = context.view();

        // Notify the application of the proposal. To lower view latency as
        // much as possible while preserving safety, this precedes the notarize
        // vote's journal sync: unlike votes (which can form a conflicting
        // certificate), extra payload bytes are harmless, and the worst a
        // crash can do is relay a different payload for the same round after
        // restart (see [Plan::Propose]).
        //
        // A released held candidate, already relayed under [Plan::Prepare], also reaches this
        // broadcast (see [Plan::Propose]).
        let _ = self.relay.broadcast(
            proposed,
            Plan::Propose {
                round: context.round,
            },
        );
        if is_handoff {
            let certified = self.state.parent_certified(context.parent);
            if !released {
                self.record_handoff_event(if certified {
                    HandoffEventKind::RelayedAfterCertification
                } else {
                    HandoffEventKind::RelayedBeforeCertification
                });
            }
            self.record_handoff_event(if certified {
                HandoffEventKind::VotedAfterCertification
            } else {
                HandoffEventKind::VotedBeforeCertification
            });
        }
        Some(view)
    }

    /// Processes the automaton's response to a verification request.
    ///
    /// Returns the view to notify.
    fn process_verified(
        &mut self,
        round: Rnd,
        verified: Result<bool, oneshot::error::RecvError>,
    ) -> View {
        let view = round.view();
        match verified {
            Ok(true) => {
                // Mark verification complete
                self.state.verified(view);
            }
            Ok(false) => {
                warn!(?round, "proposal failed verification");
                self.state
                    .verification_failed(view, TimeoutReason::InvalidProposal);
            }
            Err(err) => {
                debug!(?err, ?round, "failed to verify proposal");
                self.state
                    .verification_failed(view, TimeoutReason::IgnoredProposal);
            }
        };
        view
    }

    /// Processes the automaton's response to a certification request.
    ///
    /// A dropped application response leaves the verdict for a later restart.
    async fn process_certified(
        mut self,
        round: Rnd,
        certified: Result<bool, oneshot::error::RecvError>,
    ) -> (Self, Option<Verdict<S, D>>) {
        // Unlike propose/verify (where failing to act will lead to a timeout
        // and subsequent nullification), failing to certify can lead to a halt
        // because we'll never exit the view without a notarization + certification.
        //
        // We do not assume failure here because we recover on restart: a synced
        // certification result is replayed from the journal and a missing one
        // causes certification to be re-requested.
        let certified = match certified {
            Ok(certified) => certified,
            Err(err) => {
                debug!(?err, ?round, "failed to certify proposal");
                return (self, None);
            }
        };
        if !certified {
            warn!(?round, "proposal failed certification");
        }
        let verdict = self.verdict(round.view(), certified).await;

        // A lost verdict leaves the notarization eligible for certification on restart.
        (self, _) = self
            .append_journal(Artifact::Certification(round, certified))
            .await;
        (self, Some(verdict))
    }

    /// Processes a message from the resolver or batcher.
    ///
    /// Returns the view to notify.
    async fn process_message(
        mut self,
        staged: &mut Option<(Certificate<S, D>, Location)>,
        msg: Message<S, D>,
    ) -> (Self, Option<View>) {
        match msg {
            Message::Proposal { proposal, .. } => {
                let view = proposal.view();
                if !self.state.admits_vote(view) {
                    trace!(%view, "proposal outside viewport");
                    return (self, None);
                }
                trace!(%view, "received proposal");
                if !self.state.set_proposal(view, &proposal) {
                    return (self, None);
                }
                (self, Some(view))
            }
            Message::Verified { certificate, .. } => {
                // Certificates can come from future views (they advance our view)
                let view = certificate.view();
                if !self.state.admits_certificate(view) {
                    trace!(%view, "certificate outside viewport");
                    return (self, None);
                }

                match &certificate {
                    Certificate::Notarization(_) => trace!(%view, "received notarization"),
                    Certificate::Nullification(_) => trace!(%view, "received nullification"),
                    Certificate::Finalization(_) => trace!(%view, "received finalization"),
                }
                if self.record_certificate(&certificate) {
                    let location;
                    (self, location) = self.append_journal(certificate.clone().into()).await;
                    self.observe_certificate(&certificate);
                    *staged = Some((certificate, location));
                }
                (self, Some(view))
            }
            Message::Timeout { round, reason, .. } => {
                let view = round.view();
                debug!(%view, ?reason, "timing out view");
                self.state.trigger_timeout(view, reason);
                (self, Some(view))
            }
        }
    }

    /// Builds and records any votes that became available for `view`.
    ///
    /// Returned artifacts must be synced through [Self::sync_journal] before
    /// [Self::notify] publishes them.
    ///
    /// We don't need to iterate over all views to check for new actions because messages we receive
    /// only affect a single view. In particular, healing the same-term finalize gate does not
    /// proactively retry finalize votes for views certified while the gate was blocked: such a view
    /// only emits its vote if a later message touches it again (see the module documentation on
    /// same-term vote safety for the consequences when none arrives).
    async fn construct(mut self, view: View) -> (Self, Staged<S, D>) {
        let (notarize, finalize);
        (self, notarize) = self.prepare_notarize(view).await;
        (self, finalize) = self.prepare_finalize(view).await;
        (
            self,
            Staged {
                nullify: None,
                certification: None,
                notarize,
                certificate: None,
                finalize,
            },
        )
    }

    /// Publishes the staged votes and certificates.
    ///
    /// Callers must first sync pending journal appends so locally constructed votes
    /// are durable before reaching the batcher, reporter, or network.
    fn notify<Sp: Sender, Sr: Sender>(
        &mut self,
        batcher: &mut batcher::Mailbox<S, D>,
        resolver: &mut resolver::Inbox<E, S, D>,
        vote_sender: &mut WrappedSender<Sp, Vote<S, D>>,
        certificate_sender: &mut Sr,
        staged: Staged<S, D>,
    ) {
        assert!(
            self.dirty_view.is_none(),
            "journal must be synced before broadcast"
        );

        if let Some(verdict) = staged.certification {
            self.report_verdict(resolver, verdict);
        }

        if let Some((retry, nullify)) = staged.nullify {
            debug!(round=?nullify.round(), "broadcasting nullify");
            self.publish_vote(batcher, vote_sender, Vote::Nullify(nullify));

            // A retry also helps peers enter this view.
            if retry && let Some(entry) = &self.entry {
                self.broadcast_certificate(certificate_sender, entry.kind(), entry.encode_iobufs());
            }
        }
        if let Some(notarize) = staged.notarize {
            debug!(proposal=?notarize.proposal, "broadcasting notarize");
            self.publish_vote(batcher, vote_sender, Vote::Notarize(notarize));
        }
        if let Some((certificate, location)) = staged.certificate {
            // Publish the section before handing out its location. A finalization
            // already has the bytes that both the resolver and the network need.
            let update = self.index_certificate(&certificate, location);
            let encoded = match &update {
                Update::Finalization(_, bytes) => bytes.clone().into(),
                _ => {
                    self.journal
                        .as_mut()
                        .expect("journal missing during publication")
                        .publish(location.section)
                        .expect("synced section must be readable");
                    certificate.encode_iobufs()
                }
            };
            resolver.updated(update);

            // Only newly recorded certificates are broadcast and reported here.
            match &certificate {
                Certificate::Notarization(n) => {
                    debug!(proposal=?n.proposal, "broadcasting notarization")
                }
                Certificate::Nullification(n) => {
                    debug!(round=?n.round(), "broadcasting nullification")
                }
                Certificate::Finalization(f) => {
                    debug!(proposal=?f.proposal, "broadcasting finalization")
                }
            }
            self.broadcast_certificate(certificate_sender, certificate.kind(), encoded);
            self.report_certificate(certificate);
        }
        if let Some(finalize) = staged.finalize {
            debug!(proposal=?finalize.proposal, "broadcasting finalize");
            self.publish_vote(batcher, vote_sender, Vote::Finalize(finalize));
        }
    }

    fn report_certificate(&mut self, certificate: Certificate<S, D>) {
        self.reporter.report(match certificate {
            Certificate::Notarization(n) => Activity::Notarization(n),
            Certificate::Nullification(n) => Activity::Nullification(n),
            Certificate::Finalization(f) => Activity::Finalization(f),
        });
    }

    fn report_verdict(&mut self, resolver: &mut resolver::Inbox<E, S, D>, verdict: Verdict<S, D>) {
        resolver.certified(
            verdict.view,
            verdict.certified.as_ref().map(|(location, _)| *location),
        );
        if let Some((_, notarization)) = verdict.certified {
            self.reporter.report(Activity::Certification(notarization));
        }
    }

    fn replay_vote(&mut self, vote: Vote<S, D>) {
        self.state.replay(&vote);
        self.reporter.report(match vote {
            Vote::Notarize(n) => Activity::Notarize(n),
            Vote::Nullify(n) => Activity::Nullify(n),
            Vote::Finalize(f) => Activity::Finalize(f),
        });
    }

    /// Restores one section in view order and leaves the buffer ready for reuse.
    async fn replay_section(
        mut self,
        resolver: &mut resolver::Inbox<E, S, D>,
        artifacts: &mut Vec<(Location, Artifact<S, D>)>,
    ) -> Self {
        // Parents must precede children. A stable sort keeps each notarization
        // ahead of its certification within the same view.
        //
        //   views per section = 10
        //   append    7  9a   8  9b  |  11  10
        //   replay    7   8  9a  9b  |  10  11
        artifacts.sort_by_key(|(_, artifact)| artifact.view());

        for (location, artifact) in artifacts.drain(..) {
            let certificate = match artifact {
                Artifact::Notarize(n) => {
                    self.replay_vote(Vote::Notarize(n));
                    continue;
                }
                Artifact::Nullify(n) => {
                    self.replay_vote(Vote::Nullify(n));
                    continue;
                }
                Artifact::Finalize(f) => {
                    self.replay_vote(Vote::Finalize(f));
                    continue;
                }
                Artifact::Certification(round, success) => {
                    let verdict = self.verdict(round.view(), success).await;
                    self.report_verdict(resolver, verdict);
                    continue;
                }
                Artifact::Notarization(n) => Certificate::Notarization(n),
                Artifact::Nullification(n) => Certificate::Nullification(n),
                Artifact::Finalization(f) => Certificate::Finalization(f),
            };
            self.record_certificate(&certificate);
            resolver.updated(self.index_certificate(&certificate, location));
            self.report_certificate(certificate);
        }
        self
    }

    /// Spawns the actor event loop with the provided channels.
    pub fn start(
        mut self,
        batcher: batcher::Mailbox<S, D>,
        resolver: resolver::Inbox<E, S, D>,
        vote_sender: impl Sender<Name = S::Name>,
        certificate_sender: impl Sender<Name = S::Name>,
    ) -> Handle<()> {
        spawn_cell!(
            self.context,
            self.run(batcher, resolver, vote_sender, certificate_sender)
                .unwrap_or_else(|err| match err {
                    journal::Error::Runtime(e) if e.is_closed_or_aborted() => {
                        debug!("journal sync interrupted, stopping voter");
                    }
                    e => panic!("unable to sync journal: {e}"),
                })
        )
    }

    /// Core event loop that drives proposal, voting, networking, and recovery.
    async fn run(
        mut self,
        mut batcher: batcher::Mailbox<S, D>,
        mut resolver: resolver::Inbox<E, S, D>,
        vote_sender: impl Sender<Name = S::Name>,
        mut certificate_sender: impl Sender<Name = S::Name>,
    ) -> Result<(), journal::Error> {
        let mut vote_sender = WrappedSender::new(vote_sender);

        // Replay is a sequential scan. Later point reads use the journal's page cache.
        let mut replay = Journal::<_, Artifact<S, D>>::init(
            self.context.child("journal"),
            JConfig {
                partition: self.partition.clone(),
                compression: None, // most of the data is not compressible
                codec_config: self.certificate_config.clone(),
                page_cache: self.page_cache.clone(),
                write_buffer: self.write_buffer,
                replay_buffer: self.replay_buffer,
            },
            ReadOptions::DONT_CACHE,
        )
        .await
        .expect("unable to open journal");

        // Apply the floor to round replay only after recovering the signing slot.
        let floor = self.floor.take().expect("floor not initialized");
        let replay_floor = floor.view();

        // Anchor all startup work under a single root span. The floor
        // finalization and journal replay both run here before any view span
        // exists, so without this root their work would emit as orphan traces.
        let start = self.context.current();
        let epoch = self.state.epoch();
        let start_span = info_span!("simplex.voter.start", epoch = epoch.traced());

        // Apply the configured floor, forwarding and reporting any finalization.
        // The finalization is journaled after replay unless the journal already
        // holds a finalization at or above it, so a later restart with a lower
        // floor does not roll the voter back.
        let mut floor_finalization = start_span.in_scope(|| {
            let finalization = self.state.set_floor(floor)?;
            let certificate = Certificate::Finalization(finalization.clone());
            resolver.updated(Update::received(&certificate));
            self.entry = Some(certificate);
            self.reporter
                .report(Activity::Finalization(finalization.clone()));
            Some(finalization)
        });

        // Rebuild from journal, nested under the startup span.
        self = async {
            let mut previous_section = None;
            let mut artifacts = Vec::new();
            while let Some(record) = replay.next().await {
                let (section, offset, _, artifact) = record.expect("unable to replay journal");
                let view = artifact.view();

                // Inspect the first record even if the replay floor covers it.
                // Every recorded view is positive, so dividing by any width greater than one
                // gives `section < view`. A single match identifies a per-view journal.
                //
                //   view                 1  2  3  4  5  6  7  8
                //   section = view / 1   1  2  3  4  5  6  7  8
                //   section = view / 4   0  0  0  1  1  1  1  2
                if previous_section.is_none() && section == view.get() {
                    self.views_per_section = NonZeroU64::MIN;
                }

                // Sections arrive in order. Replay each one before buffering the next.
                if previous_section.is_some_and(|previous| previous != section) {
                    self = self.replay_section(&mut resolver, &mut artifacts).await;
                }
                previous_section = Some(section);

                // Check every record against the layout selected by the first.
                assert_eq!(
                    self.journal_section(view),
                    section,
                    "voter journal section for view {} is incompatible with views_per_section={}",
                    view,
                    self.views_per_section
                );

                // The signer can still need a vote at or below the replay floor.
                self.apply_local_signature(&artifact);

                // A journaled finalization at or above the floor already anchors later restarts
                // there, so the configured floor need not be journaled.
                if matches!(artifact, Artifact::Finalization(_)) && view >= replay_floor {
                    floor_finalization = None;
                }

                // Dropping our own nullify votes at or below the floor is safe
                // for the same-term finalize gate: the floor finalization
                // covers any such vote (it lies between the vote and any later
                // same-term view), so the gate would treat it as healed anyway.
                // If the gate ever stops keying off last_finalized, this skip
                // must be revisited.
                if view > replay_floor {
                    artifacts.push((Location { section, offset }, artifact));
                }
            }

            // Replay the last section before enabling journal writes.
            self = self.replay_section(&mut resolver, &mut artifacts).await;
            self.journal = Some(replay.finish().expect("unable to replay journal"));
            self
        }
        .instrument(info_span!(parent: &start_span, "simplex.voter.replay", epoch = epoch.traced()))
        .await;

        // The resolver has every recovered location and verdict queued ahead of
        // the reader. It can now serve the records and begin background repair.
        resolver.replayed(
            self.journal
                .as_mut()
                .expect("journal missing after replay")
                .reader()
                .expect("replayed sections must be readable"),
        );
        if let Some(finalization) = floor_finalization {
            self = async {
                let (actor, _) = self
                    .append_journal(Artifact::Finalization(finalization))
                    .await;
                actor.sync_journal().await
            }
            .instrument(start_span)
            .await?;
        }

        // Log current view after recovery
        let end = self.context.current();
        let elapsed = end.duration_since(start).unwrap_or_default();
        let observed_view = self.state.current_view();
        info!(
            %observed_view,
            ?elapsed,
            "consensus initialized"
        );

        // Give the batcher the recovered leader without replaying votes into it. Peers
        // usually move ahead during a restart. After a cluster-wide stop, timeouts
        // let the voters advance together.
        let leader = self
            .state
            .leader_index(observed_view)
            .expect("leader not set");
        batcher.update(
            self.state.view_span(observed_view).clone(),
            observed_view,
            leader,
            self.state.last_finalized(),
            None,
        );

        // Process messages
        let mut pending_propose: PendingProposal<D, S::Name> = None;
        let mut pending_verify: PendingVerification = None;
        let mut certify_pool = AbortablePool::default();
        select_loop! {
            self.context,
            on_start => {
                // Reconcile application requests before building this iteration's
                // response waiters.
                self.reconcile_application_requests(
                    &mut resolver,
                    &mut pending_propose,
                    &mut pending_verify,
                )
                .await;

                // Attempt to certify any views that we have notarizations for.
                //
                // Even our own proposals are certified through the automaton: that
                // is the durability barrier that makes a block recoverable before
                // we cast a finalize vote for it. Because the prior iteration's
                // journal sync completed before this block runs, a child made
                // eligible by its parent cannot become durable first.
                let (candidates, fetches) = self.state.certify_candidates();
                for CertificateFetch { proposal, view } in fetches {
                    resolver.resolve(proposal, view, Kind::Notarization, None);
                }
                for proposal in candidates {
                    let round = proposal.round;
                    let view = round.view();
                    debug!(%view, "attempting certification");
                    let span = info_span!(
                        parent: self.state.view_span(view),
                        "simplex.voter.certify",
                        epoch = round.epoch().traced(),
                        view = view.traced()
                    );
                    #[allow(clippy::async_yields_async)]
                    let receiver = async { self.automaton.certify(round, proposal.payload).await }
                        .instrument(span.clone())
                        .await;
                    let handle = certify_pool.push(async move { (round, span, receiver.await) });
                    self.state.set_certify_handle(view, handle);
                }

                // Prune views below the activity floor. To lower view latency,
                // this runs after the automaton dispatches above so pruning
                // overlaps proposal building and verification instead of
                // delaying them.
                self = self.prune_views().await;

                // Prepare waiters
                let ready = matches!(
                    pending_propose.as_ref(),
                    Some(Request(request, _, ProposalState::Held(_)))
                        if self.state.parent_certified(request.context().parent)
                );
                let propose_wait = async {
                    let proposed = match pending_propose.as_mut() {
                        Some(Request(_, _, ProposalState::Preparing(receiver))) => {
                            receiver.await.map(ProposalResponse::Prepared)
                        }
                        Some(Request(_, _, ProposalState::Proposing(receiver))) => {
                            receiver.await.map(ProposalResponse::Proposed)
                        }
                        Some(Request(_, _, ProposalState::Held(payload))) if ready => {
                            Ok(ProposalResponse::Released(*payload))
                        }
                        _ => pending().await,
                    };
                    let Request(request, span, _) =
                        pending_propose.take().expect("request must exist");
                    (request, span, proposed)
                };
                let verify_wait = Waiter(&mut pending_verify);
                let certify_wait = certify_pool.next_completed();

                // Wait for a timeout to fire or for a message to arrive
                let (deadline, reason) = self.state.next_timeout();
                self.waiting_to_sign.retain(|v| self.state.tracks(*v));
                let pending_view = self.waiting_to_sign.first().copied();
                let readiness = self.signing_ready();
                let wait_for_key = async move {
                    if !readiness.await {
                        return false;
                    }
                    if pending_view.is_none() {
                        pending().await
                    }
                    true
                };
                // A retry reuses the journaled vote and needs no fresh slot.
                let retry = self.state.voted_nullify(self.state.current_view());
                let timer = self.context.sleep_until(deadline);
                let readiness = self.signing_ready();
                let timeout = async move {
                    timer.await;
                    retry || readiness.await
                };
                let start = self.state.current_view();
                let mut nullify = None;
                let mut certification = None;
                let mut certificate = None;
                let view;
            },
            on_stopped => {
                debug!("context shutdown, stopping voter");
            },
            ready = wait_for_key => {
                if !ready {
                    warn!("signing service closed, stopping voter");
                    break;
                }
                view = pending_view.expect("only pending views wait for a key");
                self.waiting_to_sign.remove(&view);
            },
            ready = timeout => {
                if !ready {
                    warn!("signing service closed, stopping voter");
                    break;
                }
                // Process the timeout (the constructed nullify is staged for the broadcast phase)
                let current_view = self.state.current_view();
                let span = info_span!(
                    parent: self.state.view_span(current_view),
                    "simplex.voter.timeout",
                    epoch = self.state.epoch().traced(),
                    view = current_view.traced(),
                    reason = reason.as_str()
                );
                (self, nullify) = self.timeout(reason).instrument(span).await;
                view = self.state.current_view();
            },
            (request, span, proposed) = propose_wait => {
                // Clear propose waiter
                pending_propose = None;

                // Retain a waiting, held, or closed handoff outside the round proposal
                // slot until its parent resolves. The captured request and build latch
                // remain active until then.
                let (proposed, released) = match proposed {
                    Ok(ProposalResponse::Prepared(Handoff::Wait)) => {
                        self.record_handoff_event(HandoffEventKind::WaitReturned);
                        pending_propose = Some(Request(request, span, ProposalState::Waiting));
                        continue;
                    }
                    Ok(ProposalResponse::Prepared(Handoff::Stage(payload)))
                        if !self.state.parent_certified(request.context().parent) =>
                    {
                        // Relay the held candidate now so its distribution overlaps parent
                        // certification. The relay names no proposal (see [Plan::Prepare]).
                        // The proposal broadcast and the vote wait for the parent.
                        self.record_handoff_event(HandoffEventKind::CandidateReturned);
                        let _ = self.relay.broadcast(
                            payload,
                            Plan::Prepare {
                                round: request.context().round,
                            },
                        );
                        self.record_handoff_event(HandoffEventKind::RelayedBeforeCertification);
                        pending_propose = Some(Request(request, span, ProposalState::Held(payload)));
                        continue;
                    }
                    Ok(ProposalResponse::Prepared(Handoff::Vote(payload) | Handoff::Stage(payload))) => {
                        self.record_handoff_event(HandoffEventKind::CandidateReturned);
                        (Ok(payload), false)
                    }
                    Ok(ProposalResponse::Proposed(payload)) => (Ok(payload), false),
                    Ok(ProposalResponse::Released(payload)) => (Ok(payload), true),
                    Err(_) if request.is_handoff() => {
                        pending_propose = Some(Request(request, span, ProposalState::Closed));
                        continue;
                    }
                    Err(err) => (Err(err), false),
                };

                // Process the automaton's response
                let Some(proposed_view) =
                    span.in_scope(|| self.process_proposed(request, proposed, released))
                else {
                    continue;
                };
                view = proposed_view;
            },
            (round, span, verified) = verify_wait => {
                // Clear verify waiter
                pending_verify = None;

                // Process the automaton's response
                view = span.in_scope(|| self.process_verified(round, verified));
            },
            // Aborted futures are expected when old views are pruned
            Ok((round, span, certified)) = certify_wait else continue => {
                // Handle response to our certification request.
                view = round.view();
                (self, certification) = self
                    .process_certified(round, certified)
                    .instrument(span)
                    .await;
            },
            Some(msg) = self.mailbox_receiver.recv() else break => {
                // Handle messages from resolver and batcher
                let span = info_span!(
                    parent: msg.span(),
                    "simplex.voter.process",
                    operation = msg.name(),
                    epoch = self.state.epoch().traced(),
                    view = msg.view().traced()
                );
                let processed;
                (self, processed) = self
                    .process_message(&mut certificate, msg)
                    .instrument(span)
                    .await;
                let Some(processed_view) = processed else {
                    continue;
                };
                view = processed_view;
            },
            on_end => {
                // Attempt to send any new view messages
                //
                // The batcher buffers votes we construct here even before its update to the
                // message's view (own votes are bounded only by the retention floor) and
                // revisits them on the update sent below, so a multi-view jump delays their
                // processing. A vote for a view the batcher skipped is reported but not
                // assembled here. A peer that tracked the view may assemble its certificate,
                // and otherwise a later finalization covers it.
                let span = info_span!(
                    parent: self.state.view_span(view),
                    "simplex.voter.notify",
                    epoch = self.state.epoch().traced(),
                    view = view.traced()
                );
                self = async {
                    // Build and record everything that became available for `view`.
                    let mut staged;
                    (self, staged) = self.construct(view).await;
                    staged.nullify = nullify;
                    staged.certification = certification;
                    staged.certificate = certificate;

                    // A constructed notarize advances the optimistic frontier and
                    // can make child requests eligible. Start those requests before
                    // journal sync and publication. The next iteration polls their
                    // responses.
                    self.reconcile_application_requests(
                        &mut resolver,
                        &mut pending_propose,
                        &mut pending_verify,
                    ).await;

                    // Sync everything appended this iteration (during message
                    // processing and construction) in a single coalesced sync.
                    // This runs even if there is nothing to broadcast (e.g. a
                    // certification result was recorded) so every artifact is
                    // durable by the end of the iteration that appended it.
                    self = self.sync_journal().await?;

                    // Broadcast everything we built (and report it to the application).
                    self.notify(
                        &mut batcher,
                        &mut resolver,
                        &mut vote_sender,
                        &mut certificate_sender,
                        staged,
                    );
                    Ok::<_, journal::Error>(self)
                }
                .instrument(span)
                .await?;

                // Close the root span of any view the chain has now decided.
                // This runs after notify so the finalization broadcast and the
                // report into the application still nest under the view span.
                self.state.close_decided_spans();

                // Update the batcher if we have moved to a new view
                let current_view = self.state.current_view();
                if current_view > start {
                    let leader = self
                        .state
                        .leader_index(current_view)
                        .expect("leader not set");

                    // Forward only the previous view's proposal. After a
                    // multi-view jump, the network has moved past anything older.
                    let forwardable_proposal = current_view
                        .previous()
                        .and_then(|view| self.state.forwardable_proposal(view));

                    // If the leader nullified or is inactive, the batcher
                    // responds with a timeout that expires the view immediately
                    batcher.update(
                        self.state.view_span(current_view).clone(),
                        current_view,
                        leader,
                        self.state.last_finalized(),
                        forwardable_proposal,
                    );
                }
            },
        }

        // Sync and drop the journal
        self.journal
            .take()
            .expect("journal missing on voter exit")
            .sync_all()
            .await
            .map(drop)
    }
}
