//! Single-actor runtime shell for signature-free Simplex consensus.
//!
//! Drives the protocol [`State`] over one authenticated p2p channel, one segmented
//! journal (one section per [`VIEWS_PER_SECTION`] views), three runtime-clock timers (`t_l`,
//! `t_a`, `t_s`), and the application interfaces (`CertifiableAutomaton`, `Relay`, `Reporter`,
//! `Blocker`).
//!
//! ```text
//!   p2p Receiver (Message) ------+
//!   t_l / t_a / t_s (Clock) -----+--> State --> leading Output::Relay (immediate)
//!   propose / verify / certify --+                 |
//!                                                  v
//!                                      Output::Record -> journal append, ordered syncs
//!                                                  |
//!                                                  v
//!                                      synchronous effects in order:
//!                                      Broadcast and BroadcastFinalized (prio),
//!                                      BroadcastBatch, BroadcastHave, SendFinalization, Block,
//!                                      Report, Entered (re-arm t_l, t_a), Pruned (abort)
//!                                                  |
//!                                                  v
//!                                      async effects (after all sends):
//!                                      automaton.propose / verify / certify, journal.prune
//! ```

use crate::{
    CertifiableAutomaton, Relay, Reporter, Viewable,
    simplex::{
        Plan,
        elector::{Elector, Scheduled},
        types::{CertificateActivity, Context, Finalization},
        unsigned::{
            state::{BlockReason, Output, State, TimeoutReason},
            types::{
                Batch, Candidate, FUTURE_VIEW_BUDGET, Id, MAX_BATCH_SIZE, Message, NullifiedBitmap,
                Record, Statement,
            },
            verifier::{Certificate, Finalizer, Unsigned, Verifier},
        },
    },
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Digest, PublicKey,
    certificate::{Roster as _, Verifier as _},
};
use commonware_macros::select_loop;
use commonware_p2p::{
    Blocker, Receiver, Recipients, Sender,
    utils::codec::{WrappedReceiver, WrappedSender},
};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, ReadOptions, Spawner, Storage,
    buffer::paged::CacheRef,
    spawn_cell,
    telemetry::metrics::{
        Counter, CounterFamily, EncodeLabelSet, EncodeLabelValue, Gauge, GaugeExt as _,
        MetricsExt as _,
    },
};
use commonware_storage::journal::{
    self,
    segmented::variable::{Config as JConfig, Journal},
};
use commonware_utils::{
    bitmap::BitMap,
    channel::oneshot,
    futures::{AbortablePool, Aborter, rebind},
    ordered::Quorum as _,
};
use core::{
    future::Future,
    pin::Pin,
    task::{self, Poll},
};
use futures::TryFutureExt as _;
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    time::{Duration, SystemTime},
};
use tracing::{debug, info, warn};

/// Configuration passed from [`Engine`](super::Engine) to [`Actor`].
pub(super) struct ActorConfig<P, L, B, D, A, R, Rep, F = Unsigned>
where
    P: PublicKey,
    F: Finalizer,
    L: Elector<Verifier<P, F>, Mode = Scheduled>,
    B: Blocker<Name = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = CertificateActivity<Verifier<P, F>, D>>,
{
    pub verifier: Verifier<P, F>,
    pub elector: L,
    pub blocker: B,
    pub automaton: A,
    pub relay: R,
    pub reporter: Rep,
    pub partition: String,
    pub epoch: Epoch,
    pub floor: Candidate<D>,
    pub floor_cert: Option<Certificate<F::Certificate>>,
    pub generator: F::Generator,
    pub replay_buffer: NonZeroUsize,
    pub write_buffer: NonZeroUsize,
    pub page_cache: CacheRef,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    pub summary_interval: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimerKind {
    Leader,
    Certification,
    Summary,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
enum TimeoutMetricReason {
    Leader,
    Certification,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct TimeoutMetric {
    leader: String,
    reason: TimeoutMetricReason,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
enum BlockMetricReason {
    UnknownParticipant,
    Malformed,
    ConflictingNotarize,
    ConflictingFinalize,
    NullifyFinalize,
    InvalidSignature,
    InvalidCertificate,
}

impl From<BlockReason> for BlockMetricReason {
    fn from(reason: BlockReason) -> Self {
        match reason {
            BlockReason::UnknownParticipant => Self::UnknownParticipant,
            BlockReason::ConflictingNotarize => Self::ConflictingNotarize,
            BlockReason::ConflictingFinalize => Self::ConflictingFinalize,
            BlockReason::NullifyFinalize => Self::NullifyFinalize,
            BlockReason::InvalidSignature => Self::InvalidSignature,
            BlockReason::InvalidCertificate => Self::InvalidCertificate,
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct BlockMetric {
    reason: BlockMetricReason,
}

/// Deferred application request dispatched after all synchronous peer sends complete.
enum DeferredApp<P: PublicKey, D: Digest> {
    Propose(Context<D, P>),
    Verify {
        context: Context<D, P>,
        candidate_id: Id,
        payload: D,
    },
    Certify {
        round: Round,
        payload: D,
    },
}

/// Adapter polling an optional in-flight oneshot response in place.
struct Waiter<'a, M, T>(&'a mut Option<(M, oneshot::Receiver<T>)>);

impl<'a, M, T> Future for Waiter<'a, M, T> {
    type Output = (M, Result<T, oneshot::error::RecvError>);

    fn poll(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let Waiter(slot) = self.get_mut();
        let res = match slot.as_mut() {
            Some((_, receiver)) => match Pin::new(receiver).poll(cx) {
                Poll::Ready(res) => res,
                Poll::Pending => return Poll::Pending,
            },
            None => return Poll::Pending,
        };
        let (meta, _) = slot.take().expect("pending waiter must exist");
        Poll::Ready((meta, res))
    }
}

type PendingPropose<D> = Option<(View, oneshot::Receiver<D>)>;
type PendingVerify = Option<((View, Id), oneshot::Receiver<bool>)>;
type CertifyResult<D> = (Round, D, Result<bool, oneshot::error::RecvError>);

type ActorRecord<D, F> = Record<D, <F as Finalizer>::WireSignature, <F as Finalizer>::Certificate>;

/// Number of consecutive views whose records share one journal section.
pub(super) const VIEWS_PER_SECTION: u64 = 1_024;

/// Returns the journal section that holds the records of `view`.
pub(super) const fn section(view: View) -> u64 {
    view.get() / VIEWS_PER_SECTION
}

/// Single consensus actor owning [`State`], journal, timers, p2p channel, and app handles.
pub struct Actor<E, P, L, B, D, A, R, Rep, F = Unsigned>
where
    E: Clock + Spawner + Storage + Metrics,
    P: PublicKey,
    F: Finalizer,
    L: Elector<Verifier<P, F>, Mode = Scheduled>,
    B: Blocker<Name = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = CertificateActivity<Verifier<P, F>, D>>,
{
    context: ContextCell<E>,
    verifier: Verifier<P, F>,
    state: State<P, D, L, F>,
    blocker: B,
    automaton: A,
    relay: R,
    reporter: Rep,

    partition: String,
    replay_buffer: NonZeroUsize,
    write_buffer: NonZeroUsize,
    page_cache: CacheRef,
    journal: Option<Journal<E, ActorRecord<D, F>>>,
    /// The section that holds records appended since its last sync.
    dirty_section: Option<u64>,

    leader_timeout: Duration,
    certification_timeout: Duration,
    summary_interval: Duration,
    leader_deadline: Option<SystemTime>,
    certification_deadline: Option<SystemTime>,
    summary_deadline: SystemTime,

    current_view: Gauge,
    finalized_view: Gauge,
    tracked_window: Gauge,
    timeouts: CounterFamily<TimeoutMetric>,
    summaries_sent: Counter,
    blocked_peers: CounterFamily<BlockMetric>,
}

impl<E, P, L, B, D, A, R, Rep, F> Actor<E, P, L, B, D, A, R, Rep, F>
where
    E: Clock + Spawner + Storage + Metrics,
    P: PublicKey,
    F: Finalizer,
    L: Elector<Verifier<P, F>, Mode = Scheduled>,
    B: Blocker<Name = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = CertificateActivity<Verifier<P, F>, D>>,
{
    pub(super) fn new(context: E, cfg: ActorConfig<P, L, B, D, A, R, Rep, F>) -> Self {
        let current_view = context.gauge("current_view", "current consensus view");
        let finalized_view = context.gauge("finalized_view", "highest finalized consensus view");
        let tracked_window = context.gauge(
            "tracked_window",
            "tracked window length (current view minus highest finalized view)",
        );
        let timeouts = context.family("timeouts", "number of view timeouts");
        let summaries_sent =
            context.counter("summaries_sent", "number of summary batches broadcast");
        let blocked_peers = context.family("blocked_peers", "number of peer blocks issued");

        let state = State::from_resolved_floor(
            cfg.epoch,
            cfg.verifier.clone(),
            cfg.elector,
            cfg.floor,
            cfg.floor_cert,
            cfg.generator,
        );
        let now = context.current();

        Self {
            context: ContextCell::new(context),
            verifier: cfg.verifier,
            state,
            blocker: cfg.blocker,
            automaton: cfg.automaton,
            relay: cfg.relay,
            reporter: cfg.reporter,

            partition: cfg.partition,
            replay_buffer: cfg.replay_buffer,
            write_buffer: cfg.write_buffer,
            page_cache: cfg.page_cache,
            journal: None,
            dirty_section: None,

            leader_timeout: cfg.leader_timeout,
            certification_timeout: cfg.certification_timeout,
            summary_interval: cfg.summary_interval,
            leader_deadline: None,
            certification_deadline: None,
            summary_deadline: now + cfg.summary_interval,

            current_view,
            finalized_view,
            tracked_window,
            timeouts,
            summaries_sent,
            blocked_peers,
        }
    }

    /// Spawns the actor loop onto its runtime context.
    pub fn start(
        mut self,
        sender: impl Sender<Name = P>,
        receiver: impl Receiver<Name = P>,
    ) -> Handle<()> {
        spawn_cell!(
            self.context,
            self.run(sender, receiver).unwrap_or_else(|err| match err {
                journal::Error::Runtime(e) if e.is_closed_or_aborted() => {
                    debug!("journal interrupted, stopping unsigned simplex");
                }
                e => panic!("unsigned journal failed: {e}"),
            })
        )
    }

    fn update_gauges(&self) {
        let cv = self.state.current_view().get();
        let finalized = self.state.highest_finalized().view().get();
        let window = self.state.window_len();
        let _ = self.current_view.try_set(cv);
        let _ = self.finalized_view.try_set(finalized);
        let _ = self.tracked_window.try_set(window);
    }

    fn record_block(&self, reason: BlockMetricReason) {
        self.blocked_peers
            .get_or_create(&BlockMetric { reason })
            .inc();
    }

    fn record_timeout(&self, view: View, reason: TimeoutMetricReason) {
        let leader = self.state.leader(view);
        let leader_str = self
            .verifier
            .participants()
            .key(leader)
            .expect("elected leader is in committee")
            .to_string();
        self.timeouts
            .get_or_create(&TimeoutMetric {
                leader: leader_str,
                reason,
            })
            .inc();
    }

    /// Computes the earliest armed timer deadline and kind.
    ///
    /// View timers (`Leader` then `Certification`) win ties over `Summary` so a view timeout marks
    /// the view stuck before the periodic summary tick advances `tick_seq`.
    fn next_timer(&self) -> (SystemTime, TimerKind) {
        let mut best = (self.summary_deadline, TimerKind::Summary);
        if let Some(certification) = self.certification_deadline
            && certification <= best.0
        {
            best = (certification, TimerKind::Certification);
        }
        if let Some(leader) = self.leader_deadline
            && leader <= best.0
        {
            best = (leader, TimerKind::Leader);
        }
        best
    }

    fn handle_timer(&mut self, kind: TimerKind) -> Vec<Output<P, D, F>> {
        match kind {
            TimerKind::Leader => {
                self.leader_deadline = None;
                let cv = self.state.current_view();
                self.record_timeout(cv, TimeoutMetricReason::Leader);
                let outputs = self.state.timeout(cv, TimeoutReason::Leader);
                if outputs
                    .iter()
                    .any(|o| matches!(o, Output::BroadcastBatch(_)))
                {
                    self.summary_deadline = self.context.current() + self.summary_interval;
                }
                outputs
            }
            TimerKind::Certification => {
                self.certification_deadline = None;
                let cv = self.state.current_view();
                self.record_timeout(cv, TimeoutMetricReason::Certification);
                let outputs = self.state.timeout(cv, TimeoutReason::Certification);
                if outputs
                    .iter()
                    .any(|o| matches!(o, Output::BroadcastBatch(_)))
                {
                    self.summary_deadline = self.context.current() + self.summary_interval;
                }
                outputs
            }
            TimerKind::Summary => {
                self.summary_deadline = self.context.current() + self.summary_interval;
                self.state.summary_tick()
            }
        }
    }

    /// Appends one durable record to the section of its view. When the record belongs to
    /// another section than the dirty one, it syncs the dirty section first, so a crash keeps a
    /// prefix of the records in append order.
    async fn append_record(mut self, record: &ActorRecord<D, F>) -> Result<Self, journal::Error> {
        let section = section(record.view());
        if self.dirty_section.is_some_and(|dirty| dirty != section) {
            self = self.sync_dirty_section().await?;
        }
        rebind(&mut self.journal, |journal| journal.append(section, record)).await?;
        self.dirty_section = Some(section);
        Ok(self)
    }

    /// Syncs the dirty journal section, if any.
    async fn sync_dirty_section(mut self) -> Result<Self, journal::Error> {
        let Some(section) = self.dirty_section.take() else {
            return Ok(self);
        };
        rebind(&mut self.journal, |journal| journal.sync(section)).await?;
        Ok(self)
    }

    /// Flushes accumulated live statements (votes and decision statements) as priority batches
    /// of at most `MAX_BATCH_SIZE`. The sender splits consecutive live `Nullified` votes into
    /// groups of up to `FUTURE_VIEW_BUDGET` (16). It sends a singleton as a vote and each longer
    /// group as a bitmap, so a receiver admits the same views above its current view as from the
    /// separate votes.
    fn flush_live_votes<T: Sender<Name = P>>(
        sender: &mut WrappedSender<T, Message<D, F>>,
        live_votes: &mut Vec<Statement<D, F::WireSignature>>,
    ) {
        let mut statements: Vec<Statement<D, F::WireSignature>> =
            Vec::with_capacity(live_votes.len());
        for stmt in live_votes.drain(..) {
            if let (Some(last), Statement::Nullified(round)) = (statements.last_mut(), &stmt) {
                let view = round.view();
                match last {
                    Statement::Nullified(prev) if view.previous() == Some(prev.view()) => {
                        *last = Statement::NullifiedBitmap(
                            NullifiedBitmap::new(round.epoch(), prev.view(), BitMap::ones(2))
                                .expect("own votes lie below view u64::MAX"),
                        );
                        continue;
                    }
                    Statement::NullifiedBitmap(bm)
                        if view.previous() == Some(bm.end_view())
                            && bm.bits().len() < FUTURE_VIEW_BUDGET as u64 =>
                    {
                        assert!(bm.try_set_view(view), "a group takes its next view");
                        continue;
                    }
                    _ => {}
                }
            }
            statements.push(stmt);
        }
        for chunk in statements.chunks(MAX_BATCH_SIZE) {
            let batch = Batch::new(chunk.to_vec()).expect("chunk is non-empty");
            sender.send(Recipients::All, Message::Batch(batch), true);
        }
    }

    /// Executes a batch of state outputs while enforcing durability and send-before-await order.
    ///
    /// 1. A `Relay` runs immediately so payload bytes overlap disk sync. `State` emits it only as
    ///    the first output of `proposed`, before the `Record` of the leader's `Notarize`.
    /// 2. Every `Record` in `outputs` is appended in order. The dirty section is synced before
    ///    the first append to another section, so a crash keeps a prefix of the records in append
    ///    order. After the last append, the turn syncs the dirty section if it appended an own
    ///    vote, a `Finalized` or a `Floor` record, if it prunes, or if `flush` is set (a timer
    ///    turn). A turn that appends only `Notarized`, `Nullified` and `Certified` receipts
    ///    leaves its section dirty, so its reports, view entry and application requests can run
    ///    before the receipts are durable. No consensus broadcast and no prune runs while a section
    ///    is dirty. An answer to a peer's `Have` carries a durable certificate. It does not
    ///    depend on any unsynced receipts.
    /// 3. All synchronous effects (`Broadcast`, `BroadcastFinalized`, `BroadcastBatch`, `Block`,
    ///    `BroadcastHave`, `SendFinalization`, `Report`, `Entered`, `Pruned` abort) run in order.
    ///    The actor sends all peer messages before it awaits the application.
    /// 4. Deferred application calls (`Propose`, `Verify`, `Certify`) run after all sends and
    ///    any required sync. `journal.prune` runs after them and after the sync.
    #[allow(clippy::too_many_arguments)]
    async fn execute_outputs<T: Sender<Name = P>>(
        mut self,
        outputs: Vec<Output<P, D, F>>,
        flush: bool,
        sender: &mut WrappedSender<T, Message<D, F>>,
        pending_propose: &mut PendingPropose<D>,
        pending_verify: &mut PendingVerify,
        certify_pool: &mut AbortablePool<'static, CertifyResult<D>>,
        certify_aborters: &mut BTreeMap<(View, D), Aborter>,
    ) -> Result<Self, journal::Error> {
        // Phase 1: relay any proposal payload, then append every Output::Record in order, syncing
        // each section before the next one, and sync the last section when the turn needs it.
        let mut sync = flush;
        for output in &outputs {
            match output {
                Output::Relay { round, payload } => {
                    let _ = self
                        .relay
                        .broadcast(*payload, Plan::Propose { round: *round });
                }
                Output::Record(record) => {
                    sync |= !matches!(
                        record,
                        Record::Notarized { .. }
                            | Record::Nullified { .. }
                            | Record::Certified { .. }
                    );
                    self = self.append_record(record).await?;
                }
                Output::Pruned(_) => sync = true,
                _ => {}
            }
        }
        if sync {
            self = self.sync_dirty_section().await?;
        }
        assert!(
            self.dirty_section.is_none()
                || !outputs.iter().any(|output| matches!(
                    output,
                    Output::Broadcast(_)
                        | Output::BroadcastFinalized(_)
                        | Output::BroadcastBatch(_)
                        | Output::BroadcastHave(..)
                        | Output::Pruned(_)
                )),
            "journal must be synced before a broadcast or a prune"
        );

        // Phase 2: execute all synchronous side effects in output order before any await.
        let mut live_votes: Vec<Statement<D, F::WireSignature>> = Vec::new();
        let mut deferred_app: Vec<DeferredApp<P, D>> = Vec::new();
        let mut prune_to: Option<View> = None;

        for output in outputs {
            match output {
                Output::Record(_) | Output::Relay { .. } => {}
                Output::Broadcast(vote) => {
                    live_votes.push(Statement::from(vote));
                }
                Output::BroadcastFinalized(candidate) => {
                    live_votes.push(Statement::Finalized(candidate));
                }
                Output::BroadcastBatch(batch) => {
                    Self::flush_live_votes(sender, &mut live_votes);
                    self.summaries_sent.inc();
                    sender.send(Recipients::All, Message::Batch(batch), false);
                }
                Output::BroadcastHave(round, target) => {
                    Self::flush_live_votes(sender, &mut live_votes);
                    sender.send(Recipients::All, Message::Have(round, target), false);
                }
                Output::SendFinalization { to, finalization } => {
                    Self::flush_live_votes(sender, &mut live_votes);
                    let peer = self
                        .verifier
                        .participants()
                        .key(to)
                        .cloned()
                        .expect("the requesting peer belongs to the committee");
                    sender.send(
                        Recipients::One(peer),
                        Message::Finalization {
                            proposal: finalization.proposal,
                            certificate: finalization.certificate,
                        },
                        false,
                    );
                }
                Output::Block {
                    sender: peer_id,
                    reason,
                } => {
                    let peer = self
                        .verifier
                        .participants()
                        .key(peer_id)
                        .cloned()
                        .expect("the message sender belongs to the committee");
                    commonware_p2p::block!(
                        self.blocker,
                        peer,
                        ?reason,
                        "blocking faulty participant"
                    );
                    self.record_block(reason.into());
                }
                Output::Report(activity) => {
                    let _ = self.reporter.report(activity);
                }
                Output::Entered { view, leader } => {
                    let now = self.context.current();
                    self.leader_deadline = Some(now + self.leader_timeout);
                    self.certification_deadline = Some(now + self.certification_timeout);
                    if pending_propose.as_ref().is_some_and(|(v, _)| *v < view) {
                        *pending_propose = None;
                    }
                    if pending_verify.as_ref().is_some_and(|((v, _), _)| *v < view) {
                        *pending_verify = None;
                    }
                    debug!(%view, %leader, "entered view");
                }
                Output::Pruned(view) => {
                    prune_to = Some(prune_to.map_or(view, |prev| prev.max(view)));
                    certify_aborters.retain(|(v, _), _| *v > view);
                }
                Output::Propose(context) => {
                    deferred_app.push(DeferredApp::Propose(context));
                }
                Output::Verify {
                    context,
                    candidate_id,
                    payload,
                } => {
                    deferred_app.push(DeferredApp::Verify {
                        context,
                        candidate_id,
                        payload,
                    });
                }
                Output::Certify { round, payload } => {
                    deferred_app.push(DeferredApp::Certify { round, payload });
                }
            }
        }
        Self::flush_live_votes(sender, &mut live_votes);
        self.update_gauges();

        // Phase 3: dispatch deferred application requests after every peer send has gone out.
        for req in deferred_app {
            match req {
                DeferredApp::Propose(context) => {
                    let view = context.round.view();
                    if view != self.state.current_view() {
                        continue;
                    }
                    let rx = self.automaton.propose(context).await;
                    *pending_propose = Some((view, rx));
                }
                DeferredApp::Verify {
                    context,
                    candidate_id,
                    payload,
                } => {
                    let view = context.round.view();
                    if view != self.state.current_view() {
                        continue;
                    }
                    let rx = self.automaton.verify(context, payload).await;
                    *pending_verify = Some(((view, candidate_id), rx));
                }
                DeferredApp::Certify { round, payload } => {
                    let view = round.view();
                    if view <= self.state.highest_finalized().view() {
                        continue;
                    }
                    let rx = self.automaton.certify(round, payload).await;
                    let aborter = certify_pool.push(async move { (round, payload, rx.await) });
                    certify_aborters.insert((view, payload), aborter);
                }
            }
        }

        // Phase 4: prune the journal sections below the section of the newly durable floor. The
        // floor's section keeps the records of lower views that share it, and replay drops them
        // at the floor record.
        if let Some(view) = prune_to {
            rebind(&mut self.journal, |journal| journal.prune(section(view))).await?;
        }

        Ok(self)
    }

    async fn run(
        mut self,
        sender: impl Sender<Name = P>,
        receiver: impl Receiver<Name = P>,
    ) -> Result<(), journal::Error> {
        let mut sender: WrappedSender<_, Message<D, F>> = WrappedSender::new(sender);
        let mut receiver: WrappedReceiver<_, Message<D, F>> = WrappedReceiver::new(
            (MAX_BATCH_SIZE, self.verifier.certificate_codec_config()),
            receiver,
        );

        // Open and replay the journal before emitting or sending anything.
        let start = self.context.current();
        let mut replay = Journal::<_, ActorRecord<D, F>>::init(
            self.context.child("journal"),
            JConfig {
                partition: self.partition.clone(),
                compression: None,
                codec_config: self.verifier.certificate_codec_config(),
                page_cache: self.page_cache.clone(),
                write_buffer: self.write_buffer,
                replay_buffer: self.replay_buffer,
            },
            ReadOptions::DONT_CACHE,
        )
        .await?;

        while let Some(item) = replay.next().await {
            let (_, _, _, record) = item?;
            self.state
                .replay(record)
                .expect("unable to replay record into state");
        }
        self.journal = Some(replay.finish()?);

        // Activate live execution, re-report durable finalizations, and arm view timers.
        let mut pending_propose: PendingPropose<D> = None;
        let mut pending_verify: PendingVerify = None;
        let mut certify_pool: AbortablePool<'static, CertifyResult<D>> = AbortablePool::default();
        let mut certify_aborters: BTreeMap<(View, D), Aborter> = BTreeMap::new();

        let init_outputs = self.state.end_replay();
        self = self
            .execute_outputs(
                init_outputs,
                false,
                &mut sender,
                &mut pending_propose,
                &mut pending_verify,
                &mut certify_pool,
                &mut certify_aborters,
            )
            .await?;

        self.summary_deadline = self.context.current() + self.summary_interval;
        let elapsed = self
            .context
            .current()
            .duration_since(start)
            .unwrap_or_default();
        info!(
            current_view = %self.state.current_view(),
            finalized_view = %self.state.highest_finalized().view(),
            ?elapsed,
            "unsigned simplex initialized"
        );

        select_loop! {
            self.context,
            on_start => {
                let (next_deadline, timer_kind) = self.next_timer();
                let propose_wait = Waiter(&mut pending_propose);
                let verify_wait = Waiter(&mut pending_verify);
                let certify_wait = certify_pool.next_completed();
            },
            on_stopped => {
                debug!("context shutdown, stopping unsigned simplex actor");
            },
            _ = self.context.sleep_until(next_deadline) => {
                let outputs = self.handle_timer(timer_kind);
                self = self
                    .execute_outputs(
                        outputs,
                        true,
                        &mut sender,
                        &mut pending_propose,
                        &mut pending_verify,
                        &mut certify_pool,
                        &mut certify_aborters,
                    )
                    .await?;
            },
            (view, res) = propose_wait => {
                let payload = match res {
                    Ok(payload) => Some(payload),
                    Err(err) => {
                        debug!(?err, %view, "propose response dropped");
                        None
                    }
                };
                let outputs = self.state.proposed(view, payload);
                self = self
                    .execute_outputs(
                        outputs,
                        false,
                        &mut sender,
                        &mut pending_propose,
                        &mut pending_verify,
                        &mut certify_pool,
                        &mut certify_aborters,
                    )
                    .await?;
            },
            ((view, candidate_id), res) = verify_wait => {
                let ok = match res {
                    Ok(ok) => ok,
                    Err(err) => {
                        debug!(?err, %view, "verify response dropped");
                        false
                    }
                };
                let outputs = self.state.verified(view, candidate_id, ok);
                self = self
                    .execute_outputs(
                        outputs,
                        false,
                        &mut sender,
                        &mut pending_propose,
                        &mut pending_verify,
                        &mut certify_pool,
                        &mut certify_aborters,
                    )
                    .await?;
            },
            Ok((round, payload, res)) = certify_wait else continue => {
                certify_aborters.remove(&(round.view(), payload));
                let success = match res {
                    Ok(success) => success,
                    Err(err) => {
                        // Leave certification unset. The certification timer can still nullify
                        // the current view if it is unlocked. On restart the engine requests
                        // missing verdicts for unfinalized notarized candidates.
                        warn!(?err, ?round, "certify response dropped");
                        continue;
                    }
                };
                let outputs = self.state.certified(round, payload, success);
                self = self
                    .execute_outputs(
                        outputs,
                        false,
                        &mut sender,
                        &mut pending_propose,
                        &mut pending_verify,
                        &mut certify_pool,
                        &mut certify_aborters,
                    )
                    .await?;
            },
            Ok((peer, message)) = receiver.recv() else break => {
                let Some(sender_id) = self.verifier.participants().index(&peer) else {
                    commonware_p2p::block!(self.blocker, peer, "unknown participant");
                    self.record_block(BlockMetricReason::UnknownParticipant);
                    continue;
                };
                if Some(sender_id) == self.state.me() {
                    debug!(%sender_id, "dropping self-sent message");
                    continue;
                }
                let Ok(message) = message else {
                    commonware_p2p::block!(self.blocker, peer, "malformed message");
                    self.record_block(BlockMetricReason::Malformed);
                    continue;
                };
                let outputs = match message {
                    Message::Batch(batch) => self.state.batch(sender_id, batch),
                    Message::Have(round, target) => self.state.have(sender_id, round, target),
                    Message::Finalization { proposal, certificate } => self.state.finalization(
                        sender_id,
                        Finalization { proposal, certificate },
                    ),
                };
                self = self
                    .execute_outputs(
                        outputs,
                        false,
                        &mut sender,
                        &mut pending_propose,
                        &mut pending_verify,
                        &mut certify_pool,
                        &mut certify_aborters,
                    )
                    .await?;
            },
        }

        // Sync any open journal sections on a clean stop.
        self.journal
            .take()
            .expect("journal missing on actor exit")
            .sync_all()
            .await?;
        Ok(())
    }
}
