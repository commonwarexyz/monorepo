//! The verifier: dispatches verification jobs to the strategy pools and forwards completions.

use super::{
    Config, Mailbox,
    mailbox::Message,
    metrics::{Metrics as ActorMetrics, VerificationKind},
    verify::{verify, verify_many},
    votes::VerifiedVotes,
};
use crate::{
    multimmit::{
        actors::{
            util::{WorkerPanicked, offload},
            voter::{Completed, Completions},
        },
        machine::{Verdict, VerificationCompletion, VerifyJob},
        scheme::{Generic, Scheme},
        types::Artifact,
    },
    types::{Attributable as _, Round},
};
use commonware_actor::mailbox;
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::select;
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, Metrics, Spawner,
    telemetry::{metrics::HistogramExt as _, traces::TracedExt as _},
};
use commonware_utils::{futures::Pool, sync::Mutex};
use rand::{SeedableRng as _, rngs::StdRng};
use rand_core::CryptoRng;
use std::{
    collections::VecDeque, future::Future, marker::PhantomData, sync::Arc, time::SystemTime,
};
use tracing::{Span, debug_span, info_span};

/// Maximum concurrent bulk verification batches before newly arriving bulk jobs coalesce.
const MAX_BULK_INFLIGHT: usize = 2;

/// Maximum concurrent pure view-message verification batches before newly arriving votes coalesce.
const MAX_VOTE_INFLIGHT: usize = 1;

/// Maximum artifacts combined into one coalesced verification batch.
const MAX_COALESCE_ITEMS: usize = 64;

/// Scheduling class of a submitted verification batch.
#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum BatchClass {
    Immediate,
    Bulk,
    Vote,
}

/// One queued verification job waiting to join the next coalesced batch.
struct PendingJob<S: Scheme, D: Digest> {
    issued_at: SystemTime,
    span: Span,
    round: Round,
    job: VerifyJob<S, D>,
}

/// One finished job with the span of the caller that issued it.
type VerifyResult<S, D> = (Span, Result<VerificationCompletion<S, D>, WorkerPanicked>);

/// One finished batch with its scheduling class and individual job results.
type VerifyBatchResult<S, D> = (BatchClass, Vec<VerifyResult<S, D>>);

/// Batches in flight, completed in any order.
type VerifyResults<S, D> = Pool<'static, VerifyBatchResult<S, D>>;

/// Why the verifier stopped the loop that drives it.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Fatal {
    /// The voter sent more jobs than the configured in-flight bound.
    #[error("verification job accounting exceeded its configured bound")]
    JobBound,
    /// Carries the span of the job whose worker panicked.
    #[error("verification worker panicked")]
    WorkerPanicked(Span),
    /// The voter's completion path closed.
    #[error("voter completion path closed")]
    VoterClosed,
}

/// One input the verifier serves.
pub(crate) enum Event<S: Scheme, D: Digest> {
    /// A job message from the voter.
    Message(Message<S, D>),
    /// A finished batch of one or more jobs.
    Completed(VerifyBatchResult<S, D>),
}

/// Runs machine-issued verification jobs on the configured strategy pools.
///
/// The ingress loop owns the verifier and serves its inputs ahead of ingress traffic, as
/// [`ingress::Actor::start`] describes.
///
/// [`ingress::Actor::start`]: crate::multimmit::actors::ingress::Actor::start
pub(crate) struct Verifier<E, H, S, T, C>
where
    E: Clock + CryptoRng + Metrics + Spawner,
    H: Hasher,
    S: Scheme,
    T: Strategy,
    C: Strategy,
{
    context: Arc<E>,
    rng: Option<StdRng>,
    scheme: Arc<Generic<S>>,
    verified_votes: Arc<Mutex<VerifiedVotes<S, H::Digest>>>,
    pub(super) strategy: T,
    pub(super) critical_strategy: C,
    inflight_jobs: usize,
    active_jobs: usize,
    bulk_inflight: usize,
    vote_inflight: usize,
    pending_bulk: VecDeque<PendingJob<S, H::Digest>>,
    pending_bulk_items: usize,
    pending_votes: VecDeque<PendingJob<S, H::Digest>>,
    pending_vote_items: usize,
    mailbox: mailbox::Receiver<Message<S, H::Digest>>,
    jobs: VerifyResults<S, H::Digest>,
    metrics: Arc<ActorMetrics>,
    _hasher: PhantomData<H>,
}

impl<E, H, S, T, C> Verifier<E, H, S, T, C>
where
    E: Clock + CryptoRng + Metrics + Spawner,
    H: Hasher,
    S: Scheme,
    T: Strategy,
    C: Strategy,
{
    /// Creates the verifier and its job mailbox.
    pub(crate) fn new(context: E, config: Config<S, T, C>) -> (Self, Mailbox<S, H::Digest>) {
        let metrics = Arc::new(ActorMetrics::new(&context));
        let (sender, receiver) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        (
            Self {
                context: Arc::new(context),
                rng: None,
                verified_votes: Arc::new(Mutex::new(VerifiedVotes::new(
                    config.scheme.participants().as_ref().len(),
                ))),
                scheme: Arc::new(config.scheme),
                strategy: config.strategy,
                critical_strategy: config.critical_strategy,
                inflight_jobs: config.inflight_jobs.get(),
                active_jobs: 0,
                bulk_inflight: 0,
                vote_inflight: 0,
                pending_bulk: VecDeque::new(),
                pending_bulk_items: 0,
                pending_votes: VecDeque::new(),
                pending_vote_items: 0,
                mailbox: receiver,
                jobs: VerifyResults::default(),
                metrics,
                _hasher: PhantomData,
            },
            Mailbox::new(sender),
        )
    }

    /// Waits for the next input: a finished job first to release voter completions promptly,
    /// then a queued job message.
    ///
    /// Returns `None` once the job mailbox closes.
    pub(crate) async fn next(&mut self) -> Option<Event<S, H::Digest>> {
        select! {
            completion = self.jobs.next_completed() => Some(Event::Completed(completion)),
            message = self.mailbox.recv() => message.map(Event::Message),
        }
    }

    /// Serves one input: submits a job, or delivers a finished batch to `voter` and launches
    /// any coalesced jobs that accumulated while it ran.
    pub(crate) fn handle(
        &mut self,
        event: Event<S, H::Digest>,
        voter: &Completions<S, H::Digest>,
    ) -> Result<(), Fatal> {
        match event {
            Event::Message(Message::Verify {
                issued_at,
                span,
                round,
                job,
            }) => {
                self.dispatch(voter, span, round, job, issued_at)?;
                self.drain_ready_messages(voter)?;
                self.flush_coalesced();
                Ok(())
            }
            Event::Completed((class, completions)) => {
                self.active_jobs = self.active_jobs.saturating_sub(completions.len());
                match class {
                    BatchClass::Immediate => {}
                    BatchClass::Bulk => {
                        self.bulk_inflight = self.bulk_inflight.saturating_sub(1);
                    }
                    BatchClass::Vote => {
                        self.vote_inflight = self.vote_inflight.saturating_sub(1);
                    }
                }
                for completion in completions {
                    deliver(voter, completion)?;
                }
                self.drain_ready_messages(voter)?;
                self.flush_coalesced();
                Ok(())
            }
        }
    }

    /// Drains already-queued verification messages without blocking so they can join the next
    /// coalesced batch immediately.
    fn drain_ready_messages(&mut self, voter: &Completions<S, H::Digest>) -> Result<(), Fatal> {
        while self.active_jobs < self.inflight_jobs {
            let Ok(Message::Verify {
                issued_at,
                span,
                round,
                job,
            }) = self.mailbox.try_recv()
            else {
                break;
            };
            self.dispatch(voter, span, round, job, issued_at)?;
        }
        Ok(())
    }

    /// Returns whether `job` consists solely of non-conflicting DA votes whose verification is a
    /// pure structural precheck with zero cryptography.
    fn is_structural_da_votes(job: &VerifyJob<S, H::Digest>) -> bool {
        let items = job.items();
        if items.is_empty() {
            return false;
        }
        for (idx, item) in items.iter().enumerate() {
            let Artifact::DaVote(vote) = item.artifact() else {
                return false;
            };
            if !item.known().is_empty() {
                return false;
            }
            // Check against earlier items in the same batch for a conflicting header from the same
            // signer at the same (chain, height).
            for earlier in &items[..idx] {
                if let Artifact::DaVote(prev) = earlier.artifact()
                    && prev.signer() == vote.signer()
                    && prev.header().chain() == vote.header().chain()
                    && prev.header().height() == vote.header().height()
                    && prev.header() != vote.header()
                {
                    return false;
                }
            }
        }
        true
    }

    /// Returns whether every item in `job` is a pure view message (`Vote`, `NoVote`, or
    /// `Nullify`) that can safely coalesce with other arriving votes while a vote batch runs.
    fn is_view_messages_only(job: &VerifyJob<S, H::Digest>) -> bool {
        !job.items().is_empty()
            && job.items().iter().all(|item| {
                matches!(
                    item.artifact(),
                    Artifact::Vote(_) | Artifact::NoVote(_) | Artifact::Nullify(_)
                )
            })
    }

    /// Submits one job to the pool its items belong to, queues it for self-clocking batch
    /// coalescing while an earlier batch is running, or completes structural-only DA-vote jobs
    /// directly without touching the worker pool or shared vote cache.
    fn dispatch(
        &mut self,
        voter: &Completions<S, H::Digest>,
        span: Span,
        round: Round,
        job: VerifyJob<S, H::Digest>,
        issued_at: SystemTime,
    ) -> Result<(), Fatal> {
        if self.active_jobs >= self.inflight_jobs {
            return Err(Fatal::JobBound);
        }
        if Self::is_structural_da_votes(&job) {
            self.metrics.batch_size.observe(job.items().len() as f64);
            let now = self.context.current();
            self.metrics
                .verification_dispatch_wait
                .observe_between(issued_at, now);
            let verdicts = job
                .items()
                .iter()
                .map(|item| {
                    let Artifact::DaVote(vote) = item.artifact() else {
                        unreachable!();
                    };
                    Verdict::new(item.ticket(), self.scheme.precheck_da_vote(vote))
                })
                .collect();
            let completion = VerificationCompletion::with_validated(
                job.issued(),
                verdicts,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            );
            return deliver(voter, (span, Ok(completion)));
        }
        self.active_jobs += 1;
        // View-critical proposals and certificates always run immediately on the critical pool.
        // Pure view-message jobs and bulk data jobs coalesce whenever an earlier batch of the
        // same class is already running, amortizing batch-verification cryptography without adding
        // any idle delay or timers.
        if !job.view_critical() {
            self.pending_bulk_items += job.items().len();
            self.pending_bulk.push_back(PendingJob {
                issued_at,
                span,
                round,
                job,
            });
        } else if Self::is_view_messages_only(&job) {
            self.pending_vote_items += job.items().len();
            self.pending_votes.push_back(PendingJob {
                issued_at,
                span,
                round,
                job,
            });
        } else {
            self.metrics.batch_size.observe(job.items().len() as f64);
            let strategy = self.critical_strategy.clone();
            let verification = self.verification(strategy, span, round, job, issued_at);
            self.jobs
                .push(async move { (BatchClass::Immediate, vec![verification.await]) });
        }
        Ok(())
    }

    /// Launches coalesced vote and bulk batches whenever a concurrency slot is free or enough
    /// items have accumulated to fill a full batch.
    fn flush_coalesced(&mut self) {
        while !self.pending_votes.is_empty()
            && (self.vote_inflight < MAX_VOTE_INFLIGHT
                || (self.pending_vote_items >= 32 && self.vote_inflight < 2))
        {
            let batch = Self::take_coalesced(&mut self.pending_votes, &mut self.pending_vote_items);
            self.vote_inflight += 1;
            let strategy = self.critical_strategy.clone();
            let fut = self.verification_batch(strategy, BatchClass::Vote, batch);
            self.jobs.push(fut);
        }
        while !self.pending_bulk.is_empty()
            && (self.bulk_inflight < MAX_BULK_INFLIGHT
                || (self.pending_bulk_items >= MAX_COALESCE_ITEMS
                    && self.bulk_inflight < MAX_BULK_INFLIGHT * 2))
        {
            let batch = Self::take_coalesced(&mut self.pending_bulk, &mut self.pending_bulk_items);
            self.bulk_inflight += 1;
            let strategy = self.strategy.clone();
            let fut = self.verification_batch(strategy, BatchClass::Bulk, batch);
            self.jobs.push(fut);
        }
    }

    fn take_coalesced(
        queue: &mut VecDeque<PendingJob<S, H::Digest>>,
        pending_items: &mut usize,
    ) -> Vec<PendingJob<S, H::Digest>> {
        let mut batch = Vec::new();
        let mut items = 0usize;
        while let Some(front) = queue.front() {
            let next_items = front.job.items().len();
            if !batch.is_empty() && items + next_items > MAX_COALESCE_ITEMS {
                break;
            }
            let job = queue.pop_front().expect("front exists");
            *pending_items = pending_items.saturating_sub(next_items);
            items += next_items;
            batch.push(job);
        }
        batch
    }

    fn verification_batch<St: Strategy>(
        &mut self,
        strategy: St,
        class: BatchClass,
        mut pending: Vec<PendingJob<S, H::Digest>>,
    ) -> impl Future<Output = VerifyBatchResult<S, H::Digest>> + Send + 'static {
        let total_items: usize = pending.iter().map(|entry| entry.job.items().len()).sum();
        self.metrics.batch_size.observe(total_items as f64);
        if pending.len() == 1 {
            let entry = pending.pop().expect("single job");
            let verification = self.verification(
                strategy,
                entry.span,
                entry.round,
                entry.job,
                entry.issued_at,
            );
            return futures::future::Either::Left(async move { (class, vec![verification.await]) });
        }
        let kind = VerificationKind::of(&pending[0].job);
        let worker = worker_span(&pending[0].span, kind, pending[0].round, &pending[0].job);
        let dispatch = self.metrics.verification_dispatch_wait.clone();
        let queue = self.metrics.kinds[kind].queue.clone();
        let weight: usize = pending
            .iter()
            .map(|entry| Self::job_weight(&entry.job))
            .sum::<usize>()
            .max(1);
        let has_vote = pending.iter().any(|entry| {
            entry
                .job
                .items()
                .iter()
                .any(|item| matches!(item.artifact(), Artifact::Vote(_) | Artifact::NoVote(_)))
        });
        let scheme = Arc::clone(&self.scheme);
        let verified_votes = Arc::clone(&self.verified_votes);
        let metrics = Arc::clone(&self.metrics);
        let clock = Arc::clone(&self.context);
        let master = self.rng.get_or_insert_with(|| {
            let mut rng_ctx = self.context.child("rng");
            StdRng::from_rng(&mut rng_ctx)
        });
        let mut rng = StdRng::from_rng(master);
        futures::future::Either::Right(async move {
            let submitted = clock.current();
            let mut spans = Vec::with_capacity(pending.len());
            let mut rounds = Vec::with_capacity(pending.len());
            let mut jobs = Vec::with_capacity(pending.len());
            for entry in pending {
                dispatch.observe_between(entry.issued_at, submitted);
                spans.push(entry.span);
                rounds.push(entry.round);
                jobs.push(entry.job);
            }
            let (_, outcome) = offload(strategy, weight, worker, move |strategy: St| {
                queue.observe_between(submitted, clock.current());
                let timer = metrics.kinds[kind].latency.timer(clock.as_ref());
                let completions = verify_many::<H, _, _>(&jobs, &mut rng, &scheme, &strategy);
                if has_vote {
                    let mut cache = verified_votes.lock();
                    for ((job, completion), round) in jobs.iter().zip(&completions).zip(&rounds) {
                        cache.record_job(job, completion, *round, &metrics.verified_vote_lag);
                    }
                }
                timer.observe(clock.as_ref());
                completions
            })
            .await;
            let results = match outcome {
                Ok(completions) => spans
                    .into_iter()
                    .zip(completions)
                    .map(|(span, completion)| (span, Ok(completion)))
                    .collect(),
                Err(WorkerPanicked) => spans
                    .into_iter()
                    .map(|span| (span, Err(WorkerPanicked)))
                    .collect(),
            };
            (class, results)
        })
    }

    /// Estimates the relative cryptographic work of `job` for adaptive spawn placement.
    fn job_weight(job: &VerifyJob<S, H::Digest>) -> usize {
        let mut weight = 0usize;
        for item in job.items() {
            weight = weight.saturating_add(match item.artifact() {
                Artifact::Vqc(_) | Artifact::Lqc(_) => 64,
                Artifact::LeaderBlock(_) => 32,
                Artifact::DaCertificate(_) | Artifact::Nullification(_) => 8,
                Artifact::TransactionBlock(_)
                | Artifact::Vote(_)
                | Artifact::NoVote(_)
                | Artifact::Nullify(_) => 4,
                Artifact::DaVote(_) => 1,
            });
        }
        weight.max(1)
    }

    /// Submits one verification job immediately to `strategy`.
    ///
    /// The completion carries the caller's span so the voter can preserve trace causality.
    pub(super) fn verification<St: Strategy>(
        &mut self,
        strategy: St,
        span: Span,
        round: Round,
        job: VerifyJob<S, H::Digest>,
        issued_at: SystemTime,
    ) -> impl Future<Output = VerifyResult<S, H::Digest>> + Send + 'static {
        let kind = VerificationKind::of(&job);
        let worker = worker_span(&span, kind, round, &job);
        let dispatch = self.metrics.verification_dispatch_wait.clone();
        let queue = self.metrics.kinds[kind].queue.clone();
        let weight = Self::job_weight(&job);
        let has_certificate = job
            .items()
            .iter()
            .any(|item| matches!(item.artifact(), Artifact::Vqc(_) | Artifact::Lqc(_)));
        let has_vote = job
            .items()
            .iter()
            .any(|item| matches!(item.artifact(), Artifact::Vote(_) | Artifact::NoVote(_)));
        let scheme = Arc::clone(&self.scheme);
        let verified_votes = Arc::clone(&self.verified_votes);
        let metrics = Arc::clone(&self.metrics);
        let clock = Arc::clone(&self.context);
        let master = self.rng.get_or_insert_with(|| {
            let mut rng_ctx = self.context.child("rng");
            StdRng::from_rng(&mut rng_ctx)
        });
        let mut rng = StdRng::from_rng(master);
        async move {
            let submitted = clock.current();
            dispatch.observe_between(issued_at, submitted);
            let (_, outcome) = offload(strategy, weight, worker, move |strategy: St| {
                queue.observe_between(submitted, clock.current());
                let timer = metrics.kinds[kind].latency.timer(clock.as_ref());
                let mut job = job;
                if has_certificate {
                    {
                        let cache = verified_votes.lock();
                        job.extend_known(|view| cache.known(view));
                    }
                    observe_transcripts(&metrics, &job);
                }
                let completion = verify::<H, _, _>(&job, &mut rng, &scheme, &strategy);
                if has_vote {
                    verified_votes.lock().record_job(
                        &job,
                        &completion,
                        round,
                        &metrics.verified_vote_lag,
                    );
                }
                timer.observe(clock.as_ref());
                completion
            })
            .await;
            (span, outcome)
        }
    }
}

/// Opens the worker span of one job under `parent`.
///
/// Bulk jobs trace at debug level. Every other kind, including mixed jobs, may carry a vote or
/// certificate the round needs, so it traces at info level.
fn worker_span<S: Scheme, D: Digest>(
    parent: &Span,
    kind: VerificationKind,
    round: Round,
    job: &VerifyJob<S, D>,
) -> Span {
    let pool = if job.view_critical() {
        "critical"
    } else {
        "bulk"
    };
    if kind == VerificationKind::Bulk {
        debug_span!(
            parent: parent,
            "multimmit.batcher.verify",
            kind = kind.label(),
            epoch = round.epoch().get().traced(),
            view = round.view().get().traced(),
            job = job.issued().id().get().traced(),
            items = job.items().len().traced(),
            pool,
        )
    } else {
        info_span!(
            parent: parent,
            "multimmit.batcher.verify",
            kind = kind.label(),
            epoch = round.epoch().get().traced(),
            view = round.view().get().traced(),
            job = job.issued().id().get().traced(),
            items = job.items().len().traced(),
            pool,
        )
    }
}

/// Observes the transcript size and cached votes of every certificate in `job`.
fn observe_transcripts<S: Scheme, D: Digest>(metrics: &ActorMetrics, job: &VerifyJob<S, D>) {
    for item in job.items() {
        let signers = match item.artifact() {
            Artifact::Vqc(certificate) => certificate.tally().signers().count(),
            Artifact::Lqc(certificate) => certificate.tally().signers().count(),
            _ => continue,
        };
        metrics
            .certificate_transcript_messages
            .observe(signers as f64);
        metrics
            .certificate_known_messages
            .observe(item.known().len() as f64);
    }
}

/// Forwards one completion to the voter.
pub(super) fn deliver<S: Scheme, D: Digest>(
    voter: &Completions<S, D>,
    (span, outcome): VerifyResult<S, D>,
) -> Result<(), Fatal> {
    let completion = match outcome {
        Ok(completion) => completion,
        Err(WorkerPanicked) => return Err(Fatal::WorkerPanicked(span)),
    };
    if voter.completed(Completed { span, completion }).accepted() {
        Ok(())
    } else {
        Err(Fatal::VoterClosed)
    }
}
