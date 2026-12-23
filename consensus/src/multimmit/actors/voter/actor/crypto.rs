//! Signing, certificate assembly, and nullification recovery on the critical pool.

use super::{DigestOf, Fatal, Finished, VoterTypes};
use crate::{
    Viewable as _,
    multimmit::{
        actors::{
            util::{Tether, WorkerPanicked, offload},
            voter::{
                tasks::{TaskClass, TaskError, TaskPermit, TaskReservations},
                telemetry::{TraceContext, metrics::Metrics},
            },
        },
        machine::{
            EffectId, Generation, Issued, LqcAggregateCompletion, LqcAggregateJob,
            NullificationRecoveryCompletion, NullificationRecoveryJob, SignRequest,
            VqcAggregateCompletion, VqcAggregateJob,
        },
        scheme::{Error as SchemeError, Generic, Scheme, SignatureVerification},
        types::Artifact,
    },
    types::View,
};
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock,
    telemetry::metrics::{Histogram, HistogramExt as _},
};
use commonware_utils::{Array, futures::Pool};
use futures::{
    FutureExt as _, TryFutureExt as _,
    future::{BoxFuture, MaybeDone, maybe_done},
};
use rand::{SeedableRng as _, rngs::StdRng};
use rand_core::CryptoRng;
use std::{
    collections::BTreeMap,
    ops::Bound::{Excluded, Unbounded},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::SystemTime,
};
use tracing::{Span, debug};

/// One completed signature, certificate assembly, or recovery.
pub(crate) enum CryptoOutcome<S: Scheme, D: Digest> {
    Signed {
        id: EffectId,
        generation: Generation,
        artifact: Arc<Artifact<S, D>>,
    },
    SignedBatch {
        id: EffectId,
        generation: Generation,
        artifacts: Vec<Artifact<S, D>>,
    },
    NullificationRecovered {
        started_at: SystemTime,
        completion: NullificationRecoveryCompletion<S>,
    },
    VqcAggregated {
        view: View,
        completion: Box<VqcAggregateCompletion<S, D>>,
    },
    LqcAggregated {
        view: View,
        completion: Box<LqcAggregateCompletion<S, D>>,
    },
}

/// An operation's result as it returns from the pool: its outcome, or a worker panic.
pub(crate) type CryptoResult<S, D> =
    Result<Result<CryptoOutcome<S, D>, SchemeError>, WorkerPanicked>;

/// A leader-path certificate assembled from a machine-selected, preverified quorum.
pub(crate) trait QuorumJob<H: Hasher, P: Array, S: Scheme>: Send + 'static {
    /// Returns the view whose leader the certificate names.
    fn view(&self) -> View;

    /// Assembles the certificate on `strategy`, checks it against this job, and wraps it.
    fn assemble<St: Strategy>(
        &self,
        rng: &mut impl CryptoRng,
        scheme: &Generic<S>,
        strategy: &St,
    ) -> Result<CryptoOutcome<S, H::Digest>, SchemeError>;
}

impl<H: Hasher, P: Array, S: Scheme> QuorumJob<H, P, S> for VqcAggregateJob<S, H::Digest> {
    fn view(&self) -> View {
        self.leader().view()
    }

    fn assemble<St: Strategy>(
        &self,
        rng: &mut impl CryptoRng,
        scheme: &Generic<S>,
        strategy: &St,
    ) -> Result<CryptoOutcome<S, H::Digest>, SchemeError> {
        let messages = self.messages().collect::<Vec<_>>();
        let certificate = scheme.assemble_vqc_with::<_, H, _>(
            rng,
            self.leader().clone(),
            &messages,
            SignatureVerification::Preverified,
            strategy,
        )?;
        let completion =
            VqcAggregateCompletion::prepare::<H>(self, certificate, scheme.codec_config())?;
        Ok(CryptoOutcome::VqcAggregated {
            view: QuorumJob::<H, P, S>::view(self),
            completion: Box::new(completion),
        })
    }
}

impl<H: Hasher, P: Array, S: Scheme> QuorumJob<H, P, S> for LqcAggregateJob<S, H::Digest> {
    fn view(&self) -> View {
        self.leader().view()
    }

    fn assemble<St: Strategy>(
        &self,
        rng: &mut impl CryptoRng,
        scheme: &Generic<S>,
        strategy: &St,
    ) -> Result<CryptoOutcome<S, H::Digest>, SchemeError> {
        let votes = self.votes().cloned().collect::<Vec<_>>();
        let certificate = scheme.assemble_lqc_with::<_, H, _>(
            rng,
            self.leader().clone(),
            &votes,
            SignatureVerification::Preverified,
            strategy,
        )?;
        let completion =
            LqcAggregateCompletion::prepare::<H>(self, certificate, scheme.codec_config())?;
        Ok(CryptoOutcome::LqcAggregated {
            view: QuorumJob::<H, P, S>::view(self),
            completion: Box::new(completion),
        })
    }
}

/// A durable signing choice keeps its identity and its request order across a refill.
struct SigningJob<S: Scheme, D: Digest> {
    issued: Issued<EffectId>,
    requests: Arc<[SignRequest<S, D>]>,
    span: Span,
}

/// Control requests may spend the reserved tail and take priority over data.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Priority {
    Control,
    Data,
}

type Reservation<S> = MaybeDone<BoxFuture<'static, Result<Arc<Generic<S>>, SchemeError>>>;
type ReadySigner<S> = (TaskPermit, Arc<Generic<S>>);

struct Waiting<S: Scheme, D: Digest> {
    job: SigningJob<S, D>,
    root: Span,
    keys: Reservation<S>,
}

impl<S: Scheme, D: Digest> Waiting<S, D> {
    /// Wait for keys before taking worker capacity. Keep the same keys if a
    /// smaller job fits while this one is waiting for the pool to drain. Once
    /// the epoch's keys are spent the job waits until its effect is retired.
    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
        tasks: &mut TaskReservations,
    ) -> Poll<Result<ReadySigner<S>, Fatal>> {
        ready!(self.keys.poll_unpin(cx));
        let reservation = Pin::new(&mut self.keys)
            .output_mut()
            .expect("completed reservation");
        let scheme = match reservation {
            Ok(scheme) => scheme,
            Err(SchemeError::Exhausted) => return Poll::Pending,
            Err(error) => return Poll::Ready(Err(error.clone().into())),
        };
        match tasks.reserve_units(TaskClass::LocalSigning, self.job.requests.len()) {
            Ok(permit) => Poll::Ready(Ok((permit, Arc::clone(scheme)))),
            Err(TaskError::ClassFull) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error.into())),
        }
    }
}

/// Runs local cryptography on the critical pool and collects the results.
pub(crate) struct CryptoExecutor<T: VoterTypes> {
    scheme: Arc<Generic<T::Scheme>>,
    critical: T::CriticalStrategy,
    tether: Tether,
    clock: Arc<T::Context>,
    /// Seeds the randomness of each certificate assembly and nullification recovery.
    rng: StdRng,
    pool: Pool<'static, Finished<CryptoResult<T::Scheme, DigestOf<T>>>>,
    // At most one reservation per authorized outbox effect.
    waiting: BTreeMap<(Priority, EffectId), Waiting<T::Scheme, DigestOf<T>>>,
    signing_wait: Histogram,
    aggregation_wait: Histogram,
}

impl<T: VoterTypes> CryptoExecutor<T> {
    pub(crate) fn new(
        scheme: Arc<Generic<T::Scheme>>,
        critical: T::CriticalStrategy,
        tether: Tether,
        mut clock: T::Context,
        metrics: &Metrics,
    ) -> Self {
        let rng = StdRng::from_rng(&mut clock);
        Self {
            rng,
            scheme,
            critical,
            tether,
            clock: Arc::new(clock),
            pool: Pool::default(),
            waiting: BTreeMap::new(),
            signing_wait: metrics.crypto_submit_wait_signing.clone(),
            aggregation_wait: metrics.crypto_submit_wait_aggregation.clone(),
        }
    }

    /// Returns the scheme the executor signs and assembles with.
    pub(crate) const fn scheme(&self) -> &Arc<Generic<T::Scheme>> {
        &self.scheme
    }

    /// Without a reservation the job goes straight to the pool. Otherwise it waits for
    /// enough keys to finish the entire effect, even across forest rotations.
    pub(super) fn sign(
        &mut self,
        tasks: &mut TaskReservations,
        issued: Issued<EffectId>,
        requests: Arc<[SignRequest<T::Scheme, DigestOf<T>>]>,
        span: Span,
        root: &Span,
    ) -> Result<(), Fatal> {
        let job = SigningJob {
            issued,
            requests,
            span,
        };
        let count = job.requests.len();
        debug_assert!(count > 0, "a signing effect must contain a request");
        let control = job
            .requests
            .iter()
            .all(|request| request.consensus_view().is_some());
        let Some(keys) = T::Scheme::reserve(&self.scheme, count, control) else {
            let permit = tasks.reserve_units(TaskClass::LocalSigning, count)?;
            self.submit_signing(permit, Arc::clone(&self.scheme), job, root);
            return Ok(());
        };
        let priority = if control {
            Priority::Control
        } else {
            Priority::Data
        };
        self.waiting
            .entry((priority, issued.id()))
            .or_insert_with(|| Waiting {
                job,
                root: root.clone(),
                keys: maybe_done(keys.map_ok(Arc::new).boxed()),
            });
        Ok(())
    }

    /// Poll each reservation at most once per turn, in priority and effect order.
    pub(super) fn dispatch_ready(
        &mut self,
        cx: &mut Context<'_>,
        tasks: &mut TaskReservations,
        is_live: impl Fn(EffectId) -> bool,
    ) -> Result<(), Fatal> {
        // View compaction and finality can retire a signing choice while it
        // waits for keys. Dropping its reservation burns any partial grant.
        self.waiting.retain(|&(_, id), _| is_live(id));
        let mut start = Unbounded;
        while let Some((key, result)) =
            self.waiting
                .range_mut((start, Unbounded))
                .find_map(|(&key, waiting)| match waiting.poll_ready(cx, tasks) {
                    Poll::Pending => None,
                    Poll::Ready(result) => Some((key, result)),
                })
        {
            let waiting = self.waiting.remove(&key).expect("polled job");
            let (permit, scheme) = result?;
            self.submit_signing(permit, scheme, waiting.job, &waiting.root);
            start = Excluded(key);
        }
        Ok(())
    }

    /// Publish one completion only after all signatures succeed, in request order.
    fn submit_signing(
        &mut self,
        permit: TaskPermit,
        scheme: Arc<Generic<T::Scheme>>,
        job: SigningJob<T::Scheme, DigestOf<T>>,
        root: &Span,
    ) {
        let SigningJob {
            issued,
            requests,
            span,
        } = job;
        let (id, generation) = (issued.id(), issued.generation());
        debug!(
            task = permit.id(),
            units = requests.len(),
            class = ?TaskClass::LocalSigning,
            "reserved crypto task and completion"
        );
        self.submit(
            permit,
            requests.len().saturating_mul(8),
            self.signing_wait.clone(),
            span,
            root,
            move |strategy| {
                if let [request] = requests.as_ref() {
                    return request.sign(&scheme).map(|artifact| CryptoOutcome::Signed {
                        id,
                        generation,
                        artifact: Arc::new(artifact),
                    });
                }
                strategy
                    .try_map_collect_vec(requests.iter(), |request| request.sign(&scheme))
                    .map(|artifacts| CryptoOutcome::SignedBatch {
                        id,
                        generation,
                        artifacts,
                    })
            },
        );
    }

    /// Assembles one V-QC or L-QC from its preverified quorum.
    pub(crate) fn aggregate<Q: QuorumJob<T::Hasher, T::Name, T::Scheme>>(
        &mut self,
        permit: TaskPermit,
        job: Q,
        span: Span,
        root: &Span,
    ) {
        let mut rng = StdRng::from_rng(&mut self.rng);
        let scheme = Arc::clone(&self.scheme);
        let wait = self.aggregation_wait.clone();
        let weight = scheme
            .codec_config()
            .view_quorum()
            .saturating_mul(16)
            .max(64);
        self.submit(permit, weight, wait, span, root, move |strategy| {
            job.assemble(&mut rng, &scheme, &strategy)
        });
    }

    /// Recovers one nullification from its preverified shares.
    pub(crate) fn recover_nullification(
        &mut self,
        permit: TaskPermit,
        job: NullificationRecoveryJob<T::Scheme>,
        span: Span,
        root: &Span,
    ) {
        let scheme = Arc::clone(&self.scheme);
        let wait = self.aggregation_wait.clone();
        let started_at = self.clock.current();
        let (id, generation) = (job.issued().id(), job.issued().generation());
        let mut rng = StdRng::from_rng(&mut self.rng);
        let weight = job.shares().len().saturating_mul(16).max(64);
        self.submit(permit, weight, wait, span, root, move |strategy| {
            scheme
                .assemble_nullification_with(
                    &mut rng,
                    job.shares(),
                    SignatureVerification::Preverified,
                    &strategy,
                )
                .map(|certificate| CryptoOutcome::NullificationRecovered {
                    started_at,
                    completion: NullificationRecoveryCompletion::new(
                        Issued::new(id, generation),
                        certificate,
                    ),
                })
        });
    }

    /// Runs `operation` on the critical pool while `permit` holds its capacity.
    ///
    /// `wait` observes the delay from submission to the start of the work. The operation receives
    /// the submission strategy so nested parallel work uses the same pool.
    #[track_caller]
    pub(super) fn submit(
        &mut self,
        permit: TaskPermit,
        weight: usize,
        wait: Histogram,
        span: Span,
        root: &Span,
        operation: impl FnOnce(
            T::CriticalStrategy,
        ) -> Result<CryptoOutcome<T::Scheme, DigestOf<T>>, SchemeError>
        + Send
        + 'static,
    ) {
        let clock = Arc::clone(&self.clock);
        let submitted_at = clock.current();
        let operation = offload(
            self.tether.clone(),
            self.critical.clone(),
            weight,
            span,
            move |strategy| {
                wait.observe_between(submitted_at, clock.current());
                operation(strategy)
            },
        );
        let root = root.clone();
        self.pool.push(async move {
            let (span, outcome) = operation.await;
            Finished {
                permit,
                trace: TraceContext::new(span, root),
                outcome,
            }
        });
    }

    /// Polls for the next finished operation.
    pub(crate) fn poll_completed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Finished<CryptoResult<T::Scheme, DigestOf<T>>>> {
        self.pool.next_completed().poll_unpin(cx)
    }

    /// Returns the number of operations in flight.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pool.len()
    }

    /// Cancels every operation in flight.
    pub(crate) fn cancel_all(&mut self) {
        self.waiting.clear();
        self.pool.cancel_all();
    }
}
