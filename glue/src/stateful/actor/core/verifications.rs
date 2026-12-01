//! Concurrent speculative requests for the processing loop.
//!
//! A verification, or a proposal whose parent state may be missing, becomes a [`Work`] that the
//! [`Handler`] polls alongside the actor's other duties. A request first finds where its missing
//! path back to known state starts, then acquires each missing block from its selected branch and
//! runs one execution step per block (see [`Verifier::next`]), and finally answers its caller or,
//! for a proposal, queues a build. Maintenance pauses acquisition and waits only for the execution
//! steps it cannot retain, so unrelated requests keep progressing.

use super::{
    mailbox::{ProposalRequest, Verification, WeakBlock},
    processing::Action,
};
use crate::stateful::{
    Application,
    actor::{
        BlockDigest,
        processor::{
            Disposition, ExecutionStep, FinalizationBoundary, Next, PrepareBatchesError, Prepared,
            Verifier,
        },
    },
};
use commonware_consensus::marshal::{
    blocks::Blocks,
    core::{Mailbox as MarshalMailbox, Variant},
};
use commonware_macros::select;
use commonware_runtime::{Clock, Supervisor};
use futures::{FutureExt as _, StreamExt as _, future::BoxFuture, stream::FuturesUnordered};
use std::{
    collections::VecDeque,
    future::{Future, pending},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tracing::{Instrument as _, Span, debug, info_span};

/// A verification request that holds its caller's block and parent through [`WeakBlock`]s.
///
/// Restarting the request reuses its caller's bodies and selected history without taking
/// ownership of the bodies.
pub(super) struct VerificationRequest<E, A>
where
    A: Application<E>,
{
    pub(super) span: Span,
    pub(super) block: WeakBlock<A::Block>,
    pub(super) parent: WeakBlock<A::Block>,
    pub(super) blocks: Blocks<A::Block>,
    pub(super) verification: Verification,
}

/// A speculative request: a verification, or a proposal that recovers any missing parent state
/// before it builds.
pub(super) enum Request<E, A>
where
    A: Application<E>,
{
    Verify(VerificationRequest<E, A>),
    Recover(ProposalRequest<E, A>),
}

impl<E, A> Request<E, A>
where
    A: Application<E>,
{
    /// Returns whether the caller has dropped its response channel.
    pub(super) fn is_cancelled(&self) -> bool {
        match self {
            Self::Verify(request) => request.verification.is_cancelled(),
            Self::Recover(request) => request.proposal.is_cancelled(),
        }
    }

    /// Returns the request's selected branch ending at its parent.
    const fn blocks(&self) -> &Blocks<A::Block> {
        match self {
            Self::Verify(request) => &request.blocks,
            Self::Recover(request) => &request.blocks,
        }
    }

    /// Resolves once the caller drops its response channel.
    fn poll_cancelled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match self {
            Self::Verify(request) => request.verification.poll_cancelled(cx),
            Self::Recover(request) => request.proposal.poll_cancelled(cx),
        }
    }

    /// Opens the span under which the request's blocks are processed.
    fn process_span(&self) -> Span {
        match self {
            Self::Verify(request) => info_span!(parent: &request.span, "stateful.actor.verify"),
            Self::Recover(request) => info_span!(parent: &request.span, "stateful.actor.recover"),
        }
    }

    /// Answers the request negatively: a verification votes `false` and a proposal declines.
    pub(super) fn reject(self) {
        match self {
            Self::Verify(request) => request.verification.respond(false),
            Self::Recover(request) => request.proposal.decline(),
        }
    }
}

/// The outcome of an acquisition or execution phase.
type PhaseResult<B> = Result<Prepared<B>, PrepareBatchesError>;

/// The current phase of a [`Work`].
enum Phase<E, A>
where
    A: Application<E>,
{
    /// A finished execution step awaiting the end of pruning.
    Ready { prepared: Box<Prepared<A::Block>> },
    /// Finding or acquiring the request's missing blocks. `future` is `None` while maintenance
    /// pauses acquisition, or while a verification waits for unavailable history until the next
    /// maintenance restarts its search.
    Acquiring {
        future: Option<BoxFuture<'static, PhaseResult<A::Block>>>,
    },
    /// Running one execution step.
    Executing {
        step: ExecutionStep<BlockDigest<A, E>>,
        future: BoxFuture<'static, PhaseResult<A::Block>>,
    },
}

/// A request and its current phase. The request outlives each phase's future, so maintenance can
/// drop a paused acquisition and start a new one later.
struct Work<E, A>
where
    A: Application<E>,
{
    request: Option<Request<E, A>>,
    phase: Phase<E, A>,
}

// Polling pins only the boxed phase futures, so the request and phase metadata may move.
impl<E, A: Application<E>> Unpin for Work<E, A> {}

impl<E, A: Application<E>> Work<E, A> {
    /// Returns the execution step this work is running, if any.
    const fn step(&self) -> Option<ExecutionStep<BlockDigest<A, E>>> {
        match self.phase {
            Phase::Acquiring { .. } | Phase::Ready { .. } => None,
            Phase::Executing { step, .. } => Some(step),
        }
    }
}

/// A request whose current phase ended. `result` is `None` if its caller cancelled.
struct Completion<E, A>
where
    A: Application<E>,
{
    request: Request<E, A>,
    step: Option<ExecutionStep<BlockDigest<A, E>>>,
    result: Option<PhaseResult<A::Block>>,
}

impl<E, A: Application<E>> Future for Work<E, A> {
    type Output = Completion<E, A>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let work = self.get_mut();
        let step = work.step();

        // A caller's cancellation ends its work in any phase, including one whose future is
        // paused. The step is reported so a paused maintenance operation stops waiting for it.
        if work
            .request
            .as_mut()
            .expect("pending work must retain its request")
            .poll_cancelled(cx)
            .is_ready()
        {
            return Poll::Ready(Completion {
                request: work.request.take().unwrap(),
                step,
                result: None,
            });
        }

        // Parked work and paused acquisitions wait for `Handler::resume`. Any other phase ends
        // the work with its future's result.
        let result = match &mut work.phase {
            Phase::Ready { .. } | Phase::Acquiring { future: None } => return Poll::Pending,
            Phase::Acquiring {
                future: Some(future),
            }
            | Phase::Executing { future, .. } => ready!(future.as_mut().poll(cx)),
        };
        Poll::Ready(Completion {
            request: work.request.take().unwrap(),
            step,
            result: Some(result),
        })
    }
}

/// Which execution steps may start or continue during the actor's current operation.
enum Admission<D> {
    /// No maintenance is running, so every step is admitted.
    Open,
    /// A block is being finalized, and [`FinalizationBoundary::disposition`] classifies each step.
    Finalizing(FinalizationBoundary<D>),
    /// Pruning is running, and every step parks.
    Pruning,
}

impl<D: Copy + Eq + std::hash::Hash> Admission<D> {
    /// Classifies `step` under the current operation.
    fn disposition(&self, step: &ExecutionStep<D>) -> Disposition {
        match self {
            Self::Open => Disposition::Retain,
            Self::Finalizing(boundary) => boundary.disposition(step),
            Self::Pruning => Disposition::Join,
        }
    }
}

/// Runs speculative requests concurrently. Finished recoveries queue their builds for the actor,
/// and [`Handler::pause`] holds back execution steps that conflict with maintenance.
pub(super) struct Handler<E, A, V>
where
    A: Application<E>,
    V: Variant,
{
    /// Source of canonical blocks for verifications at or below the branch anchor.
    marshal: MarshalMailbox<A::SigningScheme, V>,
    /// Template for the application instance each execution step runs on.
    verifier: Verifier<E, A>,
    /// Runtime context for acquisition and shared processing. Shared processing may outlive
    /// any individual request, so it uses the actor's context.
    context: E,
    /// Every live request, in any phase.
    jobs: FuturesUnordered<Work<E, A>>,
    /// Which execution steps the actor's current operation admits.
    admission: Admission<BlockDigest<A, E>>,
}

impl<E, A, V> Handler<E, A, V>
where
    E: Supervisor + Clock,
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
{
    pub(super) fn new(
        marshal: MarshalMailbox<A::SigningScheme, V>,
        verifier: Verifier<E, A>,
        context: E,
    ) -> Self {
        Self {
            marshal,
            verifier,
            context,
            jobs: FuturesUnordered::new(),
            admission: Admission::Open,
        }
    }

    /// Returns the future that finds `request`'s missing path, or `None` if its caller has
    /// canceled or released its bodies.
    fn acquisition(
        &self,
        request: &Request<E, A>,
    ) -> Option<BoxFuture<'static, PhaseResult<A::Block>>> {
        if request.is_cancelled() {
            return None;
        }

        // A verification recovers state for the block's parent, and a proposal for the parent it
        // builds on. The caller holds every body the request names, so the missing path excludes
        // them.
        let (block, parent) = match request {
            Request::Verify(request) => (Some(request.block.upgrade()?), request.parent.upgrade()?),
            Request::Recover(request) => (None, request.parent.upgrade()?),
        };
        Some(
            self.verifier
                .prepare(
                    self.context.child("acquire"),
                    self.marshal.clone(),
                    block,
                    parent,
                    request.blocks().clone(),
                )
                .instrument(request.process_span())
                .boxed(),
        )
    }

    /// Starts finding `request`'s missing path, or drops the request if its caller has canceled
    /// or released its bodies.
    pub(super) fn schedule(&mut self, request: Request<E, A>) {
        assert!(matches!(self.admission, Admission::Open));
        let Some(future) = self.acquisition(&request) else {
            return;
        };
        self.jobs.push(Work {
            request: Some(request),
            phase: Phase::Acquiring {
                future: Some(future),
            },
        });
    }

    /// Handles every request whose current phase has already ended.
    pub(super) fn complete_ready(&mut self, actions: &mut VecDeque<Action<E, A>>) {
        while let Some(Some(result)) = self.jobs.next().now_or_never() {
            self.complete(result, actions);
        }
    }

    /// Waits for the next request's phase to end and handles it. Stays pending while no request is
    /// scheduled.
    pub(super) async fn complete_next(&mut self, actions: &mut VecDeque<Action<E, A>>) {
        let Some(result) = self.jobs.next().await else {
            return pending().await;
        };
        self.complete(result, actions);
    }

    /// Awaits `operation` while continuing to handle requests.
    pub(super) async fn drive<T>(
        &mut self,
        operation: impl Future<Output = T>,
        actions: &mut VecDeque<Action<E, A>>,
    ) -> T {
        futures::pin_mut!(operation);
        loop {
            select! {
                output = &mut operation => break output,
                _ = self.complete_next(actions) => {},
            }
        }
    }

    /// Pauses every acquisition and waits for each running execution step that the next
    /// maintenance operation does not retain.
    ///
    /// `boundary` is the block about to be finalized, or `None` for pruning. Finalization retains
    /// steps that descend from that block, pruning retains none, and [`Handler::resume`] restarts
    /// the paused acquisitions.
    pub(super) async fn pause(
        &mut self,
        boundary: Option<FinalizationBoundary<BlockDigest<A, E>>>,
        actions: &mut VecDeque<Action<E, A>>,
    ) {
        assert!(matches!(self.admission, Admission::Open));
        self.admission = boundary.map_or(Admission::Pruning, Admission::Finalizing);

        // Drop every acquisition future, keeping its request, and count the running steps that
        // maintenance must wait for. The count stays exact because a step starts only once its
        // parent's state is cached, so the completion of a retained step cannot make a counted
        // step retained. `advance` also rejects a request rather than start a step that
        // maintenance does not retain.
        let mut pending = 0;
        for work in self.jobs.iter_mut() {
            match &mut work.phase {
                Phase::Ready { .. } => {}
                Phase::Acquiring { future } => *future = None,
                Phase::Executing { step, .. } => {
                    pending += usize::from(self.admission.disposition(step) != Disposition::Retain);
                }
            }
        }

        // Each counted completion releases one step, including caller cancellation.
        // Completed requests may advance only to retained steps.
        while pending != 0 {
            let result = self
                .jobs
                .next()
                .await
                .expect("pending execution must remain scheduled");
            let selected = result
                .step
                .as_ref()
                .is_some_and(|step| self.admission.disposition(step) != Disposition::Retain);
            self.complete(result, actions);
            pending -= usize::from(selected);
        }
    }

    /// Reopens admission after maintenance. Parked requests advance from the state it left, and
    /// paused acquisitions restart unless their callers have gone.
    pub(super) fn resume(&mut self, actions: &mut VecDeque<Action<E, A>>) {
        assert!(!matches!(self.admission, Admission::Open));
        self.admission = Admission::Open;
        for work in std::mem::take(&mut self.jobs) {
            // A parked request kept the inputs of its finished step and selects its next step
            // directly.
            let mut work = match work {
                Work {
                    request,
                    phase: Phase::Ready { prepared },
                } => {
                    self.advance(
                        request.expect("ready request must be retained"),
                        *prepared,
                        actions,
                    );
                    continue;
                }
                work => work,
            };

            // A paused acquisition starts over against the branch maintenance left, because the
            // state it was walking toward may have been applied or discarded since.
            if let Phase::Acquiring { future } = &mut work.phase {
                *future = self.acquisition(
                    work.request
                        .as_ref()
                        .expect("parked request must be retained"),
                );
                if future.is_none() {
                    continue;
                }
            }
            self.jobs.push(work);
        }
    }

    /// Handles a request whose phase ended: a canceled request is dropped, a failed phase is
    /// handled by [`Handler::fail`], a finished step is classified under the current admission,
    /// and an admitted request advances.
    fn complete(&mut self, completion: Completion<E, A>, actions: &mut VecDeque<Action<E, A>>) {
        let Completion {
            request,
            step,
            result,
        } = completion;

        // A canceled request is dropped without a reply.
        let Some(result) = result else {
            return;
        };
        let prepared = match result {
            Ok(prepared) => prepared,
            Err(error) => {
                self.fail(request, error);
                return;
            }
        };

        // Pruning holds completed requests. Finalization admits successors of the winner and
        // records each completed descendant as a compatible parent.
        if let Some(step) = step {
            match self.admission.disposition(&step) {
                Disposition::Join => {
                    if matches!(self.admission, Admission::Pruning) {
                        self.jobs.push(Work {
                            request: Some(request),
                            phase: Phase::Ready {
                                prepared: Box::new(prepared),
                            },
                        });
                        return;
                    }
                }
                Disposition::Reject => {
                    request.reject();
                    return;
                }
                Disposition::Retain => {
                    if let Admission::Finalizing(boundary) = &mut self.admission {
                        boundary.completed(&step);
                    }
                }
            }
        }
        self.advance(request, prepared, actions);
    }

    /// Answers a request whose phase failed with `error`.
    ///
    /// Invalid history rejects the request. Unavailable history declines a proposal. A
    /// verification abstains, and its search stays paused until maintenance restarts it.
    fn fail(&mut self, request: Request<E, A>, error: PrepareBatchesError) {
        match error {
            PrepareBatchesError::Invalid => request.reject(),
            PrepareBatchesError::Incomplete => match request {
                Request::Verify(_) => {
                    debug!("verification waiting on unavailable history");
                    self.jobs.push(Work {
                        request: Some(request),
                        phase: Phase::Acquiring { future: None },
                    });
                }
                Request::Recover(_) => request.reject(),
            },
        }
    }

    /// Starts the request's next acquisition or execution step, or answers the request once no
    /// step remains.
    ///
    /// A next step that the current admission does not retain rejects the request.
    fn advance(
        &mut self,
        request: Request<E, A>,
        mut prepared: Prepared<A::Block>,
        actions: &mut VecDeque<Action<E, A>>,
    ) {
        if request.is_cancelled() {
            return;
        }

        // A recovery target that does not extend its acquired path fails the request.
        let next = match self
            .verifier
            .next(&self.context, &mut prepared, request.blocks())
        {
            Ok(next) => next,
            Err(error) => {
                self.fail(request, error);
                return;
            }
        };
        match next {
            // Each processing call owns an application clone, so different blocks can execute
            // concurrently and a shared call can outlive the request that started it. A step joins
            // the block's processing as it is admitted, so it stays alive for that step even if
            // every other holder is dropped before the step is first polled.
            Next::Process {
                step,
                block,
                blocks,
            } => {
                if self.admission.disposition(&step) != Disposition::Retain {
                    request.reject();
                    return;
                }
                let span = request.process_span();
                let processing =
                    self.verifier
                        .process(self.context.child("process"), block, blocks);
                self.jobs.push(Work {
                    request: Some(request),
                    phase: Phase::Executing {
                        step,
                        future: async move { processing.await.map(|()| prepared) }
                            .instrument(span)
                            .boxed(),
                    },
                });
            }
            Next::Acquire => {
                // Acquisition starts only while admission is open. Otherwise it stays paused
                // until `Handler::resume` restarts the request's search.
                let span = request.process_span();
                let future = if matches!(self.admission, Admission::Open) {
                    Some(Verifier::<E, A>::acquire(prepared).instrument(span).boxed())
                } else {
                    None
                };
                self.jobs.push(Work {
                    request: Some(request),
                    phase: Phase::Acquiring { future },
                });
            }
            Next::Done => {
                // Every step is done. A verification accepts, and a recovered proposal queues its
                // build on the parent it holds.
                prepared.finish(&self.context);
                match request {
                    Request::Verify(request) => request.verification.respond(true),
                    Request::Recover(request) => actions.push_back(Action::Build(request)),
                }
            }
        }
    }
}
