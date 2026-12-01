use crate::stateful::{
    Application, Input,
    actor::{
        core::{
            mailbox::{Message, Proposal, ProposalRequest},
            verifications::{Handler as Verifications, Request, VerificationRequest},
        },
        processor::{Applied, Processor},
    },
    db::{Barrier, DatabaseSet},
};
use commonware_actor::mailbox as actor_mailbox;
use commonware_consensus::{
    Heightable,
    marshal::{
        blocks::Ancestry,
        core::{Mailbox as MarshalMailbox, Variant},
    },
    types::Height,
};
use commonware_macros::{boxed, select, select_loop};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, ContextCell, Handle, Spawner};
use commonware_utils::{
    Acknowledgement as _, acknowledgement::Exact, channel::fallible::OneshotExt,
};
use futures::{
    FutureExt as _,
    future::{Either, pending, ready},
};
use std::{collections::VecDeque, sync::mpsc::TryRecvError};
use tracing::{Instrument as _, debug, info_span};

/// Work selected for one iteration of the processing loop.
enum Step<M, P> {
    /// An external request or a locally ready build.
    Action(M),
    /// A pending prune selected to run.
    Prune(P),
    /// Completion of the active barrier (see [`Durability::completion`]).
    Barrier(Option<Height>),
}

/// Work the processing loop handles in order.
pub(super) enum Action<E, A: Application<E>> {
    /// A mailbox message.
    Message(Message<E, A>),
    /// A proposal whose parent state has been recovered.
    Build(ProposalRequest<E, A>),
}

/// Tracks the durable database prefix and marshal acknowledgements awaiting it.
///
/// At most one barrier covers a captured prefix. Applied heights beyond that prefix remain queued
/// for a successor barrier.
struct Durability {
    /// Highest applied height known to be durable.
    durable: Height,
    /// Applied heights whose marshal acknowledgements await durability, in nondecreasing order.
    acknowledgements: VecDeque<(Height, Exact)>,
    /// Active barrier, whose output is the height of its captured prefix once durable.
    barrier: Option<Handle<Option<Height>>>,
}

impl Durability {
    /// Initializes tracking at a height already known to be durable.
    const fn new(height: Height) -> Self {
        Self {
            durable: height,
            acknowledgements: VecDeque::new(),
            barrier: None,
        }
    }

    /// Returns the highest applied height (the durable height when no acknowledgement is pending).
    fn applied(&self) -> Height {
        self.acknowledgements
            .back()
            .map_or(self.durable, |(height, _)| *height)
    }

    /// Holds the acknowledgement for a newly applied `height` until it is durable.
    ///
    /// Panics unless `height` is above every applied height.
    fn record(&mut self, height: Height, acknowledgement: Exact) {
        assert!(height > self.applied(), "finalized heights must increase");
        self.acknowledgements.push_back((height, acknowledgement));
    }

    /// Holds a duplicate receipt until its height is durable (acknowledging it at once if it
    /// already is).
    ///
    /// Panics if `height` is neither durable nor applied.
    fn record_duplicate(&mut self, height: Height, acknowledgement: Exact) {
        if self.covers(height) {
            acknowledgement.acknowledge();
            return;
        }
        let index = self
            .acknowledgements
            .iter()
            .rposition(|(applied, _)| *applied == height)
            .expect("an undurable applied height must retain its acknowledgement");
        self.acknowledgements
            .insert(index + 1, (height, acknowledgement));
    }

    /// Returns whether applied state is not yet durable and no barrier is active.
    fn needs_barrier(&self) -> bool {
        self.barrier.is_none() && self.durable < self.applied()
    }

    /// Tracks `barrier` as covering applied state through `height`.
    ///
    /// Panics if a barrier is active or `height` is not above the durable height and at or below
    /// the applied height.
    fn set_barrier(&mut self, height: Height, barrier: Barrier) {
        assert!(self.barrier.is_none(), "barrier already active");
        assert!(height > self.durable && height <= self.applied());
        self.barrier = Some(Handle::from_future(async move {
            Ok(barrier.durable().await.then_some(height))
        }));
    }

    /// Awaits the active barrier, staying pending when none is active so callers can select on it
    /// unconditionally.
    ///
    /// Resolves to the covered height, or `None` if shutdown interrupted the barrier.
    async fn completion(&mut self) -> Option<Height> {
        let Some(barrier) = &mut self.barrier else {
            return pending().await;
        };
        barrier.await.expect("internal barrier handle cannot fail")
    }

    /// Clears the active barrier and acknowledges every height it made durable.
    ///
    /// Returns `false` without advancing the durable height if `completion` is `None`. Panics if no
    /// barrier is active.
    fn complete(&mut self, completion: Option<Height>) -> bool {
        assert!(self.barrier.take().is_some(), "barrier not active");
        let Some(height) = completion else {
            return false;
        };
        assert!(height > self.durable && height <= self.applied());
        self.durable = height;
        let covered = self
            .acknowledgements
            .iter()
            .take_while(|(height, _)| *height <= self.durable)
            .count();
        for (_, acknowledgement) in self.acknowledgements.drain(..covered) {
            acknowledgement.acknowledge();
        }
        true
    }

    /// Returns whether `height` lies within the known durable prefix.
    fn covers(&self, height: Height) -> bool {
        self.durable >= height
    }
}

/// Starts a barrier covering all applied state.
///
/// Speculative work keeps running while the barrier waits for database access. Returns `false` if
/// the actor stops before the barrier starts. Panics unless [`Durability::needs_barrier`] holds.
async fn start_barrier<E, A, V>(
    context: &E,
    durability: &mut Durability,
    verifications: &mut Verifications<E, A, V>,
    actions: &mut VecDeque<Action<E, A>>,
    databases: &A::Databases,
) -> bool
where
    E: Spawner + Clock,
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
{
    assert!(
        durability.needs_barrier(),
        "barrier requires uncovered applied state and no active barrier",
    );

    let height = durability.applied();
    let barrier = select! {
        _ = context.stopped() => return false,
        barrier = verifications.drive(databases.finalize(), actions) => barrier,
    };
    durability.set_barrier(height, barrier);
    true
}

/// Serves proposals, verifications, and finalizations against the live database set.
pub(super) struct Processing<E, A, V, T>
where
    A: Application<E>,
    V: Variant,
{
    /// Runtime context.
    pub(super) context: ContextCell<E>,
    /// Actor ingress.
    pub(super) mailbox: actor_mailbox::Receiver<Message<E, A>>,
    /// Provider cloned into each proposal.
    pub(super) provider: A::Provider,
    /// Marshal mailbox used for canonical block lookup and finalized history.
    pub(super) marshal: MarshalMailbox<A::SigningScheme, V>,
    /// The processing state of the actor.
    pub(super) processor: Processor<E, A, T>,

    /// Verification requests deferred until processing starts.
    pub(super) deferred_verifications: Vec<VerificationRequest<E, A>>,
}

impl<E, A, V, T> Processing<E, A, V, T>
where
    E: Spawner + Clock,
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
    T: Strategy,
{
    /// Serves requests until the mailbox closes or the actor stops.
    ///
    /// At most one barrier is active, and blocks finalized while it runs are covered by a later
    /// barrier. A marshal acknowledgement is released only once its block is durable. If shutdown
    /// interrupts a barrier, processing stops and every pending acknowledgement is cancelled.
    #[boxed]
    pub async fn run(mut self) {
        let mut pending_prune = None;
        let mut actions = VecDeque::new();
        let mut verifications = Verifications::new(
            self.marshal.clone(),
            self.processor.verifier(),
            self.context.as_present().child("verifications"),
        );
        for request in std::mem::take(&mut self.deferred_verifications) {
            verifications.schedule(Request::Verify(request));
        }

        let mut durability = Durability::new(self.processor.branch_anchor().height);
        select_loop! {
            self.context,
            on_start => {
                if let Some(completion) = durability.completion().now_or_never()
                    && !durability.complete(completion)
                {
                    return;
                }

                // A pending prune suppresses successor barriers.
                if pending_prune.is_none()
                    && durability.needs_barrier()
                    && !start_barrier(
                        self.context.as_present(),
                        &mut durability,
                        &mut verifications,
                        &mut actions,
                        self.processor.databases(),
                    ).await
                {
                    return;
                }

                // Publish ready verdicts before admitting another action when possible. The
                // stream may yield while other requests are still ready.
                verifications.complete_ready(&mut actions);

                // A pending prune suppresses successor barriers, so run it before queued work
                // when applied state needs a barrier. Otherwise, prune once the action queue
                // and mailbox are empty.
                let prune_needs_barrier = pending_prune.is_some() && durability.needs_barrier();
                let action = if prune_needs_barrier {
                    Err(TryRecvError::Empty)
                } else if let Some(action) = actions.pop_front() {
                    Ok(action)
                } else {
                    self.mailbox.try_recv().map(Action::Message)
                };

                // Work that is already available runs at once. Otherwise a pending prune runs, a
                // closed mailbox stops the loop, and an empty one waits for the first of a request
                // completing, a message arriving, or the active barrier finishing.
                let next = match action {
                    Ok(action) => Either::Left(ready(Some(Step::Action(action)))),
                    Err(error) => match (pending_prune.take(), error) {
                        (Some(prune), _) => Either::Left(ready(Some(Step::Prune(prune)))),
                        (None, TryRecvError::Disconnected) => {
                            debug!("mailbox closed, stopping processing");
                            return;
                        }
                        (None, TryRecvError::Empty) => {
                            let mailbox = &mut self.mailbox;
                            let durability = &mut durability;
                            let verifications = &mut verifications;
                            let actions = &mut actions;
                            Either::Right(async move {
                                loop {
                                    select! {
                                        _ = verifications.complete_next(actions) => {
                                            if let Some(action) = actions.pop_front() {
                                                break Some(Step::Action(action));
                                            }
                                        },
                                        message = mailbox.recv() => {
                                            break message.map(|message| Step::Action(Action::Message(message)));
                                        },
                                        completion = durability.completion() => {
                                            break Some(Step::Barrier(completion));
                                        },
                                    }
                                }
                            })
                        }
                    },
                };
            },
            on_stopped => {
                debug!("shutdown signal received, stopping processing");
            },
            Some(step) = next else {
                debug!("mailbox closed, stopping processing");
                break;
            } => match step {
                Step::Action(Action::Message(Message::Propose(request))) => {
                    verifications.schedule(Request::Recover(request));
                }
                Step::Action(Action::Build(ProposalRequest {
                    span,
                    context,
                    parent,
                    blocks,
                    upstream,
                    proposal,
                })) => {
                    // The caller holds the parent until it receives a response, so a released
                    // parent means the request was canceled.
                    let Some(parent) = parent.upgrade() else {
                        continue;
                    };
                    let process = match &proposal {
                        Proposal::Prepare(_) => info_span!(parent: &span, "stateful.actor.prepare"),
                        Proposal::Propose(_) => info_span!(parent: &span, "stateful.actor.propose"),
                    };
                    let input = Input {
                        upstream,
                        provider: self.provider.clone(),
                    };
                    let actor_context = self.context.as_present();
                    let build = self
                        .processor
                        .propose(
                            actor_context,
                            context,
                            Ancestry { parent, blocks },
                            input,
                            proposal,
                        )
                        .instrument(process);
                    futures::pin_mut!(build);

                    // Verifications start as they arrive, since one may certify the parent this
                    // build needs. Other messages and newly ready builds queue in order until the
                    // build finishes.
                    let mut receive_messages = true;
                    loop {
                        if receive_messages {
                            select! {
                                _ = &mut build => break,
                                _ = verifications.complete_next(&mut actions) => {},
                                message = self.mailbox.recv() => match message {
                                    Some(Message::Verify(request)) => {
                                        verifications.schedule(Request::Verify(request));
                                    }
                                    Some(message) => actions.push_back(Action::Message(message)),
                                    None => receive_messages = false,
                                },
                            }
                        } else {
                            select! {
                                _ = &mut build => break,
                                _ = verifications.complete_next(&mut actions) => {},
                            }
                        }
                    }
                }
                Step::Action(Action::Message(Message::Verify(request))) => {
                    verifications.schedule(Request::Verify(request));
                }
                Step::Action(Action::Message(Message::Finalized {
                    span,
                    block,
                    acknowledgement,
                })) => {
                    // Redelivery waits for durability and leaves speculative work running.
                    if self.processor.redelivered(&block) {
                        durability.record_duplicate(block.height(), acknowledgement);
                    } else {
                        let process = info_span!(parent: &span, "stateful.actor.finalized");
                        let boundary = self.processor.boundary(&block);
                        select! {
                            _ = self.context.stopped() => return,
                            _ = verifications.pause(Some(boundary), &mut actions) => {},
                        }
                        async {
                            let Applied { barrier, prune } = verifications
                                .drive(
                                    self.processor.finalize(
                                        &self.context,
                                        |tip| self.marshal.finalized_blocks(tip),
                                        &block,
                                        durability.barrier.is_none(),
                                    ),
                                    &mut actions,
                                )
                                .await;
                            debug!(
                                height = block.height().get(),
                                "applied finalized database batch"
                            );

                            // Acknowledge once a barrier covers this height, so marshal's processed
                            // height never passes durable state and a restart replays the unsynced
                            // suffix.
                            let height = block.height();
                            durability.record(height, acknowledgement);
                            if let Some(barrier) = barrier {
                                durability.set_barrier(height, barrier);
                            }

                            if let Some(prune) = prune {
                                pending_prune = Some(prune);
                            }
                        }
                        .instrument(process)
                        .await;
                        verifications.resume(&mut actions);
                    }
                }
                Step::Action(Action::Message(Message::SubscribeDatabases { response })) => {
                    response.send_lossy(self.processor.databases().clone());
                }
                Step::Prune(prune) => {
                    // Pruning waits for the active barrier. It can remove history any branch may
                    // read, so it also waits for every running execution step and starts no new
                    // one until it finishes.
                    if durability.barrier.is_some() {
                        let completion = verifications
                            .drive(durability.completion(), &mut actions)
                            .await;
                        if !durability.complete(completion) {
                            return;
                        }
                    }
                    select! {
                        _ = self.context.stopped() => return,
                        _ = verifications.pause(None, &mut actions) => {},
                    }
                    assert!(
                        self.processor.flights_idle(),
                        "flights must be idle once pruning pauses execution"
                    );

                    // A prune target applied after the last barrier started is not yet durable.
                    if !durability.covers(prune.barrier_height) {
                        assert!(
                            durability.needs_barrier(),
                            "uncovered prune target must have unapplied durability",
                        );
                        if !start_barrier(
                            self.context.as_present(),
                            &mut durability,
                            &mut verifications,
                            &mut actions,
                            self.processor.databases(),
                        ).await {
                            return;
                        }
                        let completion = durability.completion().await;
                        if !durability.complete(completion) {
                            return;
                        }
                        assert!(durability.covers(prune.barrier_height));
                    }
                    verifications
                        .drive(prune.run(self.processor.databases(), &self.marshal), &mut actions)
                        .await;
                    verifications.resume(&mut actions);
                }
                Step::Barrier(completion) => {
                    if !durability.complete(completion) {
                        return;
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Message, Processing};
    use crate::stateful::{
        Application, Finality, Input, Proposed, PruneConfig,
        actor::{
            core::{
                mailbox::Mailbox,
                verifications::{Handler, Request},
            },
            metrics::Metrics as StatefulMetrics,
            processor::{Processor, Pruning},
        },
        db::{DatabaseSet, Shared},
        tests::{
            fixtures,
            mocks::{
                FlushControl, TestApp, TestBlock, TestDatabases, TestDb, TestMerkleized,
                TestScheme, TestUnmerkleized, TestVariant, anchor, digested, test_databases,
            },
        },
    };
    use commonware_actor::mailbox as actor_mailbox;
    use commonware_consensus::{
        Application as _, Automaton as _, Block as _, CertifiableAutomaton as _,
        CertifiableBlock as _, Handoff, Heightable as _, History, Reporter as _, Reporters,
        marshal::{
            Update,
            blocks::{Ancestry, Blocks},
            core::{Mailbox as MarshalMailbox, Processed},
            standard::Deferred,
        },
        simplex::{mocks::scheme as scheme_mocks, types::Activity},
        types::{FixedEpocher, Height},
    };
    use commonware_cryptography::{Digested, Digestible as _, certificate::mocks::Fixture};
    use commonware_macros::select;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Clock as _, ContextCell, Error as RuntimeError, Handle, Metrics as _, Name, Runner as _,
        Spawner as _, Supervisor as _, deterministic, telemetry::metrics::count_running_tasks,
    };
    use commonware_utils::{
        NZU64, NZUsize,
        acknowledgement::{Acknowledgement as _, Exact},
        channel::oneshot,
        sync::Mutex,
    };
    use futures::{StreamExt as _, poll};
    use std::{
        collections::{BTreeMap, VecDeque},
        future::Future,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };

    /// Returns the selected branch through `tip`, owning `bodies` so every acquisition of one
    /// of them succeeds. Acquiring any other height is unavailable.
    fn branch(
        tip: Height,
        bodies: impl IntoIterator<Item = Digested<TestBlock>>,
    ) -> Blocks<TestBlock> {
        let bodies = Arc::new(
            bodies
                .into_iter()
                .filter(|block| block.height() <= tip)
                .map(|block| (block.height(), block))
                .collect::<BTreeMap<_, _>>(),
        );
        let digests = bodies.clone();
        Blocks::new(
            tip,
            NZUsize!(8),
            move |height| digests.get(&height).map(|block| block.digest()),
            move |height| {
                let block = bodies.get(&height).cloned();
                async move { block }
            },
        )
    }

    /// Pairs the parent of parent-first `ancestry` with the selected branch ending at it.
    fn parent_branch(
        ancestry: impl IntoIterator<Item = Digested<TestBlock>>,
    ) -> Ancestry<TestBlock> {
        let mut ancestry = ancestry.into_iter();
        let parent = ancestry.next().expect("request must name a parent");
        let blocks = branch(
            parent.height(),
            std::iter::once(parent.clone()).chain(ancestry),
        );
        Ancestry { parent, blocks }
    }

    /// Verifies the first block of candidate-first `ancestry` on the second, with the second and
    /// every later block as the parent's selected history.
    fn verify_with<'a, A, I>(
        mailbox: &'a mut Mailbox<deterministic::Context, A>,
        context: (deterministic::Context, A::Context),
        ancestry: I,
    ) -> impl Future<Output = bool> + Send + use<'a, A, I>
    where
        A: Application<deterministic::Context, Block = TestBlock>,
        I: IntoIterator<Item = Digested<TestBlock>>,
    {
        let mut ancestry = ancestry.into_iter();
        let block = ancestry.next().expect("verification must name its block");
        mailbox.verify(context, block, parent_branch(ancestry))
    }

    /// Signals from acquisitions that never complete: the first acquisition, and the first time
    /// one is dropped, as when maintenance pauses it or its caller cancels.
    struct AcquisitionSignals {
        acquired: Option<oneshot::Sender<()>>,
        parked: Option<oneshot::Sender<()>>,
    }

    /// One acquisition that never completes and reports when it is dropped.
    struct PendingFetch(Arc<Mutex<AcquisitionSignals>>);

    impl Future for PendingFetch {
        type Output = Option<Digested<TestBlock>>;

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
            Poll::Pending
        }
    }

    impl Drop for PendingFetch {
        fn drop(&mut self) {
            if let Some(parked) = self.0.lock().parked.take() {
                let _ = parked.send(());
            }
        }
    }

    /// A verification whose recovery acquires missing history that never arrives, and the
    /// signals of those acquisitions.
    struct Parked {
        request: PendingRequest,
        acquired: oneshot::Receiver<()>,
        parked: oneshot::Receiver<()>,
    }

    impl Parked {
        /// Builds a verification far above every test block without sending it. It is sent when
        /// first polled.
        fn verification<A>(
            mailbox: &Mailbox<deterministic::Context, A>,
            context: deterministic::Context,
        ) -> Self
        where
            A: Application<
                    deterministic::Context,
                    Block = TestBlock,
                    Context = <TestApp as Application<deterministic::Context>>::Context,
                >,
        {
            let parent = TestBlock::new(99, 0xf1);
            let block = TestBlock::child(&parent, 0xf0);
            Self::verification_of(mailbox, context, block, parent)
        }

        /// Builds the verification of `block` on `parent` without sending it. It is sent when
        /// first polled.
        fn verification_of<A>(
            mailbox: &Mailbox<deterministic::Context, A>,
            context: deterministic::Context,
            block: TestBlock,
            parent: TestBlock,
        ) -> Self
        where
            A: Application<
                    deterministic::Context,
                    Block = TestBlock,
                    Context = <TestApp as Application<deterministic::Context>>::Context,
                >,
        {
            let (acquired, acquired_receiver) = oneshot::channel();
            let (parked, parked_receiver) = oneshot::channel();
            let signals = Arc::new(Mutex::new(AcquisitionSignals {
                acquired: Some(acquired),
                parked: Some(parked),
            }));
            let blocks = Blocks::new(
                parent.height(),
                NZUsize!(1),
                |_| None,
                move |_| {
                    if let Some(acquired) = signals.lock().acquired.take() {
                        let _ = acquired.send(());
                    }
                    PendingFetch(signals.clone())
                },
            );
            let mut mailbox = mailbox.clone();
            let request = Box::pin(async move {
                mailbox
                    .verify(
                        (context, block.context()),
                        digested(block),
                        Ancestry {
                            parent: digested(parent),
                            blocks,
                        },
                    )
                    .await
            });
            Self {
                request,
                acquired: acquired_receiver,
                parked: parked_receiver,
            }
        }
    }

    /// Returns a block far above every test block, its parent, and selected history ending at the
    /// parent whose acquisitions either never complete or return unavailable. `acquisitions`
    /// counts each acquisition started, one per recovery attempt.
    fn pending_history(
        acquisitions: Arc<AtomicUsize>,
        terminal: bool,
    ) -> (Digested<TestBlock>, Digested<TestBlock>, Blocks<TestBlock>) {
        let parent = TestBlock::new(99, 0xf1);
        let block = TestBlock::child(&parent, 0xf0);
        let blocks = Blocks::new(
            parent.height(),
            NZUsize!(1),
            |_| None,
            move |_| {
                acquisitions.fetch_add(1, Ordering::SeqCst);
                async move {
                    if terminal {
                        None
                    } else {
                        futures::future::pending().await
                    }
                }
            },
        );
        (digested(block), digested(parent), blocks)
    }

    struct ApplicationGate {
        started: oneshot::Sender<()>,
        release: futures::future::BoxFuture<'static, ()>,
    }

    /// Counts calls to [`Application::process`] by block height.
    #[derive(Clone, Default)]
    struct ProcessCalls(Arc<Mutex<BTreeMap<Height, usize>>>);

    impl ProcessCalls {
        fn record(&self, height: Height) {
            *self.0.lock().entry(height).or_default() += 1;
        }

        fn at(&self, height: Height) -> usize {
            self.0.lock().get(&height).copied().unwrap_or_default()
        }
    }

    #[derive(Clone)]
    struct GatedApp {
        process_gates: Arc<Mutex<VecDeque<ApplicationGate>>>,
        proposal_gate: Arc<Mutex<Option<ApplicationGate>>>,
        process_valid: bool,
        observed_contexts: Arc<Mutex<Vec<Name>>>,
    }

    impl GatedApp {
        /// Holds a build on the proposal gate, if one is set, until the test releases it.
        async fn hold_proposal(&self) {
            let gate = self.proposal_gate.lock().take();
            if let Some(mut gate) = gate {
                let _ = gate.started.send(());
                let _ = (&mut gate.release).await;
            }
        }
    }

    impl Application<deterministic::Context> for GatedApp {
        type SigningScheme = TestScheme;
        type Context = <TestApp as Application<deterministic::Context>>::Context;
        type Block = TestBlock;
        type Databases = TestDatabases;
        type Captured = ();
        type Provider = ();
        type Input = ();

        fn sync_targets(block: &Self::Block) -> u64 {
            block.height().get()
        }

        async fn genesis(&mut self) -> Self::Block {
            panic!("gated application genesis is not used")
        }

        async fn prepare(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _ancestry: Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Handoff<Proposed<Self, deterministic::Context>> {
            self.hold_proposal().await;
            Handoff::Wait
        }

        async fn propose(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _ancestry: Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Option<Proposed<Self, deterministic::Context>> {
            self.hold_proposal().await;
            None
        }

        async fn process(
            &mut self,
            context: (deterministic::Context, Self::Context),
            _block: Digested<Self::Block>,
            _blocks: Blocks<Self::Block>,
            _batches: TestUnmerkleized,
            finality: Finality,
        ) -> Option<TestMerkleized> {
            if finality == Finality::Finalized {
                return Some(TestMerkleized);
            }
            self.observed_contexts.lock().push(context.0.name());
            let mut gate = self
                .process_gates
                .lock()
                .pop_front()
                .expect("every process call must have a gate");
            let _ = gate.started.send(());
            let _ = (&mut gate.release).await;
            self.process_valid.then_some(TestMerkleized)
        }

        async fn capture(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            _batches: &TestMerkleized,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) {
        }

        async fn finalized(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            _captured: Self::Captured,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) {
        }
    }

    #[derive(Clone)]
    struct ReadGatedApp {
        database: Shared<TestDb>,
        gate_height: Height,
        gate: Arc<Mutex<Option<ApplicationGate>>>,
    }

    impl Application<deterministic::Context> for ReadGatedApp {
        type SigningScheme = TestScheme;
        type Context = <TestApp as Application<deterministic::Context>>::Context;
        type Block = TestBlock;
        type Databases = TestDatabases;
        type Captured = ();
        type Provider = ();
        type Input = ();

        fn sync_targets(block: &Self::Block) -> u64 {
            block.height().get()
        }

        async fn genesis(&mut self) -> Self::Block {
            panic!("read-gated application genesis is not used")
        }

        async fn propose(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _ancestry: Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Option<Proposed<Self, deterministic::Context>> {
            panic!("read-gated application proposal is not used")
        }

        async fn process(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: Digested<Self::Block>,
            _blocks: Blocks<Self::Block>,
            _batches: TestUnmerkleized,
            _finality: Finality,
        ) -> Option<TestMerkleized> {
            if block.height() != self.gate_height {
                return Some(TestMerkleized);
            }
            let database = self.database.read().await;
            let Some(mut gate) = self.gate.lock().take() else {
                return std::future::pending().await;
            };
            let _ = gate.started.send(());
            let _ = (&mut gate.release).await;
            drop(database);
            Some(TestMerkleized)
        }

        async fn capture(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            _batches: &TestMerkleized,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) {
        }

        async fn finalized(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            _captured: Self::Captured,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) {
        }
    }

    /// Gates taken, in order, by `process` calls for blocks at each height.
    type ProcessGates = Arc<Mutex<BTreeMap<Height, VecDeque<ApplicationGate>>>>;

    /// A read of one selected block that `process` performs for one block after its gate.
    struct HistoryRead {
        /// Height of the block whose processing reads.
        block: Height,
        /// Height of the selected block read from the processed block's history.
        height: Height,
        /// Receives the digest of the selected block read. Dropped if the read is unavailable.
        digest: oneshot::Sender<<TestBlock as commonware_cryptography::Digestible>::Digest>,
    }

    #[derive(Clone)]
    struct ReplayGatedApp {
        gates: ProcessGates,
        proposal_gate: Arc<Mutex<Option<ApplicationGate>>>,
        finalized_gate: Arc<Mutex<Option<ApplicationGate>>>,
        history_read: Arc<Mutex<Option<HistoryRead>>>,
        unexecutable: Option<Height>,
        process_calls: ProcessCalls,
        finalized_calls: ProcessCalls,
        capture_calls: Arc<AtomicUsize>,
        applied_finalizations: Arc<Mutex<Vec<Height>>>,
    }

    impl ReplayGatedApp {
        /// Returns an application whose `process` of a block at `gate_height` takes the next of
        /// `gates`.
        fn new(gate_height: Height, gates: impl IntoIterator<Item = ApplicationGate>) -> Self {
            Self {
                gates: Arc::default(),
                proposal_gate: Arc::default(),
                finalized_gate: Arc::default(),
                history_read: Arc::default(),
                unexecutable: None,
                process_calls: ProcessCalls::default(),
                finalized_calls: ProcessCalls::default(),
                capture_calls: Arc::default(),
                applied_finalizations: Arc::default(),
            }
            .with_gates(gate_height, gates)
        }

        /// Adds `gates` for `process` calls of blocks at `height`.
        fn with_gates(
            self,
            height: Height,
            gates: impl IntoIterator<Item = ApplicationGate>,
        ) -> Self {
            self.gates.lock().entry(height).or_default().extend(gates);
            self
        }
    }

    impl Application<deterministic::Context> for ReplayGatedApp {
        type SigningScheme = TestScheme;
        type Context = <TestApp as Application<deterministic::Context>>::Context;
        type Block = TestBlock;
        type Databases = TestDatabases;
        type Captured = Height;
        type Provider = ();
        type Input = ();

        fn sync_targets(block: &Self::Block) -> u64 {
            block.height().get()
        }

        async fn genesis(&mut self) -> Self::Block {
            panic!("replay-gated application genesis is not used")
        }

        async fn prepare(
            &mut self,
            context: (deterministic::Context, Self::Context),
            ancestry: Ancestry<Self::Block>,
            batches: TestUnmerkleized,
            input: Input<Self::Input, Self::Provider>,
        ) -> Handoff<Proposed<Self, deterministic::Context>> {
            self.propose(context, ancestry, batches, input)
                .await
                .map_or(Handoff::Wait, Handoff::Vote)
        }

        async fn propose(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            ancestry: Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Option<Proposed<Self, deterministic::Context>> {
            let gate = self.proposal_gate.lock().take();
            if let Some(mut gate) = gate {
                let _ = gate.started.send(());
                let _ = (&mut gate.release).await;
            }
            Some(Proposed {
                block: TestBlock::child(ancestry.parent.inner(), 9),
                merkleized: TestMerkleized,
            })
        }

        async fn process(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: Digested<Self::Block>,
            blocks: Blocks<Self::Block>,
            _batches: TestUnmerkleized,
            finality: Finality,
        ) -> Option<TestMerkleized> {
            self.process_calls.record(block.height());
            if finality == Finality::Finalized {
                self.finalized_calls.record(block.height());
            }
            let gate = self
                .gates
                .lock()
                .get_mut(&block.height())
                .and_then(VecDeque::pop_front);
            if let Some(mut gate) = gate {
                let _ = gate.started.send(());
                let _ = (&mut gate.release).await;
            }
            let read = self
                .history_read
                .lock()
                .take_if(|read| read.block == block.height());
            if let Some(read) = read {
                match blocks.range(read.height..=read.height).next().await {
                    Some(Ok(selected)) => {
                        let _ = read.digest.send(selected.digest());
                    }

                    // Unavailable history is not a verdict, so processing keeps waiting.
                    Some(Err(commonware_consensus::marshal::blocks::Error::Unavailable)) => {
                        drop(read);
                        return std::future::pending().await;
                    }
                    _ => return None,
                }
            }
            (self.unexecutable != Some(block.height())).then_some(TestMerkleized)
        }

        async fn capture(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: &Self::Block,
            _batches: &TestMerkleized,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) -> Self::Captured {
            self.capture_calls.fetch_add(1, Ordering::SeqCst);
            block.height()
        }

        async fn finalized(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            height: Self::Captured,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) {
            self.applied_finalizations.lock().push(height);
            let gate = self.finalized_gate.lock().take();
            if let Some(mut gate) = gate {
                let _ = gate.started.send(());
                let _ = (&mut gate.release).await;
            }
        }
    }

    fn application_gate() -> (ApplicationGate, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (started, started_rx) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        (
            ApplicationGate {
                started,
                release: Box::pin(async move {
                    let _ = release_rx.await;
                }),
            },
            started_rx,
            release,
        )
    }

    async fn spawn_gated_application(
        context: &deterministic::Context,
        prefix: &str,
        app: GatedApp,
    ) -> (
        Mailbox<deterministic::Context, GatedApp>,
        Box<dyn std::any::Any>,
        Handle<()>,
    ) {
        let mut signing = context.child("signing");
        let scheme =
            scheme_mocks::fixture(&mut signing, b"gated-application", 1).schemes[0].clone();
        let marshal = fixtures::marshal_fixture(
            context.child("marshal"),
            prefix,
            scheme,
            None,
            NZUsize!(1),
            false,
        )
        .await;
        let processor = Processor::new(
            app,
            test_databases(),
            anchor(0, 0),
            StatefulMetrics::new(context),
            None,
            Sequential,
        );
        let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
        let processing = Processing {
            context: ContextCell::new(context.child("processing")),
            mailbox: receiver,
            provider: (),
            marshal: marshal.mailbox,
            processor,
            deferred_verifications: Vec::new(),
        };
        let actor = context.child("loop").spawn(move |_| processing.run());
        (Mailbox::new(sender), marshal.guards, actor)
    }

    /// Spawn a [`Processing`] loop over a gated [`TestDb`], returning its
    /// mailbox, flush controls, a guard keeping the (never-started) marshal
    /// actor's mailbox open, and the processing actor handle.
    async fn spawn_processing(
        context: &deterministic::Context,
        prefix: &str,
        prune_config: Option<PruneConfig>,
    ) -> (
        Mailbox<deterministic::Context, GatedApp>,
        FlushControl,
        Box<dyn std::any::Any>,
        Handle<()>,
    ) {
        spawn_processing_with_gates(context, prefix, prune_config, VecDeque::new()).await
    }

    async fn spawn_processing_with_gates(
        context: &deterministic::Context,
        prefix: &str,
        prune_config: Option<PruneConfig>,
        process_gates: VecDeque<ApplicationGate>,
    ) -> (
        Mailbox<deterministic::Context, GatedApp>,
        FlushControl,
        Box<dyn std::any::Any>,
        Handle<()>,
    ) {
        let mut signing = context.child("signing");
        let scheme_fixture = scheme_mocks::fixture(&mut signing, b"gated", 1);
        let marshal = fixtures::marshal_fixture(
            context.child("marshal_fixture"),
            prefix,
            scheme_fixture.schemes[0].clone(),
            None,
            NZUsize!(1),
            false,
        )
        .await;

        let control = FlushControl::default();
        let databases = Shared::new("test", TestDb::gated(control.clone()));
        let pruning =
            prune_config.map(|config| Pruning::new(config, marshal.mailbox.max_pending_acks(), 0));
        let app = GatedApp {
            process_gates: Arc::new(Mutex::new(process_gates)),
            proposal_gate: Arc::new(Mutex::new(None)),
            process_valid: true,
            observed_contexts: Arc::default(),
        };
        let processor = Processor::new(
            app,
            databases,
            anchor(0, 0),
            StatefulMetrics::new(context),
            pruning,
            Sequential,
        );
        let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
        let processing = Processing {
            context: ContextCell::new(context.child("processing")),
            mailbox: receiver,
            provider: (),
            marshal: marshal.mailbox,
            processor,
            deferred_verifications: Vec::new(),
        };
        let actor = context.child("loop").spawn(move |_| processing.run());
        (Mailbox::new(sender), control, marshal.guards, actor)
    }

    async fn spawn_read_gated_processing(
        context: &deterministic::Context,
        prefix: &str,
        gate: ApplicationGate,
        prune_config: Option<PruneConfig>,
    ) -> (
        Mailbox<deterministic::Context, ReadGatedApp>,
        FlushControl,
        Box<dyn std::any::Any>,
        Handle<()>,
    ) {
        let mut signing = context.child("signing");
        let scheme_fixture = scheme_mocks::fixture(&mut signing, b"read-gated", 1);
        let marshal = fixtures::marshal_fixture(
            context.child("marshal_fixture"),
            prefix,
            scheme_fixture.schemes[0].clone(),
            None,
            NZUsize!(1),
            false,
        )
        .await;

        let control = FlushControl::default();
        let databases = Shared::new("test", TestDb::gated(control.clone()));
        let app = ReadGatedApp {
            database: databases.clone(),
            gate_height: Height::new(3),
            gate: Arc::new(Mutex::new(Some(gate))),
        };
        let pruning =
            prune_config.map(|config| Pruning::new(config, marshal.mailbox.max_pending_acks(), 0));
        let processor = Processor::new(
            app,
            databases,
            anchor(0, 0),
            StatefulMetrics::new(context),
            pruning,
            Sequential,
        );
        let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
        let processing = Processing {
            context: ContextCell::new(context.child("processing")),
            mailbox: receiver,
            provider: (),
            marshal: marshal.mailbox,
            processor,
            deferred_verifications: Vec::new(),
        };
        let actor = context.child("loop").spawn(move |_| processing.run());
        (Mailbox::new(sender), control, marshal.guards, actor)
    }

    #[test]
    fn independent_verifications_do_not_block_each_other() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (first_gate, first_started, first_release) = application_gate();
            let (second_gate, second_started, second_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([first_gate, second_gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "concurrent-verify", app).await;

            let genesis = TestBlock::new(0, 0);
            let first_block = TestBlock::child(&genesis, 1);
            let first_genesis = genesis.clone();
            let mut first_mailbox = mailbox.clone();
            let first = context.child("first").spawn(move |task_context| {
                let consensus_context = first_block.context();
                async move {
                    verify_with(
                        &mut first_mailbox,
                        (task_context, consensus_context),
                        [digested(first_block), digested(first_genesis)],
                    )
                    .await
                }
            });
            first_started
                .await
                .expect("first verification should start");

            let second_block = TestBlock::child(&genesis, 2);
            let second = context.child("second").spawn(move |task_context| {
                let consensus_context = second_block.context();
                async move {
                    verify_with(
                        &mut mailbox,
                        (task_context, consensus_context),
                        [digested(second_block), digested(genesis)],
                    )
                    .await
                }
            });
            second_started
                .await
                .expect("second verification must start while the first remains pending");

            first_release
                .send(())
                .expect("first verification should remain active");
            second_release
                .send(())
                .expect("second verification should remain active");
            assert!(first.await.expect("first verification failed"));
            assert!(second.await.expect("second verification failed"));
            actor.abort();
        });
    }

    /// Shared processing runs under the actor's runtime context, so a request's attributes do not
    /// reach the application.
    #[test]
    fn processing_runs_on_the_actor_context() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (gate, started, release) = application_gate();
            let observed_contexts = Arc::new(Mutex::new(Vec::new()));
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: observed_contexts.clone(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "verify-attributes", app).await;

            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let block_context = block.context();
            let request_context = context
                .child("request")
                .with_attribute("round", "request-round")
                .with_attribute("owner", "request")
                .with_attribute("shard", 4);
            let mut verify = Box::pin(verify_with(
                &mut mailbox,
                (request_context, block_context),
                [digested(block), digested(genesis)],
            ));
            assert!(poll!(&mut verify).is_pending());
            started.await.expect("verification should start");

            // The processing runs under the actor's context, since several requests may share
            // it, so the request's attributes do not reach the application.
            {
                let observed = observed_contexts.lock();
                assert_eq!(observed.len(), 1);
                assert!(
                    observed[0].label.ends_with("process"),
                    "{}",
                    observed[0].label
                );
                assert!(observed[0].attributes.is_empty());
            }

            release.send(()).expect("verification should remain active");
            assert!(verify.await);
            actor.abort();
        });
    }

    /// A caller's cancellation ends its verification while executing or acquiring blocks.
    #[test]
    fn abandoned_verification_cancels_with_caller() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (gate, started, mut release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "caller-cancellation", app).await;

            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let block_context = block.context();
            let mut verify = Box::pin(verify_with(
                &mut mailbox,
                (context.child("caller"), block_context),
                [digested(block), digested(genesis)],
            ));
            assert!(poll!(&mut verify).is_pending());
            started.await.expect("application task should start");

            // The application's release gate closes once the actor drops the abandoned
            // verification's processing.
            drop(verify);
            release.closed().await;

            // A verification whose blocks never arrive is still acquiring them once the actor has
            // answered a later database subscription. Its caller's cancellation drops that
            // acquisition along with the history it holds.
            let subscriber = mailbox.clone();
            let Parked {
                request: mut acquiring,
                parked: released,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());
            drop(subscriber.subscribe_databases().await);
            drop(acquiring);
            released
                .await
                .expect("cancellation must drop the acquisition");
            actor.abort();
        });
    }

    #[test]
    fn abandoned_incomplete_verifications_do_not_block_later_work() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (first_gate, first_started, first_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([first_gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "incomplete-verify", app).await;
            let subscriber = mailbox.clone();

            // The incomplete verification is dropped only after the actor has answered a later
            // database subscription, and so has received the verification and started acquiring
            // its blocks.
            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let Parked {
                request: mut incomplete,
                ..
            } = Parked::verification(&mailbox, context.child("incomplete"));
            assert!(poll!(&mut incomplete).is_pending());
            drop(subscriber.subscribe_databases().await);
            drop(incomplete);

            let mut first = Box::pin(verify_with(
                &mut mailbox,
                (context.child("first"), block1.context()),
                [digested(block1), digested(genesis)],
            ));
            assert!(poll!(&mut first).is_pending());
            first_started
                .await
                .expect("later verification should start");
            first_release
                .send(())
                .expect("later verification should remain active");
            assert!(first.await);
            actor.abort();
        });
    }

    #[test]
    fn application_rejection_returns_false() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (gate, started, release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: false,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "rejected-verify", app).await;

            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let mut verify = Box::pin(verify_with(
                &mut mailbox,
                (context.child("verify"), block.context()),
                [digested(block), digested(genesis)],
            ));
            assert!(poll!(&mut verify).is_pending());
            started.await.expect("verification should start");
            release.send(()).expect("verification should remain active");
            assert!(!verify.await);
            actor.abort();
        });
    }

    /// A parent recovered for its child's verification answers its own verification without
    /// being processed again.
    #[test]
    fn recovered_parent_answers_its_verification() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&parent, 2);
            let app = ReplayGatedApp::new(parent.height(), []);
            let process_calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "replayed-parent", &genesis, app).await;

            // Verifying the child recovers its missing parent, processing both once.
            assert!(
                verify_with(
                    &mut mailbox,
                    (context.child("verify_child"), child.context()),
                    [digested(child.clone()), digested(parent.clone())]
                )
                .await
            );
            assert_eq!(process_calls.at(parent.height()), 1);
            assert_eq!(process_calls.at(child.height()), 1);

            // The recovered state answers the parent's own verifications from the cache.
            for label in ["verify_parent", "verify_parent_again"] {
                assert!(
                    verify_with(
                        &mut mailbox,
                        (context.child(label), parent.context()),
                        [digested(parent.clone()), digested(genesis.clone())]
                    )
                    .await
                );
            }
            assert_eq!(process_calls.at(parent.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    /// Starts a processing loop for `app` over a marshal that has finalized `genesis`, and
    /// returns the loop's mailbox and the marshal's.
    async fn spawn_replay_gated_processing(
        context: &deterministic::Context,
        prefix: &str,
        genesis: &TestBlock,
        app: ReplayGatedApp,
    ) -> (
        Mailbox<deterministic::Context, ReplayGatedApp>,
        MarshalMailbox<TestScheme, TestVariant>,
        Box<dyn std::any::Any>,
        Handle<()>,
    ) {
        let mut signing = context.child("signing");
        let scheme = scheme_mocks::fixture(&mut signing, prefix.as_bytes(), 1).schemes[0].clone();
        let marshal = fixtures::marshal_fixture_with_finalized_block(
            context.child("marshal"),
            prefix,
            scheme,
            genesis,
            NZUsize!(1),
            true,
        )
        .await;
        let processor = Processor::new(
            app,
            test_databases(),
            anchor(0, 0),
            StatefulMetrics::new(context),
            None,
            Sequential,
        );
        let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
        let processing = Processing {
            context: ContextCell::new(context.child("processing")),
            mailbox: receiver,
            provider: (),
            marshal: marshal.mailbox.clone(),
            processor,
            deferred_verifications: Vec::new(),
        };
        let actor = context.child("loop").spawn(move |_| processing.run());
        (Mailbox::new(sender), marshal.mailbox, marshal.guards, actor)
    }

    /// Resolves once the actor has received every earlier message and handled marshal's replies
    /// to the requests those messages started. The actor and marshal each answer in order: the
    /// first database subscription shows that the actor has received the messages and sent their
    /// marshal requests, the marshal query that marshal has answered those requests, and the
    /// second subscription that the actor has handled the answers.
    async fn await_marshal_replies<A: Application<deterministic::Context>>(
        mailbox: &Mailbox<deterministic::Context, A>,
        marshal: &MarshalMailbox<TestScheme, TestVariant>,
    ) {
        drop(mailbox.subscribe_databases().await);
        marshal.get_processed().await;
        drop(mailbox.subscribe_databases().await);
    }

    /// A proposal whose parent a verification is already replaying waits for that replay and
    /// builds once it completes, so the parent is processed only once.
    #[test]
    fn proposal_shares_parent_replay_with_verification() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&parent, 2);
            let (apply_gate, apply_started, apply_release) = application_gate();
            let app = ReplayGatedApp::new(parent.height(), [apply_gate]);
            let process_calls = app.process_calls.clone();
            let (mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "shared-parent-replay", &genesis, app)
                    .await;

            // Verifying the child replays the missing parent, and the gate holds that replay in
            // `process`.
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify_child"), child.context()),
                [digested(child), digested(parent.clone())],
            ));
            assert!(poll!(&mut verify).is_pending());
            apply_started.await.expect("parent replay should start");

            // A proposal on the parent fetches the parent's ancestor from marshal and then joins
            // that replay without processing the parent again.
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&parent, 3).context(),
                ),
                parent_branch([digested(parent.clone()), digested(genesis)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            await_marshal_replies(&mailbox, &marshal).await;
            assert!(poll!(&mut proposal).is_pending());
            assert_eq!(process_calls.at(parent.height()), 1);

            apply_release
                .send(())
                .expect("parent replay should remain active");
            assert!(verify.await);
            assert!(proposal.await.is_some());
            assert_eq!(process_calls.at(parent.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    /// A verification whose parent a proposal is already replaying waits for that replay, and
    /// the replay keeps running for the verification when the proposal is cancelled.
    #[test]
    fn verification_keeps_cancelled_proposal_replay_running() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&parent, 2);
            let (gate, started, release) = application_gate();
            let (duplicate_gate, mut duplicate_started, _duplicate_release) = application_gate();
            let app = ReplayGatedApp::new(parent.height(), [gate, duplicate_gate]);
            let process_calls = app.process_calls.clone();
            let (mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "cancelled-parent-replay", &genesis, app)
                    .await;

            // The gate holds the proposal's processing of the missing parent, and a second gate
            // detects any repeated processing.
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&parent, 3).context(),
                ),
                parent_branch([digested(parent.clone()), digested(genesis)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            started.await.expect("parent replay must start");

            // Verifying the child fetches the parent's ancestor from marshal and then waits for
            // the proposal's replay of their parent.
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify_child"), child.context()),
                [digested(child), digested(parent.clone())],
            ));
            assert!(poll!(&mut verify).is_pending());
            await_marshal_replies(&mailbox, &marshal).await;
            assert!(poll!(&mut verify).is_pending());
            assert_eq!(process_calls.at(parent.height()), 1);

            // Cancelling the proposal leaves the replay running. Once the actor answers a later
            // database subscription it has observed the cancellation, and releasing the replay
            // answers the verification without processing the parent again.
            drop(proposal);
            drop(mailbox.subscribe_databases().await);
            assert!(!release.is_closed());
            release
                .send(())
                .expect("replay must keep running for the verification");
            assert!(verify.await);
            assert_eq!(process_calls.at(parent.height()), 1);
            assert!(poll!(&mut duplicate_started).is_pending());
            actor.abort();
            drop(guards);
        });
    }

    type PendingRequest = Pin<Box<dyn Future<Output = bool> + Send>>;
    type PendingPrepare = Pin<Box<dyn Future<Output = Handoff<Digested<TestBlock>>> + Send>>;

    /// Speculative requests that share parent recovery and execution.
    #[derive(Clone, Copy)]
    enum Managed {
        Verify,
        Prepare,
        Propose,
    }

    /// Sends `request` for the first block of `blocks`. Resolves to the verification's verdict,
    /// or to whether the build produced a child of the block.
    fn send_managed(
        context: &deterministic::Context,
        mailbox: &Mailbox<deterministic::Context, ReplayGatedApp>,
        request: Managed,
        blocks: Vec<Digested<TestBlock>>,
    ) -> PendingRequest {
        let block = blocks[0].clone();
        let label = match request {
            Managed::Verify => "verify",
            Managed::Prepare => "prepare",
            Managed::Propose => "propose",
        };
        let runtime = context.child(label);
        let build_context = TestBlock::child(block.inner(), 0xff).context();
        let mut mailbox = mailbox.clone();
        Box::pin(async move {
            match request {
                Managed::Verify => {
                    verify_with(&mut mailbox, (runtime, block.context()), blocks).await
                }
                Managed::Prepare => {
                    match mailbox
                        .prepare((runtime, build_context), parent_branch(blocks), ())
                        .await
                    {
                        Handoff::Vote(built) => built.parent() == block.digest(),
                        _ => false,
                    }
                }
                Managed::Propose => mailbox
                    .propose((runtime, build_context), parent_branch(blocks), ())
                    .await
                    .is_some_and(|built| built.parent() == block.digest()),
            }
        })
    }

    /// Sends the verification of `block` and a handoff build on it, the verification first if
    /// `verify_first`. The second request is sent once `started` reports that the first has
    /// reached the application, and both are returned once the second has joined the first's
    /// execution.
    async fn send_handoff_requests(
        context: &deterministic::Context,
        mailbox: &Mailbox<deterministic::Context, ReplayGatedApp>,
        marshal: &MarshalMailbox<TestScheme, TestVariant>,
        block: &TestBlock,
        parent: &TestBlock,
        verify_first: bool,
        started: oneshot::Receiver<()>,
    ) -> (PendingRequest, PendingPrepare) {
        let blocks = [digested(block.clone()), digested(parent.clone())];
        let mut verifier = mailbox.clone();
        let verify_context = (context.child("verify"), block.context());
        let verify_blocks = blocks.clone();
        let mut verify: PendingRequest =
            Box::pin(
                async move { verify_with(&mut verifier, verify_context, verify_blocks).await },
            );
        let mut proposer = mailbox.clone();
        let prepare_context = (
            context.child("prepare"),
            TestBlock::child(block, 0xff).context(),
        );
        let mut prepare: PendingPrepare = Box::pin(async move {
            proposer
                .prepare(prepare_context, parent_branch(blocks), ())
                .await
        });
        if verify_first {
            assert!(poll!(&mut verify).is_pending());
            started
                .await
                .expect("verification must reach the application");
            assert!(poll!(&mut prepare).is_pending());
        } else {
            assert!(poll!(&mut prepare).is_pending());
            started.await.expect("handoff must execute its parent");
            assert!(poll!(&mut verify).is_pending());
        }

        // The second request joins the first's execution within the actor turns this wait covers.
        await_marshal_replies(mailbox, marshal).await;
        (verify, prepare)
    }

    /// A handoff build on an uncertified parent and the parent's own verification execute the
    /// parent once, whichever request reaches the actor first.
    #[rstest::rstest]
    #[case::verify_first(true)]
    #[case::prepare_first(false)]
    fn handoff_and_parent_verification_execute_parent_once(#[case] verify_first: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::new(parent.height(), [gate]);
            let process_calls = app.process_calls.clone();
            let (mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "handoff-parent-execution", &genesis, app)
                    .await;

            // The first request starts the parent's execution, and the second joins it without
            // executing the parent itself.
            let (mut verify, mut prepare) = send_handoff_requests(
                &context,
                &mailbox,
                &marshal,
                &parent,
                &genesis,
                verify_first,
                started,
            )
            .await;
            assert!(poll!(&mut verify).is_pending());
            assert!(poll!(&mut prepare).is_pending());
            assert_eq!(process_calls.at(parent.height()), 1);

            release.send(()).expect("parent execution must remain held");
            assert!(verify.await);
            let Handoff::Vote(block) = prepare.await else {
                panic!("handoff must build on the parent");
            };
            assert_eq!(block.parent(), parent.digest());
            assert_eq!(process_calls.at(parent.height()), 1);

            // The parent's state and the built child's state are pending.
            assert!(
                context
                    .encode()
                    .lines()
                    .any(|line| line == "pending_blocks 2")
            );
            actor.abort();
            drop(guards);
        });
    }

    /// Cancelling either the request that started the handoff parent's execution or the one that
    /// joined it leaves the execution running for the other.
    #[rstest::rstest]
    #[case::verify_first_cancel_starter(true, true)]
    #[case::verify_first_cancel_joiner(true, false)]
    #[case::prepare_first_cancel_starter(false, true)]
    #[case::prepare_first_cancel_joiner(false, false)]
    fn shared_parent_execution_survives_cancellation(
        #[case] verify_first: bool,
        #[case] cancel_starter: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let (gate, started, release) = application_gate();
            let (duplicate_gate, mut duplicate_started, _duplicate_release) = application_gate();
            let app = ReplayGatedApp::new(parent.height(), [gate, duplicate_gate]);
            let process_calls = app.process_calls.clone();
            let (mailbox, marshal, guards, actor) = spawn_replay_gated_processing(
                &context,
                "cancelled-parent-execution",
                &genesis,
                app,
            )
            .await;

            // The first request sent starts the parent's execution and the second joins it while
            // the gate holds it. A second gate detects any repeated execution.
            let (verify, prepare) = send_handoff_requests(
                &context,
                &mailbox,
                &marshal,
                &parent,
                &genesis,
                verify_first,
                started,
            )
            .await;
            let (mut verify, mut prepare) = (Some(verify), Some(prepare));

            // Cancel either the request that started the execution or the one that joined it.
            if verify_first == cancel_starter {
                verify = None;
            } else {
                prepare = None;
            }

            // Once the actor answers a later database subscription, it has observed the
            // cancellation, and the execution is still running for the remaining request.
            drop(mailbox.subscribe_databases().await);
            assert!(!release.is_closed());
            release
                .send(())
                .expect("execution must outlive the cancelled request");
            if let Some(verify) = verify {
                assert!(verify.await);
            }
            if let Some(prepare) = prepare {
                let Handoff::Vote(block) = prepare.await else {
                    panic!("handoff must build on the parent");
                };
                assert_eq!(block.parent(), parent.digest());
            }
            assert_eq!(process_calls.at(parent.height()), 1);
            assert!(poll!(&mut duplicate_started).is_pending());
            actor.abort();
            drop(guards);
        });
    }

    /// A handoff parent that cannot be executed fails the build and the parent's verification
    /// with one execution, whichever request reaches the actor first.
    #[rstest::rstest]
    #[case::verify_first(true)]
    #[case::prepare_first(false)]
    fn unexecutable_handoff_parent_executes_once(#[case] verify_first: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp {
                unexecutable: Some(parent.height()),
                ..ReplayGatedApp::new(parent.height(), [gate])
            };
            let process_calls = app.process_calls.clone();
            let (mailbox, marshal, guards, actor) = spawn_replay_gated_processing(
                &context,
                "unexecutable-handoff-parent",
                &genesis,
                app,
            )
            .await;
            let (verify, prepare) = send_handoff_requests(
                &context,
                &mailbox,
                &marshal,
                &parent,
                &genesis,
                verify_first,
                started,
            )
            .await;

            release.send(()).expect("parent execution must remain held");
            assert!(!verify.await);
            assert!(prepare.await.is_wait());
            assert_eq!(process_calls.at(parent.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    /// Two verifications of the same block share one processing and answer with its verdict.
    #[rstest::rstest]
    #[case::accept(true)]
    #[case::reject(false)]
    fn concurrent_verifications_share_one_processing(#[case] verdict: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp {
                unexecutable: (!verdict).then_some(block.height()),
                ..ReplayGatedApp::new(block.height(), [gate])
            };
            let process_calls = app.process_calls.clone();
            let (mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "shared-verdict", &genesis, app).await;
            let blocks = [digested(block.clone()), digested(genesis)];

            // The first verification's processing is held, and the second joins it. The actor has
            // received the second once it answers a later database subscription.
            let mut first_verifier = mailbox.clone();
            let mut first = Box::pin(verify_with(
                &mut first_verifier,
                (context.child("first"), block.context()),
                blocks.clone(),
            ));
            assert!(poll!(&mut first).is_pending());
            started
                .await
                .expect("first verification must process the block");
            let mut second_verifier = mailbox.clone();
            let mut second = Box::pin(verify_with(
                &mut second_verifier,
                (context.child("second"), block.context()),
                blocks,
            ));
            assert!(poll!(&mut second).is_pending());
            drop(mailbox.subscribe_databases().await);
            assert!(poll!(&mut second).is_pending());
            assert_eq!(process_calls.at(block.height()), 1);

            // Both answer with the shared processing's verdict.
            release.send(()).expect("processing must remain held");
            assert_eq!(first.await, verdict);
            assert_eq!(second.await, verdict);
            assert_eq!(process_calls.at(block.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    /// Finalization joins the winning execution and applies its cached result.
    #[test]
    fn finalization_joins_and_reuses_winning_execution() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let (candidate_gate, candidate_started, candidate_release) = application_gate();
            let (finalized_gate, finalized_started, finalized_release) = application_gate();
            let app = ReplayGatedApp {
                finalized_gate: Arc::new(Mutex::new(Some(finalized_gate))),
                ..ReplayGatedApp::new(block.height(), [candidate_gate])
            };
            let finalized_calls = app.finalized_calls.clone();
            let (process_calls, capture_calls) =
                (app.process_calls.clone(), app.capture_calls.clone());
            let (mut mailbox, _, guards, actor) = spawn_replay_gated_processing(
                &context,
                "finalize-processing-winner",
                &genesis,
                app,
            )
            .await;

            // The first gate holds the verification's processing of the block.
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify"), block.context()),
                [digested(block.clone()), digested(genesis)],
            ));
            assert!(poll!(&mut verify).is_pending());
            candidate_started
                .await
                .expect("verification must process the block");

            // Finalizing the block waits for that processing to finish and reuses its result. A
            // second verification never acquires its missing history and reports when
            // finalization pauses it, so the report shows the finalization has started waiting.
            let Parked {
                request: mut acquiring,
                parked,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());
            let (acknowledgement, waiter) = Exact::handle();
            let mut waiter = Box::pin(waiter);
            let _ = mailbox.report(Update::Block(digested(block.clone()), acknowledgement));
            parked
                .await
                .expect("finalization must pause the acquisition");
            assert!(poll!(&mut waiter).is_pending());
            assert_eq!(capture_calls.load(Ordering::SeqCst), 0);
            assert!(!candidate_release.is_closed());
            candidate_release.send(()).unwrap();
            finalized_started
                .await
                .expect("finalization must reach its hook");
            assert!(poll!(&mut waiter).is_pending());
            finalized_release
                .send(())
                .expect("finalized hook must remain held");
            waiter.await.expect("finalized block must be acknowledged");
            assert!(verify.await, "verification must accept the canonical block");
            assert_eq!(process_calls.at(block.height()), 1);
            assert_eq!(finalized_calls.at(block.height()), 0);
            assert_eq!(capture_calls.load(Ordering::SeqCst), 1);
            drop(acquiring);
            actor.abort();
            drop(guards);
        });
    }

    /// A request whose processing of the finalized block finishes during finalization goes on to
    /// process the block's child before the finalized hook completes.
    #[test]
    fn finalized_block_request_continues_during_finalization() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&block, 2);
            let (block_gate, block_started, block_release) = application_gate();
            let (child_gate, child_started, child_release) = application_gate();
            let (finalized_gate, finalized_started, finalized_release) = application_gate();
            let app = ReplayGatedApp {
                finalized_gate: Arc::new(Mutex::new(Some(finalized_gate))),
                ..ReplayGatedApp::new(block.height(), [block_gate])
            }
            .with_gates(child.height(), [child_gate]);
            let process_calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "finalized-block-continues", &genesis, app)
                    .await;

            // Verifying the child first recovers the uncached block, and the gate holds that
            // processing.
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify"), child.context()),
                [digested(child.clone()), digested(block.clone())],
            ));
            assert!(poll!(&mut verify).is_pending());
            block_started
                .await
                .expect("recovery must process the block");

            // A second verification never acquires its missing history and reports when
            // finalization pauses it, so the report shows the finalization is waiting for the
            // block's processing.
            let Parked {
                request: mut acquiring,
                parked: paused,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block.clone()), acknowledgement));
            paused
                .await
                .expect("finalization must pause the acquisition");

            // Once the block's processing finishes, the request processes the child and accepts it
            // while the finalized hook is still held.
            block_release
                .send(())
                .expect("block processing must remain held");
            finalized_started
                .await
                .expect("finalization must reach its hook");
            child_started
                .await
                .expect("the child must be processed during finalization");
            child_release
                .send(())
                .expect("child processing must remain held");
            assert!(verify.await, "verification must accept the child");
            finalized_release
                .send(())
                .expect("finalized hook must remain held");
            waiter.await.expect("finalized block must be acknowledged");
            assert_eq!(process_calls.at(block.height()), 1);
            assert_eq!(process_calls.at(child.height()), 1);
            drop(acquiring);
            actor.abort();
            drop(guards);
        });
    }

    /// A competing finalization lets a request finish executing its block and then rejects it.
    /// A verification votes `false`, and a build on the block declines.
    #[rstest::rstest]
    #[case::verify(Managed::Verify)]
    #[case::prepare(Managed::Prepare)]
    #[case::propose(Managed::Propose)]
    fn competing_finalization_rejects_executing_request(#[case] request: Managed) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let competing = TestBlock::child(&genesis, 2);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::new(block.height(), [gate]);
            let capture_calls = app.capture_calls.clone();
            let (mut mailbox, _, guards, actor) = spawn_replay_gated_processing(
                &context,
                "competing-finalization-execution",
                &genesis,
                app,
            )
            .await;

            // The gate holds the request's execution of the block.
            let mut request = send_managed(
                &context,
                &mailbox,
                request,
                vec![digested(block), digested(genesis)],
            );
            assert!(poll!(&mut request).is_pending());
            started.await.expect("request must execute the block");

            // A competing finalization lets the running execution finish, then rejects the request.
            // A verification that never acquires its missing history reports when finalization
            // pauses it, and that pause happens once the finalization has started waiting.
            let Parked {
                request: mut acquiring,
                parked,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());
            let (acknowledgement, mut waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(competing), acknowledgement));
            parked
                .await
                .expect("finalization must pause the acquisition");
            assert!(poll!(&mut waiter).is_pending());
            assert_eq!(capture_calls.load(Ordering::SeqCst), 0);
            assert!(!release.is_closed());
            release.send(()).unwrap();
            assert!(!request.await);
            waiter.await.expect("competing block must be acknowledged");
            drop(acquiring);
            actor.abort();
            drop(guards);
        });
    }

    /// Finalization rejects a losing execution whether it finished before the pause or during it,
    /// and lets descendant executions finish. Retained executions and parked acquisitions end when
    /// their callers cancel.
    #[rstest::rstest]
    #[case::ready_loser(true)]
    #[case::running_loser(false)]
    fn maintenance_preserves_owned_requests_and_retained_work(#[case] ready_loser: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&parent, 2);
            let sibling = TestBlock::child(&parent, 3);
            let losing = TestBlock::child(&genesis, 4);
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"mixed-quiesce", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture_with_finalized_block(
                context.child("marshal"),
                "mixed-quiesce",
                scheme,
                &genesis,
                NZUsize!(1),
                true,
            )
            .await;
            let app = ReplayGatedApp::new(parent.height(), []);
            let gates = app.gates.clone();
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, mut receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(1));
            let mailbox: Mailbox<_, ReplayGatedApp> = Mailbox::new(sender);
            let mut handler = Handler::new(
                marshal.mailbox.clone(),
                processor.verifier(),
                context.child("verifications"),
            );
            let mut actions = VecDeque::new();

            // Cache the parent so finalizing it retains its children's executions.
            let mut seeder = mailbox.clone();
            let mut seed = Box::pin(verify_with(
                &mut seeder,
                (context.child("parent"), parent.context()),
                [digested(parent.clone()), digested(genesis.clone())],
            ));
            assert!(poll!(seed.as_mut()).is_pending());
            let Some(Message::Verify(request)) = receiver.recv().await else {
                panic!("verification must enter the mailbox");
            };
            handler.schedule(Request::Verify(request));
            assert!(handler.drive(seed, &mut actions).await);

            // Gate the child, the sibling, and the losing block.
            let (child_gate, child_started, child_release) = application_gate();
            let (sibling_gate, sibling_started, mut sibling_release) = application_gate();
            let (losing_gate, losing_started, losing_release) = application_gate();
            gates
                .lock()
                .insert(child.height(), VecDeque::from([child_gate, sibling_gate]));
            gates
                .lock()
                .insert(losing.height(), VecDeque::from([losing_gate]));

            // Schedule verifications of the child and the sibling, a losing request whose ancestry
            // never arrives, and a losing request that executes its block.
            let mut callers = [mailbox.clone(), mailbox.clone(), mailbox.clone(), mailbox];
            let retry_context = context.child("retry");
            let reject_context = context.child("reject");
            let pending_owner = Arc::new(AtomicUsize::new(0));
            let pending_weak = Arc::downgrade(&pending_owner);
            let (pending_block, pending_parent, pending_blocks) =
                pending_history(pending_owner, false);
            let requests = [
                (
                    (context.child("child"), child.context()),
                    digested(child),
                    digested(parent.clone()),
                    branch(parent.height(), [digested(parent.clone())]),
                ),
                (
                    (retry_context, pending_block.context()),
                    pending_block,
                    pending_parent,
                    pending_blocks,
                ),
                (
                    (reject_context, losing.context()),
                    digested(losing),
                    digested(genesis.clone()),
                    branch(genesis.height(), [digested(genesis)]),
                ),
                (
                    (context.child("sibling"), sibling.context()),
                    digested(sibling),
                    digested(parent.clone()),
                    branch(parent.height(), [digested(parent.clone())]),
                ),
            ];
            let mut calls: Vec<_> = callers
                .iter_mut()
                .zip(requests)
                .map(|(caller, (context, block, parent, blocks))| {
                    Box::pin(caller.verify(context, block, Ancestry { parent, blocks }))
                })
                .collect();
            for call in &mut calls {
                assert!(poll!(call.as_mut()).is_pending());
                let Some(Message::Verify(request)) = receiver.recv().await else {
                    panic!("verification must enter the mailbox");
                };
                handler.schedule(Request::Verify(request));
                handler.complete_ready(&mut actions);
            }
            child_started.await.unwrap();
            sibling_started.await.unwrap();
            losing_started.await.unwrap();

            // Finalizing the parent rejects the losing execution whether it finished before the
            // pause or while the pause waits for it. The child answers once its retained execution
            // finishes, and the sibling and the parked acquisition stay pending.
            child_release.send(()).unwrap();
            let mut losing_release = Some(losing_release);
            if ready_loser {
                losing_release.take().unwrap().send(()).unwrap();
            }
            let boundary = processor.boundary(&digested(parent));
            let mut pausing = Box::pin(handler.pause(Some(boundary), &mut actions));
            if !ready_loser {
                assert!(poll!(&mut pausing).is_pending());
                assert!(poll!(calls[2].as_mut()).is_pending());
                losing_release.take().unwrap().send(()).unwrap();
            }
            pausing.await;
            handler.complete_ready(&mut actions);
            assert!(calls[0].as_mut().await);
            assert!(!calls[2].as_mut().await);
            assert!(poll!(calls[1].as_mut()).is_pending());
            assert!(poll!(calls[3].as_mut()).is_pending());

            // Caller cancellation releases both a retained execution and a parked acquisition.
            drop(calls.pop().unwrap());
            handler.complete_ready(&mut actions);
            sibling_release.closed().await;
            drop(calls.remove(1));
            handler.complete_ready(&mut actions);
            assert!(pending_weak.upgrade().is_none());
            assert!(processor.flights_idle());
            assert!(actions.is_empty());
            handler.resume(&mut actions);
            drop(calls);
            drop(marshal.guards);
        });
    }

    /// Compatible execution advances through its remaining steps while finalization is pending.
    #[rstest::rstest]
    #[case::one_step(false)]
    #[case::recovered_parent(true)]
    fn retained_verification_finishes_during_finalization(#[case] recover_parent: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let losing = TestBlock::child(&first, 2);
            let winner = TestBlock::child(&first, 3);
            let tip = TestBlock::child(&losing, 4);
            let (gate, started, release) = application_gate();
            let (finalized_gate, finalized_started, finalized_release) = application_gate();
            let app = ReplayGatedApp {
                finalized_gate: Arc::new(Mutex::new(Some(finalized_gate))),
                ..ReplayGatedApp::new(losing.height(), [gate])
            };
            let process_calls = app.process_calls.clone();
            let (mut mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "retained-progress", &genesis, app).await;

            assert!(
                marshal
                    .verified(first.context().round, digested(first.clone()))
                    .await
            );

            // Cache the parent so its finalization retains the child's processing.
            let mut first_verifier = mailbox.clone();
            assert!(
                verify_with(
                    &mut first_verifier,
                    (context.child("verify_first"), first.context()),
                    [digested(first.clone()), digested(genesis)]
                )
                .await
            );
            let (block, parent) = if recover_parent {
                (tip.clone(), losing.clone())
            } else {
                (losing.clone(), first.clone())
            };
            let mut losing_verifier = mailbox.clone();
            let mut verify_losing = Box::pin(verify_with(
                &mut losing_verifier,
                (context.child("verify_losing"), block.context()),
                [digested(block), digested(parent)],
            ));
            assert!(poll!(&mut verify_losing).is_pending());
            started.await.expect("child processing must start");

            // Hold the first finalized hook while the child completes and another finalization
            // waits.
            let (acknowledgement, first_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(first), acknowledgement));
            let (acknowledgement, winner_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            finalized_started
                .await
                .expect("first finalized hook must start");
            release
                .send(())
                .expect("retained processing must remain active");
            assert!(
                verify_losing.await,
                "retained verification must remain valid"
            );
            assert_eq!(process_calls.at(losing.height()), 1);
            assert_eq!(process_calls.at(tip.height()), usize::from(recover_parent));
            finalized_release
                .send(())
                .expect("finalized hook must remain active");
            first_waiter
                .await
                .expect("first block must be acknowledged");
            winner_waiter.await.expect("winner must be acknowledged");
            actor.abort();
            drop(guards);
        });
    }

    /// Finalization waits for a parent's shared execution and reuses its state. The original
    /// verification accepts the parent, and the waiting build caches a child of it.
    #[rstest::rstest]
    #[case::prepare(Managed::Prepare, None)]
    #[case::propose(Managed::Propose, None)]
    #[case::verify_then_prepare(Managed::Prepare, Some(true))]
    #[case::verify_then_propose(Managed::Propose, Some(true))]
    #[case::prepare_then_verify(Managed::Prepare, Some(false))]
    #[case::propose_then_verify(Managed::Propose, Some(false))]
    fn finalization_completes_build_processing_finalized_parent(
        #[case] build: Managed,
        #[case] verify_first: Option<bool>,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::new(parent.height(), [gate]);
            let (process_calls, finalized_calls, capture_calls, applied_finalizations) = (
                app.process_calls.clone(),
                app.finalized_calls.clone(),
                app.capture_calls.clone(),
                app.applied_finalizations.clone(),
            );
            let (mut mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "finalized-build-parent", &genesis, app)
                    .await;

            // The gate holds the first request's candidate processing of the uncached parent, and
            // a second request on the parent, if any, fetches its blocks from marshal and then
            // waits for that processing.
            let blocks = vec![digested(parent.clone()), digested(genesis)];
            let build = send_managed(&context, &mailbox, build, blocks.clone());
            let (mut first, mut second) = match verify_first {
                None => (build, None),
                Some(true) => (
                    send_managed(&context, &mailbox, Managed::Verify, blocks),
                    Some(build),
                ),
                Some(false) => (
                    build,
                    Some(send_managed(&context, &mailbox, Managed::Verify, blocks)),
                ),
            };
            assert!(poll!(&mut first).is_pending());
            started
                .await
                .expect("first request must process the parent");
            if let Some(second) = &mut second {
                assert!(poll!(&mut *second).is_pending());
                await_marshal_replies(&mailbox, &marshal).await;
                assert!(poll!(&mut *second).is_pending());
            }
            assert_eq!(process_calls.at(parent.height()), 1);

            // Finalization joins the shared parent execution before applying its state. A
            // verification that never acquires its missing history reports when finalization
            // pauses it, and that pause happens once the finalization has started waiting.
            let Parked {
                request: mut acquiring,
                parked,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent.clone()), acknowledgement));
            parked
                .await
                .expect("finalization must pause the acquisition");
            assert_eq!(capture_calls.load(Ordering::SeqCst), 0);
            assert!(!release.is_closed());
            release.send(()).unwrap();
            waiter.await.expect("finalized parent must be acknowledged");
            assert_eq!(finalized_calls.at(parent.height()), 0);
            assert_eq!(capture_calls.load(Ordering::SeqCst), 1);
            assert_eq!(applied_finalizations.lock().as_slice(), [parent.height()]);

            // The same requests complete on the finalized parent without processing it again.
            assert!(
                first.await,
                "first request must complete on the finalized parent"
            );
            if let Some(second) = second {
                assert!(
                    second.await,
                    "second request must complete on the finalized parent"
                );
            }
            assert_eq!(process_calls.at(parent.height()), 1);

            // The build cached the state of its block.
            let built = TestBlock::child(&parent, 9);
            assert!(
                verify_with(
                    &mut mailbox,
                    (context.child("verify_built"), built.context()),
                    [digested(built.clone()), digested(parent)]
                )
                .await
            );
            assert_eq!(process_calls.at(built.height()), 0);
            drop(acquiring);
            actor.abort();
            drop(guards);
        });
    }

    /// With neither the handoff parent nor its parent cached, as after a restart, the parent's
    /// verification and a handoff build on it execute each block once, whichever request
    /// reaches the actor first.
    #[rstest::rstest]
    #[case::verify_first(true)]
    #[case::prepare_first(false)]
    fn recovered_handoff_ancestry_executes_once(#[case] verify_first: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let grandparent = TestBlock::child(&genesis, 1);
            let parent = TestBlock::child(&grandparent, 2);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::new(parent.height(), [gate]);
            let process_calls = app.process_calls.clone();
            let (mailbox, marshal, guards, actor) = spawn_replay_gated_processing(
                &context,
                "recovered-handoff-ancestry",
                &genesis,
                app,
            )
            .await;

            // Marshal holds the grandparent, and the actor has cached neither it nor the parent.
            assert!(
                marshal
                    .verified(grandparent.context().round, digested(grandparent.clone()))
                    .await
            );

            let (mut verify, mut prepare) = send_handoff_requests(
                &context,
                &mailbox,
                &marshal,
                &parent,
                &grandparent,
                verify_first,
                started,
            )
            .await;
            assert!(poll!(&mut verify).is_pending());
            assert!(poll!(&mut prepare).is_pending());

            release.send(()).expect("parent execution must remain held");
            assert!(verify.await);
            assert!(matches!(prepare.await, Handoff::Vote(_)));
            assert_eq!(process_calls.at(grandparent.height()), 1);
            assert_eq!(process_calls.at(parent.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    #[test]
    fn unexecutable_parent_rejects_child() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&parent, 2);
            let app = ReplayGatedApp {
                unexecutable: Some(parent.height()),
                ..ReplayGatedApp::new(parent.height(), [])
            };
            let process_calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "unexecutable-parent", &genesis, app).await;

            // A parent that cannot be processed invalidates the child's ancestry before the
            // child is processed.
            assert!(
                !verify_with(
                    &mut mailbox,
                    (context.child("verify_child"), child.context()),
                    [digested(child.clone()), digested(parent.clone())]
                )
                .await
            );
            assert_eq!(process_calls.at(parent.height()), 1);
            assert_eq!(process_calls.at(child.height()), 0);
            actor.abort();
            drop(guards);
        });
    }

    /// A parent can name one block while its selected history holds another below it. Recovery
    /// starts from the selected block's cached state. The parent does not extend that state, so
    /// the child is rejected before either block is processed.
    #[test]
    fn unlinked_parent_rejects_child() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Two blocks extend genesis in distinct views, and the parent extends the second.
            let genesis = TestBlock::new(0, 0);
            let selected = TestBlock::child(&genesis, 1);
            let named = TestBlock::child(&genesis, 2).with_view(2);
            let parent = TestBlock::child(&named, 3).with_view(3);
            let child = TestBlock::child(&parent, 4).with_view(4);
            let app = ReplayGatedApp::new(parent.height(), []);
            let process_calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "unlinked-parent", &genesis, app).await;

            // Both blocks above genesis are cached through their own verifications.
            for (label, block) in [("verify_selected", &selected), ("verify_named", &named)] {
                assert!(
                    verify_with(
                        &mut mailbox,
                        (context.child(label), block.context()),
                        [digested(block.clone()), digested(genesis.clone())]
                    )
                    .await
                );
            }
            assert_eq!(process_calls.at(selected.height()), 2);

            // The child's history selects one cached block below the parent, and the parent
            // names the other.
            assert!(
                !verify_with(
                    &mut mailbox,
                    (context.child("verify_child"), child.context()),
                    [
                        digested(child.clone()),
                        digested(parent.clone()),
                        digested(selected)
                    ]
                )
                .await
            );
            assert_eq!(process_calls.at(parent.height()), 0);
            assert_eq!(process_calls.at(child.height()), 0);
            actor.abort();
            drop(guards);
        });
    }

    #[test]
    fn conflicting_processed_block_is_rejected() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut mailbox, control, _marshal, actor) =
                spawn_processing(&context, "conflicting-processed", None).await;
            let genesis = TestBlock::new(0, 0);
            let canonical = TestBlock::child(&genesis, 1);
            let conflicting = TestBlock::child(&genesis, 2);

            // Finalize the canonical block and make it durable.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(canonical), acknowledgement));
            control
                .next_flush()
                .await
                .send(Ok(()))
                .expect("finalized block barrier must remain pending");
            waiter.await.expect("finalized block must be acknowledged");

            // A different block at the finalized height fails verification.
            assert!(
                !verify_with(
                    &mut mailbox,
                    (context.child("verify"), conflicting.context()),
                    [digested(conflicting), digested(genesis)]
                )
                .await,
                "conflicting block at the processed height must be rejected",
            );
            actor.abort();
        });
    }

    /// A verification below the branch anchor is decided by marshal's canonical block at its
    /// height. While marshal does not hold that block, the verification stays pending.
    #[test]
    fn missing_canonical_block_leaves_verification_pending() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"missing-canonical", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "missing-canonical",
                scheme,
                None,
                NZUsize!(1),
                true,
            )
            .await;
            let app = GatedApp {
                process_gates: Arc::default(),
                proposal_gate: Arc::default(),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox.clone(),
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());
            let mut mailbox = Mailbox::new(sender);

            // Apply two finalized blocks that marshal does not store, so the branch anchor is
            // at height 2.
            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let block2 = TestBlock::child(&block1, 1);
            for block in [block1, block2] {
                let (acknowledgement, waiter) = Exact::handle();
                let _ = mailbox.report(Update::Block(digested(block), acknowledgement));
                waiter.await.expect("finalized block must be acknowledged");
            }

            // A different block at height 1 stays pending after marshal reports it has no
            // canonical block there.
            let conflicting = TestBlock::child(&genesis, 2);
            let mut verify = Box::pin(verify_with(
                &mut mailbox,
                (context.child("verify"), conflicting.context()),
                [digested(conflicting), digested(genesis)],
            ));
            assert!(poll!(&mut verify).is_pending());
            context.sleep(Duration::from_secs(1)).await;
            assert!(poll!(&mut verify).is_pending());

            drop(verify);
            actor.abort();
            let _ = actor.await;
            marshal.abort().await;
        });
    }

    #[test]
    fn pending_proposal_does_not_block_active_verification() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (verify_gate, verify_started, verify_release) = application_gate();
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([verify_gate]))),
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "propose-verify", app).await;

            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let mut verifier = mailbox.clone();
            let verify_genesis = genesis.clone();
            let consensus_context = block.context();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify"), consensus_context),
                [digested(block), digested(verify_genesis)],
            ));
            let subscriber = mailbox.clone();
            assert!(poll!(&mut verify).is_pending());
            verify_started.await.expect("verification should start");

            let proposal_context = TestBlock::child(&genesis, 2).context();
            let mut proposal = Box::pin(mailbox.propose(
                (context.child("propose"), proposal_context),
                parent_branch([digested(genesis)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            proposal_started.await.expect("proposal should start");

            // The build queues the database subscription. A later verification starts acquiring
            // its blocks once the actor has received both, so the subscription is queued before
            // the active verification completes.
            let mut databases = Box::pin(subscriber.subscribe_databases());
            assert!(poll!(&mut databases).is_pending());
            let Parked {
                request: mut acquiring,
                acquired,
                ..
            } = Parked::verification(&subscriber, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());
            acquired
                .await
                .expect("actor must start acquiring the later verification");

            // The active verification answers while the proposal remains held.
            verify_release
                .send(())
                .expect("verification should remain active");
            assert!(verify.await);
            assert!(poll!(&mut databases).is_pending());

            proposal_release
                .send(())
                .expect("proposal should remain active");
            assert!(proposal.await.is_none());
            drop(databases.await);
            drop(acquiring);
            actor.abort();
        });
    }

    /// A build waiting on a verification lets that verification answer before the loop has received
    /// every queued message.
    #[test]
    fn pending_proposal_polls_ready_verification_before_ingress() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            const BACKLOG: usize = 16;

            // The build's gate holds the build until the verification answers, then records how
            // many queued verifications had been admitted.
            let admissions = Arc::new(AtomicUsize::new(0));
            let (verify_gate, verify_started, verify_release) = application_gate();
            let (proposal_entered, proposal_started) = oneshot::channel();
            let (send_verification, verification_for_build) = oneshot::channel::<PendingRequest>();
            let (record_completion, completion) = oneshot::channel();
            let admissions_at_build = admissions.clone();
            let proposal_gate = ApplicationGate {
                started: proposal_entered,
                release: Box::pin(async move {
                    let verification = verification_for_build
                        .await
                        .expect("build must receive its verification");
                    assert!(verification.await);
                    record_completion
                        .send(admissions_at_build.load(Ordering::SeqCst))
                        .expect("test must await build completion");
                }),
            };
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([verify_gate]))),
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mailbox, marshal, actor) =
                spawn_gated_application(&context, "build-ready-work", app).await;

            // The verification's processing is held, and the build's gate receives the pending
            // verification.
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let queued_context = block.context();
            let verification_context = (context.child("needed_verify"), block.context());
            let verify_genesis = genesis.clone();
            let mut verifier = mailbox.clone();
            let mut verification: PendingRequest = Box::pin(async move {
                verify_with(
                    &mut verifier,
                    verification_context,
                    [digested(block), digested(verify_genesis)],
                )
                .await
            });
            assert!(poll!(&mut verification).is_pending());
            verify_started.await.expect("verification must start");
            assert!(send_verification.send(verification).is_ok());

            // The build starts and waits on the verification.
            let proposal_context = TestBlock::child(&genesis, 2).context();
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (context.child("propose"), proposal_context),
                parent_branch([digested(genesis)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            proposal_started.await.expect("build must start");

            // Queue a backlog of verifications whose ancestry counts each attempt to acquire it.
            // Their callers stay alive so none is dropped as cancelled.
            let mut queued = Vec::with_capacity(BACKLOG);
            for _ in 0..BACKLOG {
                let mut caller = mailbox.clone();
                let request_context = (context.child("queued_verify"), queued_context.clone());
                let (block, parent, blocks) = pending_history(admissions.clone(), false);
                let mut request: PendingRequest = Box::pin(async move {
                    caller
                        .verify(request_context, block, Ancestry { parent, blocks })
                        .await
                });
                assert!(poll!(&mut request).is_pending());
                queued.push(request);
            }
            assert_eq!(admissions.load(Ordering::SeqCst), 0);

            // The ready verification lets the build finish before the loop has received the whole
            // backlog.
            verify_release
                .send(())
                .expect("verification must remain active");
            let admitted = completion.await.expect("build must complete");
            assert!(
                admitted < BACKLOG,
                "ready verification must unblock the build before ingress is drained",
            );
            assert!(proposal.await.is_none());

            drop(queued);
            drop(proposer);
            drop(mailbox);
            actor.await.expect("processing actor must stop");
            drop(marshal);
        });
    }

    #[test]
    fn pending_proposal_does_not_block_new_verification() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (verify_gate, verify_started, verify_release) = application_gate();
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([verify_gate]))),
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "propose-new-verify", app).await;

            let genesis = TestBlock::new(0, 0);
            let proposal_context = TestBlock::child(&genesis, 1).context();
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (context.child("propose"), proposal_context),
                parent_branch([digested(genesis.clone())]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            proposal_started.await.expect("proposal should start");

            let block = TestBlock::child(&genesis, 2);
            let consensus_context = block.context();
            let mut verify = Box::pin(verify_with(
                &mut mailbox,
                (context.child("verify"), consensus_context),
                [digested(block), digested(genesis)],
            ));
            assert!(poll!(&mut verify).is_pending());
            verify_started
                .await
                .expect("verification must start while the proposal remains pending");

            verify_release
                .send(())
                .expect("verification should remain active");
            assert!(verify.await);
            proposal_release
                .send(())
                .expect("proposal should remain active");
            assert!(proposal.await.is_none());
            actor.abort();
        });
    }

    #[test]
    fn cancelled_handoff_proposal_unblocks_finalization() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (proposal_gate, proposal_started, mut proposal_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::default(),
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"cancelled-handoff", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "cancelled-handoff",
                scheme,
                None,
                NZUsize!(1),
                true,
            )
            .await;
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox.clone(),
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());
            let mut mailbox = Mailbox::new(sender);
            let mut deferred = Deferred::new(
                context.child("deferred"),
                mailbox.clone(),
                marshal.mailbox.clone(),
                FixedEpocher::new(NZU64!(u64::MAX)),
            );
            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let proposal =
                deferred.prepare(winner.context(), History::anchored([genesis.digest()]));
            proposal_started.await.expect("proposal should start");

            // The finalization queues behind the held build. A later verification starts
            // acquiring its blocks once the actor has received both.
            let (acknowledgement, mut waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            let Parked {
                request: mut acquiring,
                acquired,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());
            acquired
                .await
                .expect("actor must start acquiring the later verification");
            assert!(poll!(&mut waiter).is_pending());
            assert!(!proposal_release.is_closed());

            drop(proposal);
            waiter
                .await
                .expect("queued finalization should be acknowledged after cancellation");
            proposal_release.closed().await;
            drop(acquiring);
            actor.abort();
            let _ = actor.await;
            marshal.abort().await;
        });
    }

    /// A proposal whose ancestor subscription ends declines at once, because marshal can no
    /// longer obtain the ancestor. Messages received while the proposal recovers its parent
    /// do not wait for it.
    #[test]
    fn incomplete_proposal_ancestry_declines() {
        // The runner budget is only a hang guard. A proposal held on its incomplete ancestry
        // would never resolve, and neither would a subscription that waited for it.
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let app = GatedApp {
                process_gates: Arc::default(),
                proposal_gate: Arc::default(),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"incomplete-proposal", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "incomplete-proposal",
                scheme,
                None,
                NZUsize!(1),
                true,
            )
            .await;
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox.clone(),
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());
            let mailbox = Mailbox::new(sender);

            // The parent's own parent is neither cached nor held by marshal, so the proposal
            // waits on marshal for it, even after marshal has answered later requests, while
            // database subscriptions received after the proposal resolve.
            let genesis = TestBlock::new(0, 0);
            let outgoing = TestBlock::child(&genesis, 1);
            let parent = TestBlock::child(&outgoing, 2);

            // The selected history names the parent's own parent, so marshal must acquire it.
            let blocks = marshal.mailbox.blocks_with_parent(
                parent.height(),
                parent.digest(),
                History::anchored([outgoing.digest(), parent.digest()]),
            );
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&parent, 3).context(),
                ),
                Ancestry {
                    parent: digested(parent),
                    blocks,
                },
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            await_marshal_replies(&mailbox, &marshal.mailbox).await;
            assert!(poll!(&mut proposal).is_pending());

            // Ending the acquisition declines the proposal.
            marshal.abort().await;
            assert!(proposal.await.is_none(), "unavailable history must decline");
            actor.abort();
            let _ = actor.await;
        });
    }

    /// A handoff build does not hold back certification of its own parent. The build is queued
    /// ahead of a finalization report, which is queued ahead of the parent's verification. The
    /// parent still verifies and certifies while the build is held, and the finalization applies
    /// once the build ends.
    #[test]
    fn parent_certification_overtakes_deferred_finalization() {
        // The runner budget is only a hang guard. The build stays held until the parent
        // certifies, so a verification that waited for the build would never start.
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (outgoing_gate, outgoing_started, outgoing_release) = application_gate();
            let (parent_gate, parent_started, parent_release) = application_gate();
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([outgoing_gate, parent_gate]))),
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let mut signing = context.child("signing");
            let scheme = scheme_mocks::fixture(&mut signing, b"handoff-parent-certification", 1)
                .schemes[0]
                .clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "handoff-parent-certification",
                scheme,
                None,
                NZUsize!(8),
                true,
            )
            .await;
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox.clone(),
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());
            let mut mailbox = Mailbox::new(sender);
            let mut deferred = Deferred::new(
                context.child("deferred"),
                mailbox.clone(),
                marshal.mailbox.clone(),
                FixedEpocher::new(NZU64!(u64::MAX)),
            );
            let genesis = TestBlock::new(0, 0);
            let outgoing = TestBlock::child(&genesis, 1);
            let parent = TestBlock::child(&outgoing, 2);
            for block in [&outgoing, &parent] {
                assert!(
                    marshal
                        .mailbox
                        .verified(block.context().round, digested(block.clone()))
                        .await
                );
            }

            // The proposer has already verified the outgoing term's earlier block.
            let mut verifier = mailbox.clone();
            let mut verify_outgoing = Box::pin(verify_with(
                &mut verifier,
                (context.child("outgoing"), outgoing.context()),
                [digested(outgoing.clone()), digested(genesis.clone())],
            ));
            assert!(poll!(&mut verify_outgoing).is_pending());
            outgoing_started
                .await
                .expect("outgoing verification should start");
            outgoing_release
                .send(())
                .expect("outgoing verification should remain active");
            assert!(verify_outgoing.await);

            // The handoff build on the uncertified parent processes the parent and is then held,
            // and a finalization report queues behind it ahead of the parent's verification.
            let mut handoff = deferred.prepare(
                TestBlock::child(&parent, 3).context(),
                History::anchored([genesis.digest(), outgoing.digest(), parent.digest()]),
            );
            parent_started
                .await
                .expect("handoff build must process its parent");
            parent_release
                .send(())
                .expect("parent processing must remain active");
            proposal_started.await.expect("handoff build should start");
            let (acknowledgement, mut waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(outgoing.clone()), acknowledgement));

            // The parent verifies and certifies from its processed state while the build is held.
            let parent_history = History::anchored([genesis.digest(), outgoing.digest()]);
            let optimistic =
                deferred.verify(parent.context(), parent.digest(), parent_history.clone());
            assert_eq!(optimistic.await, Ok(true));
            let certify = deferred.certify(parent.context().round, parent.digest(), parent_history);
            assert_eq!(certify.await, Ok(true));
            assert!(poll!(&mut handoff).is_pending());
            assert!(poll!(&mut waiter).is_pending());

            // The deferred finalization applies once the build ends.
            proposal_release
                .send(())
                .expect("handoff build should remain active");
            waiter.await.expect("finalization should be acknowledged");
            assert!(handoff.await.expect("handoff should resolve").is_wait());
            actor.abort();
            let _ = actor.await;
            marshal.abort().await;
        });
    }

    /// Messages deferred behind a proposal run in mailbox order once it ends, while a
    /// verification queued after them starts during the proposal.
    #[test]
    fn deferred_messages_keep_mailbox_order() {
        // The runner budget is only a hang guard. The proposal stays active until the
        // verification completes, so a verification waiting for it never starts.
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let second = TestBlock::child(&first, 2);
            let other = TestBlock::child(&genesis, 3);
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"deferred-order", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture_with_finalized_block(
                context.child("marshal"),
                "deferred-order",
                scheme,
                &genesis,
                NZUsize!(1),
                true,
            )
            .await;
            let (proposal_gate, proposal_started, _proposal_release) = application_gate();
            let (apply_gate, apply_started, apply_release) = application_gate();
            let (verify_gate, verify_started, verify_release) = application_gate();
            let applied_finalizations: Arc<Mutex<Vec<Height>>> = Arc::default();
            let app = ReplayGatedApp {
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                applied_finalizations: applied_finalizations.clone(),
                ..ReplayGatedApp::new(second.height(), [apply_gate])
            }
            .with_gates(other.height(), [verify_gate]);
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(1));
            let mut mailbox = Mailbox::new(sender);
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            // The application holds a build on genesis until its caller cancels it.
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&genesis, 4).context(),
                ),
                parent_branch([digested(genesis.clone())]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            proposal_started
                .await
                .expect("application build must start on genesis");

            // Finalizations and subscriptions queue behind the proposal, then a verification.
            let (acknowledgement, first_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(first), acknowledgement));
            let first_subscriber = mailbox.clone();
            let mut first_databases = Box::pin(first_subscriber.subscribe_databases());
            assert!(poll!(&mut first_databases).is_pending());
            let (acknowledgement, mut second_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(second), acknowledgement));
            let second_subscriber = mailbox.clone();
            let mut second_databases = Box::pin(second_subscriber.subscribe_databases());
            assert!(poll!(&mut second_databases).is_pending());
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify"), other.context()),
                [digested(other), digested(genesis)],
            ));
            assert!(poll!(&mut verify).is_pending());

            // The verification overtakes every deferred message.
            verify_started
                .await
                .expect("verification should start during the proposal");
            verify_release
                .send(())
                .expect("verification should remain active");
            assert!(verify.await);
            assert!(poll!(&mut first_databases).is_pending());
            assert!(poll!(&mut second_databases).is_pending());
            assert!(poll!(&mut second_waiter).is_pending());
            assert!(applied_finalizations.lock().is_empty());

            // Cancelling the proposal runs the deferred messages in order. Reconstructing the
            // second finalized block holds the actor between the two subscriptions.
            drop(proposal);
            apply_started
                .await
                .expect("second finalization should start");
            assert_eq!(applied_finalizations.lock().as_slice(), [Height::new(1)]);
            assert!(poll!(&mut first_databases).is_ready());
            assert!(poll!(&mut second_databases).is_pending());
            apply_release
                .send(())
                .expect("second finalization should remain active");
            drop(second_databases.await);
            assert_eq!(
                applied_finalizations.lock().as_slice(),
                [Height::new(1), Height::new(2)]
            );
            first_waiter
                .await
                .expect("first finalization should be acknowledged");
            second_waiter
                .await
                .expect("second finalization should be acknowledged");
            actor.abort();
            drop(marshal.guards);
        });
    }

    /// A finalization queued behind a proposal fences verifications that start after it. Work on
    /// the finalized branch continues, work on a competing branch is rejected, and finalization
    /// joins and reuses the winner's execution.
    #[test]
    fn deferred_finalization_fences_later_verifications() {
        // The runner budget is only a hang guard. The proposal stays active until processing starts
        // for the winner and the losing parent.
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let losing = TestBlock::child(&genesis, 2);
            let child = TestBlock::child(&winner, 3);
            let losing_child = TestBlock::child(&losing, 4);
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"deferred-fence", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture_with_finalized_block(
                context.child("marshal"),
                "deferred-fence",
                scheme,
                &genesis,
                NZUsize!(1),
                true,
            )
            .await;
            let (winner_gate, winner_started, winner_release) = application_gate();
            let (child_gate, child_started, child_release) = application_gate();
            let (losing_gate, losing_started, losing_release) = application_gate();
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([
                    winner_gate,
                    losing_gate,
                    child_gate,
                ]))),
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            // Hold a proposal and queue the winner's finalization behind it.
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&genesis, 5).context(),
                ),
                parent_branch([digested(genesis.clone())]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            proposal_started.await.expect("proposal should start");
            let (acknowledgement, mut waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner.clone()), acknowledgement));

            // Verifications queued after the finalization start during the proposal. The winner's
            // verification holds the winner's processing, the child's verification waits on it,
            // and the losing child's verification holds the processing of its parent.
            let mut winner_verifier = mailbox.clone();
            let mut verify_winner = Box::pin(verify_with(
                &mut winner_verifier,
                (context.child("verify_winner"), winner.context()),
                [digested(winner.clone()), digested(genesis)],
            ));
            assert!(poll!(&mut verify_winner).is_pending());
            winner_started
                .await
                .expect("winner verification should start");
            let mut child_verifier = mailbox.clone();
            let mut verify_child = Box::pin(verify_with(
                &mut child_verifier,
                (context.child("verify_child"), child.context()),
                [digested(child), digested(winner)],
            ));
            assert!(poll!(&mut verify_child).is_pending());
            let mut losing_verifier = mailbox.clone();
            let mut verify_losing = Box::pin(verify_with(
                &mut losing_verifier,
                (context.child("verify_losing"), losing_child.context()),
                [digested(losing_child), digested(losing)],
            ));
            assert!(poll!(&mut verify_losing).is_pending());
            losing_started
                .await
                .expect("losing parent must be processed");
            assert!(poll!(&mut verify_child).is_pending());
            assert!(poll!(&mut waiter).is_pending());

            // Once the build answers, the loop starts the queued finalization. The finalization
            // waits for the processing of both the winner and the losing parent.
            proposal_release
                .send(())
                .expect("proposal should remain active");
            assert!(proposal.await.is_none());
            assert!(poll!(&mut waiter).is_pending());
            assert!(!winner_release.is_closed());
            assert!(!losing_release.is_closed());
            winner_release.send(()).unwrap();
            losing_release.send(()).unwrap();
            waiter
                .await
                .expect("finalized winner should be acknowledged");
            assert!(!verify_losing.await, "competing branch must be rejected");
            assert!(verify_winner.await, "finalized block must be accepted");

            // The child continues from its parent's finalized state.
            child_started
                .await
                .expect("child verification must continue after the finalization");
            child_release
                .send(())
                .expect("compatible verification should remain active");
            assert!(verify_child.await);
            actor.abort();
            drop(marshal.guards);
        });
    }

    #[test]
    fn deferred_finalization_does_not_block_completed_verification() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (parent_gate, parent_started, parent_release) = application_gate();
            let (child_gate, child_started, child_release) = application_gate();
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([parent_gate, child_gate]))),
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "proposal-finalization", app).await;

            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let losing_parent = TestBlock::child(&genesis, 2);
            let losing_child = TestBlock::child(&losing_parent, 3);

            let mut parent_verifier = mailbox.clone();
            let mut verify_parent = Box::pin(verify_with(
                &mut parent_verifier,
                (context.child("verify_parent"), losing_parent.context()),
                [digested(losing_parent.clone()), digested(genesis.clone())],
            ));
            assert!(poll!(&mut verify_parent).is_pending());
            parent_started
                .await
                .expect("losing parent verification should start");
            parent_release
                .send(())
                .expect("losing parent verification should remain active");
            assert!(verify_parent.await);

            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&genesis, 4).context(),
                ),
                parent_branch([digested(genesis.clone())]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            proposal_started.await.expect("proposal should start");

            let mut child_verifier = mailbox.clone();
            let mut verify_child = Box::pin(verify_with(
                &mut child_verifier,
                (context.child("verify_child"), losing_child.context()),
                [digested(losing_child), digested(losing_parent)],
            ));
            assert!(poll!(&mut verify_child).is_pending());
            child_started
                .await
                .expect("losing child verification should start");

            let (acknowledgement, mut waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));

            // The build queues the finalization. A verification of the applied genesis sent after
            // the report answers once the loop has received both.
            assert!(
                verify_with(
                    &mut mailbox,
                    (context.child("verify_genesis"), genesis.context()),
                    [digested(genesis.clone()), digested(genesis)]
                )
                .await,
                "the applied genesis must verify during the build",
            );
            assert!(poll!(&mut waiter).is_pending());

            child_release
                .send(())
                .expect("losing child verification should remain active");
            assert!(
                verify_child.await,
                "completed branch-relative verification must remain valid",
            );

            proposal_release
                .send(())
                .expect("proposal should remain active");
            assert!(proposal.await.is_none());
            waiter
                .await
                .expect("conflicting finalized block should be acknowledged");
            actor.abort();
        });
    }

    #[test]
    fn finalization_keeps_compatible_verification_active() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (parent_gate, parent_started, parent_release) = application_gate();
            let (child_gate, child_started, child_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([parent_gate, child_gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "finalize-compatible", app).await;

            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&parent, 2);
            let mut parent_verifier = mailbox.clone();
            let parent_genesis = genesis.clone();
            let parent_context = parent.context();
            let mut verify_parent = Box::pin(verify_with(
                &mut parent_verifier,
                (context.child("verify_parent"), parent_context),
                [digested(parent.clone()), digested(parent_genesis)],
            ));
            assert!(poll!(&mut verify_parent).is_pending());
            parent_started
                .await
                .expect("parent verification should start");
            parent_release
                .send(())
                .expect("parent verification should remain active");
            assert!(verify_parent.await);

            let child_context = child.context();
            let mut child_verifier = mailbox.clone();
            let mut verify_child = Box::pin(verify_with(
                &mut child_verifier,
                (context.child("verify_child"), child_context),
                [digested(child), digested(parent.clone())],
            ));
            assert!(poll!(&mut verify_child).is_pending());
            child_started
                .await
                .expect("child verification should start");

            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent), acknowledgement));
            waiter.await.expect("finalized parent must be acknowledged");
            child_release
                .send(())
                .expect("compatible verification should remain active");
            assert!(verify_child.await);
            actor.abort();
        });
    }

    #[test]
    fn finalization_joins_incompatible_verification() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (fork_gate, fork_started, fork_release) = application_gate();
            let (child_gate, child_started, child_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([fork_gate, child_gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "finalize-incompatible", app).await;

            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let losing_parent = TestBlock::child(&genesis, 2);
            let losing_child = TestBlock::child(&losing_parent, 3);
            let mut fork_verifier = mailbox.clone();
            let fork_genesis = genesis.clone();
            let fork_context = losing_parent.context();
            let mut verify_fork = Box::pin(verify_with(
                &mut fork_verifier,
                (context.child("verify_fork"), fork_context),
                [digested(losing_parent.clone()), digested(fork_genesis)],
            ));
            assert!(poll!(&mut verify_fork).is_pending());
            fork_started.await.expect("fork verification should start");
            fork_release
                .send(())
                .expect("fork verification should remain active");
            assert!(verify_fork.await);

            let child_context = losing_child.context();
            let mut child_verifier = mailbox.clone();
            let mut verify_child = Box::pin(verify_with(
                &mut child_verifier,
                (context.child("verify_child"), child_context),
                [digested(losing_child), digested(losing_parent)],
            ));
            assert!(poll!(&mut verify_child).is_pending());
            child_started
                .await
                .expect("losing child verification should start");

            // A verification whose ancestry never yields a block reports when finalization pauses
            // its acquisition.
            let Parked {
                request: mut acquiring,
                parked,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());

            let (acknowledgement, mut waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));

            // Once finalization pauses the acquisition, it waits for the losing child's processing,
            // which keeps running.
            parked
                .await
                .expect("finalization must pause the acquisition");
            assert!(!child_release.is_closed());
            assert!(poll!(&mut waiter).is_pending());
            child_release.send(()).unwrap();
            waiter.await.expect("winning block should be acknowledged");
            assert!(
                !verify_child.await,
                "verification on a finalized-away fork must fail",
            );
            actor.abort();
        });
    }

    #[test]
    fn finalization_rejects_deep_incompatible_verification() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (parent_gate, parent_started, parent_release) = application_gate();
            let (child_gate, child_started, child_release) = application_gate();
            let (grandchild_gate, grandchild_started, grandchild_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([
                    parent_gate,
                    child_gate,
                    grandchild_gate,
                ]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_gated_application(&context, "finalize-deep-incompatible", app).await;

            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let losing_parent = TestBlock::child(&genesis, 2);
            let losing_child = TestBlock::child(&losing_parent, 3);
            let losing_grandchild = TestBlock::child(&losing_child, 4);

            let mut parent_verifier = mailbox.clone();
            let mut verify_parent = Box::pin(verify_with(
                &mut parent_verifier,
                (context.child("verify_parent"), losing_parent.context()),
                [digested(losing_parent.clone()), digested(genesis.clone())],
            ));
            assert!(poll!(&mut verify_parent).is_pending());
            parent_started
                .await
                .expect("losing parent verification should start");
            parent_release
                .send(())
                .expect("losing parent verification should remain active");
            assert!(verify_parent.await);

            let mut child_verifier = mailbox.clone();
            let mut verify_child = Box::pin(verify_with(
                &mut child_verifier,
                (context.child("verify_child"), losing_child.context()),
                [digested(losing_child.clone()), digested(losing_parent)],
            ));
            assert!(poll!(&mut verify_child).is_pending());
            child_started
                .await
                .expect("losing child verification should start");
            child_release
                .send(())
                .expect("losing child verification should remain active");
            assert!(verify_child.await);

            let mut grandchild_verifier = mailbox.clone();
            let mut verify_grandchild = Box::pin(verify_with(
                &mut grandchild_verifier,
                (
                    context.child("verify_grandchild"),
                    losing_grandchild.context(),
                ),
                [digested(losing_grandchild), digested(losing_child)],
            ));
            assert!(poll!(&mut verify_grandchild).is_pending());
            grandchild_started
                .await
                .expect("losing grandchild verification should start");

            // A verification whose ancestry never yields a block reports when finalization pauses
            // its acquisition.
            let Parked {
                request: mut acquiring,
                parked,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());

            let (acknowledgement, mut waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));

            // Once finalization pauses the acquisition, it waits for the losing grandchild's
            // processing. That processing keeps running.
            parked
                .await
                .expect("finalization must pause the acquisition");
            assert!(!grandchild_release.is_closed());
            assert!(poll!(&mut waiter).is_pending());
            grandchild_release.send(()).unwrap();
            waiter.await.expect("winning block should be acknowledged");

            let valid = verify_grandchild.await;
            actor.abort();
            assert!(
                !valid,
                "verification on a pruned deep fork must resolve false",
            );
        });
    }

    #[test]
    fn anchor_redelivery_keeps_retained_verification_progressing() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let finalized = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&finalized, 2);
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"skip-finalized", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "skip-finalized",
                scheme,
                None,
                NZUsize!(1),
                false,
            )
            .await;
            let (verify_gate, verify_started, verify_release) = application_gate();
            let process_calls = ProcessCalls::default();
            let capture_calls = Arc::new(AtomicUsize::new(0));
            let applied_finalizations: Arc<Mutex<Vec<Height>>> = Arc::default();
            let app = ReplayGatedApp {
                process_calls: process_calls.clone(),
                capture_calls: capture_calls.clone(),
                applied_finalizations: applied_finalizations.clone(),
                ..ReplayGatedApp::new(child.height(), [verify_gate])
            };
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(1, 1),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            let mut verifier = mailbox.clone();
            let mut verify_child = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify_child"), child.context()),
                [digested(child), digested(finalized.clone())],
            ));
            assert!(poll!(&mut verify_child).is_pending());
            verify_started
                .await
                .expect("child verification should start");

            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(finalized.clone()), acknowledgement));
            waiter
                .await
                .expect("redelivered anchor should be acknowledged");

            assert!(
                poll!(&mut verify_child).is_pending(),
                "anchor redelivery must not resolve a retained verification",
            );
            verify_release
                .send(())
                .expect("child verification should remain active");
            let valid = verify_child.await;
            actor.abort();
            drop(marshal.guards);
            assert!(valid);
            assert_eq!(process_calls.at(finalized.height()), 0);
            assert_eq!(capture_calls.load(Ordering::SeqCst), 0);
            assert!(applied_finalizations.lock().is_empty());
        });
    }

    #[test]
    fn fresh_boot_genesis_skips_hooks() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"fresh-boot-genesis", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "fresh-boot-genesis",
                scheme,
                None,
                NZUsize!(1),
                false,
            )
            .await;
            let process_calls = ProcessCalls::default();
            let capture_calls = Arc::new(AtomicUsize::new(0));
            let applied_finalizations: Arc<Mutex<Vec<Height>>> = Arc::default();
            let app = ReplayGatedApp {
                process_calls: process_calls.clone(),
                capture_calls: capture_calls.clone(),
                applied_finalizations: applied_finalizations.clone(),
                ..ReplayGatedApp::new(genesis.height(), [])
            };
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(1));
            let mut mailbox = Mailbox::new(sender);
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(genesis.clone()), acknowledgement));
            waiter.await.expect("genesis should be acknowledged");

            assert_eq!(process_calls.at(genesis.height()), 0);
            assert_eq!(capture_calls.load(Ordering::SeqCst), 0);
            assert!(applied_finalizations.lock().is_empty());
            actor.abort();
            drop(marshal.guards);
        });
    }

    #[test]
    fn deferred_verification_resumes_after_sync() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (gate, started, release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"deferred-verify", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "deferred-verify",
                scheme,
                None,
                NZUsize!(1),
                false,
            )
            .await;
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );

            // Defer a verification as the syncing actor does before its
            // database set is ready.
            let (sender, mut receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let deferred = context.child("deferred").spawn(move |task_context| {
                let consensus_context = block.context();
                async move {
                    verify_with(
                        &mut mailbox,
                        (task_context, consensus_context),
                        [digested(block), digested(genesis)],
                    )
                    .await
                }
            });
            let request = match receiver.recv().await {
                Some(Message::Verify(request)) => request,
                _ => panic!("deferred verification request must arrive"),
            };

            // Resume the deferred verification after state sync.
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: vec![request],
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            started.await.expect("deferred verification should resume");
            release
                .send(())
                .expect("deferred verification should remain active");
            assert!(
                deferred
                    .await
                    .expect("deferred verification should resolve")
            );
            actor.abort();
            drop(marshal.guards);
        });
    }

    /// Finalization reuses a parent's shared execution, then its waiting children continue.
    #[test]
    fn finalization_reuses_shared_parent_recovery() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let first_child = TestBlock::child(&parent, 2);
            let second_child = TestBlock::child(&parent, 3);
            let (gate, apply_started, apply_release) = application_gate();
            let (verify_gate, verify_started, verify_release) = application_gate();
            let (finalized_gate, finalized_started, finalized_release) = application_gate();
            let app = ReplayGatedApp {
                finalized_gate: Arc::new(Mutex::new(Some(finalized_gate))),
                ..ReplayGatedApp::new(parent.height(), [gate])
            }
            .with_gates(first_child.height(), [verify_gate]);
            let process_calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "finalize-replay", &genesis, app).await;

            // Both children's verifications share one execution of their missing parent, and the
            // gate holds it.
            let consensus_context = first_child.context();
            let mut first_verifier = mailbox.clone();
            let mut first = Box::pin(verify_with(
                &mut first_verifier,
                (context.child("first_verify"), consensus_context.clone()),
                [digested(first_child), digested(parent.clone())],
            ));
            let mut second_verifier = mailbox.clone();
            let mut second = Box::pin(verify_with(
                &mut second_verifier,
                (context.child("second_verify"), consensus_context),
                [digested(second_child), digested(parent.clone())],
            ));
            assert!(poll!(&mut first).is_pending());
            assert!(poll!(&mut second).is_pending());
            apply_started.await.expect("replay must start");

            // A verification whose ancestry never yields a block reports when finalization pauses
            // its acquisition.
            let Parked {
                request: mut acquiring,
                parked,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());

            // Once finalization pauses the acquisition, it waits for the shared parent execution to
            // finish and then reuses it.
            let (acknowledgement, mut waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent.clone()), acknowledgement));
            parked
                .await
                .expect("finalization must pause the acquisition");
            assert!(!apply_release.is_closed());
            assert!(poll!(&mut waiter).is_pending());
            apply_release.send(()).unwrap();
            finalized_started
                .await
                .expect("finalization hook must start");
            finalized_release
                .send(())
                .expect("finalization hook must remain active");
            waiter.await.expect("finalized parent must be acknowledged");

            // The waiting verifications process their blocks on the finalized state.
            verify_started
                .await
                .expect("waiting verification must process its block");
            verify_release
                .send(())
                .expect("waiting verification must remain active");
            assert!(first.await);
            assert!(second.await);
            assert_eq!(process_calls.at(parent.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    /// A descendant request advances across consecutive finalizations without repeating its
    /// completed ancestor execution.
    #[rstest::rstest]
    #[case::verify(Managed::Verify)]
    #[case::propose(Managed::Propose)]
    fn consecutive_finalizations_preserve_descendant_replay(#[case] request: Managed) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let second = TestBlock::child(&first, 2);
            let child = TestBlock::child(&second, 3);
            let mut signing = context.child("signing");
            let scheme = scheme_mocks::fixture(&mut signing, b"finalize-previous-replay", 1)
                .schemes[0]
                .clone();
            let marshal = fixtures::marshal_fixture_with_finalized_block(
                context.child("marshal"),
                "finalize-previous-replay",
                scheme,
                &first,
                NZUsize!(1),
                true,
            )
            .await;

            // A build on `child` needs its parent available through marshal.
            assert!(
                marshal
                    .mailbox
                    .verified(second.context().round, digested(second.clone()))
                    .await
            );

            let (replay_gate, replay_started, replay_release) = application_gate();
            let app = ReplayGatedApp::new(first.height(), [replay_gate]);
            let (gates, process_calls) = (app.gates.clone(), app.process_calls.clone());
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            // A verification of the child or a build on it recovers the child's ancestors.
            let mut descendant = send_managed(
                &context,
                &mailbox,
                request,
                vec![
                    digested(child.clone()),
                    digested(second.clone()),
                    digested(first.clone()),
                ],
            );
            assert!(poll!(&mut descendant).is_pending());
            replay_started
                .await
                .expect("the first block's replay must start");

            // An independent verification of the first block joins its replay, so it is still
            // pending once the loop has answered a later database subscription.
            let mut first_verifier = mailbox.clone();
            let mut verify_first = Box::pin(verify_with(
                &mut first_verifier,
                (context.child("verify_first"), first.context()),
                [digested(first.clone()), digested(genesis)],
            ));
            assert!(poll!(&mut verify_first).is_pending());
            drop(mailbox.subscribe_databases().await);
            assert!(poll!(&mut verify_first).is_pending());

            // The descendant's own processing is held once its ancestors are recovered.
            let (gate, verify_started, verify_release) = application_gate();
            gates
                .lock()
                .entry(child.height())
                .or_default()
                .push_back(gate);

            // A verification whose ancestry never yields a block reports when finalization pauses
            // its acquisition.
            let Parked {
                request: mut acquiring,
                parked,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());

            // Once the first finalization pauses the acquisition, it waits for the shared execution
            // to finish and reuses it, then the descendant advances.
            let (acknowledgement, mut first_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(first.clone()), acknowledgement));
            parked
                .await
                .expect("finalization must pause the acquisition");
            assert!(!replay_release.is_closed());
            assert!(poll!(&mut first_waiter).is_pending());
            replay_release.send(()).unwrap();
            first_waiter
                .await
                .expect("first finalized block must be acknowledged");
            assert!(verify_first.await);
            verify_started
                .await
                .expect("descendant processing must start");
            assert!(poll!(&mut descendant).is_pending());

            // The second finalization keeps the descendant's processing running, and the request
            // then completes.
            let (acknowledgement, second_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(second.clone()), acknowledgement));
            second_waiter
                .await
                .expect("second finalized block must be acknowledged");
            verify_release
                .send(())
                .expect("descendant processing must remain active");
            let valid = descendant.await;
            actor.abort();
            drop(marshal.guards);
            assert!(
                valid,
                "descendant replay must remain valid across consecutive finalizations",
            );
            assert_eq!(process_calls.at(first.height()), 1);
            assert_eq!(process_calls.at(second.height()), 1);
        });
    }

    /// Pruning waits for a request's replay of the parent before pruning the databases, and the
    /// request then continues without replaying the parent.
    #[rstest::rstest]
    #[case::verify(Managed::Verify)]
    #[case::propose(Managed::Propose)]
    fn pruning_joins_execution_before_database_prune(#[case] request: Managed) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let block2 = TestBlock::child(&block1, 2);
            let parent = TestBlock::child(&block2, 3);
            let child = TestBlock::child(&parent, 4);
            let mut signing = context.child("signing");
            let scheme = scheme_mocks::fixture(&mut signing, b"prune-replay", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture_with_finalized_block(
                context.child("marshal"),
                "prune-replay",
                scheme,
                &block2,
                NZUsize!(1),
                true,
            )
            .await;

            // The first gate holds the parent's replay, and the second holds the request's next
            // step: the child's processing or the build.
            let (first_gate, first_started, first_release) = application_gate();
            let (second_gate, mut second_started, second_release) = application_gate();
            let mut app = ReplayGatedApp::new(parent.height(), [first_gate]);
            match request {
                Managed::Verify => app = app.with_gates(child.height(), [second_gate]),
                Managed::Prepare | Managed::Propose => {
                    *app.proposal_gate.lock() = Some(second_gate);
                }
            }
            let process_calls = app.process_calls.clone();
            let control = FlushControl::default();
            let (mut prune_started, prune_release) = control.gate_prune();
            let databases = Shared::new("prune-replay", TestDb::gated(control.clone()));
            let pruning = Pruning::new(
                PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                },
                1,
                0,
            );
            let processor = Processor::new(
                app,
                databases,
                anchor(0, 0),
                StatefulMetrics::new(&context),
                Some(pruning),
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox.clone(),
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block1), acknowledgement));
            let target_flush = control.next_flush().await;

            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block2.clone()), acknowledgement));

            // A verification of the child or a build on the parent replays the parent.
            let blocks = match request {
                Managed::Verify => vec![
                    digested(child),
                    digested(parent.clone()),
                    digested(block2.clone()),
                ],
                Managed::Prepare | Managed::Propose => {
                    vec![digested(parent.clone()), digested(block2.clone())]
                }
            };
            let mut replay = send_managed(&context, &mailbox, request, blocks);
            assert!(poll!(&mut replay).is_pending());

            first_started
                .await
                .expect("replay must start before pruning");
            assert!(control.pruned.lock().is_empty());
            target_flush
                .send(Ok(()))
                .expect("target flush should be pending");
            waiter1.await.expect("target block should be acknowledged");

            // Once the target block is acknowledged, the prune waits for the parent's replay to
            // finish, and the request starts no new step until the prune completes.
            assert!(poll!(&mut prune_started).is_pending());
            assert!(!first_release.is_closed());
            first_release.send(()).unwrap();
            prune_started.await.expect("prune should start");
            assert_eq!(
                control.flushes.lock().len(),
                0,
                "the dirty successor must not overlap the conservative database prune",
            );
            assert!(poll!(&mut second_started).is_pending());
            prune_release.send(()).expect("prune should remain active");
            control.pruned_at_least(1).await;
            let successor_flush = control.next_flush().await;
            assert!(
                control.flushes.lock().is_empty(),
                "only the dirty successor must start after the conservative prune",
            );

            second_started
                .await
                .expect("request must advance after pruning");
            second_release
                .send(())
                .expect("continued request must remain active");
            assert!(replay.await);
            assert_eq!(control.pruned.lock().clone(), vec![1]);
            assert_eq!(process_calls.at(parent.height()), 1);

            successor_flush
                .send(Ok(()))
                .expect("newer flush should be pending");
            waiter2.await.expect("newer block should be acknowledged");
            actor.abort();
            marshal.abort().await;
        });
    }

    #[test]
    fn prune_preserves_completed_verdict_before_later_finalization() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let block2 = TestBlock::child(&block1, 2);
            let losing = TestBlock::child(&block2, 3);
            let winner = TestBlock::child(&block2, 4);
            let mut signing = context.child("signing");
            let scheme = scheme_mocks::fixture(&mut signing, b"prune-retry", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "prune-retry",
                scheme,
                None,
                NZUsize!(1),
                false,
            )
            .await;
            let (verify_gate, verify_started, verify_release) = application_gate();
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let observed_contexts: Arc<Mutex<Vec<Name>>> = Arc::default();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([verify_gate]))),
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                process_valid: true,
                observed_contexts: observed_contexts.clone(),
            };
            let control = FlushControl::default();
            let (mut prune_started, prune_release) = control.gate_prune();
            let databases = Shared::new("prune-retry", TestDb::gated(control.clone()));
            let pruning = Pruning::new(
                PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                },
                1,
                0,
            );
            let processor = Processor::new(
                app,
                databases,
                anchor(0, 0),
                StatefulMetrics::new(&context),
                Some(pruning),
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(1));
            let mut mailbox = Mailbox::new(sender);
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block1), acknowledgement));
            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block2.clone()), acknowledgement));
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify"), losing.context()),
                [digested(losing), digested(block2)],
            ));
            assert!(poll!(&mut verify).is_pending());
            verify_started
                .await
                .expect("verification should start before pruning");

            control.applied_at_least(2).await;
            assert_eq!(control.flushes.lock().len(), 1);
            control
                .flushes
                .lock()
                .remove(0)
                .send(Ok(()))
                .expect("target flush should remain pending");
            waiter1.await.expect("target block should be acknowledged");

            // Once the target block is acknowledged, the prune waits for the verification's running
            // processing to finish.
            assert!(poll!(&mut prune_started).is_pending());
            assert!(!verify_release.is_closed());
            verify_release.send(()).unwrap();
            prune_started.await.expect("prune should start");

            let (acknowledgement, winner_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner.clone()), acknowledgement));
            let proposal_context = TestBlock::child(&winner, 5).context();
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (context.child("propose"), proposal_context),
                parent_branch([digested(winner)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            prune_release.send(()).expect("prune should remain active");
            proposal_started
                .await
                .expect("proposal queued behind finalization should start");

            let subscriber = mailbox.clone();
            let mut databases = Box::pin(subscriber.subscribe_databases());
            assert!(poll!(&mut databases).is_pending());

            assert!(
                verify.await,
                "later finalization must not invalidate a completed verdict",
            );
            assert!(poll!(&mut databases).is_pending());
            assert_eq!(observed_contexts.lock().len(), 1);
            assert_eq!(control.pruned.lock().as_slice(), [1]);

            proposal_release
                .send(())
                .expect("proposal should remain active");
            assert!(proposal.await.is_none());
            drop(databases.await);

            control
                .next_flush()
                .await
                .send(Ok(()))
                .expect("block 2 barrier should remain pending");
            waiter2.await.expect("block 2 should be acknowledged");

            control
                .next_flush()
                .await
                .send(Ok(()))
                .expect("winner barrier should remain pending");
            winner_waiter.await.expect("winner should be acknowledged");
            actor.abort();
            drop(marshal.guards);
        });
    }

    /// Pruning waits for the flush that covers its target without waiting for newer state.
    #[test]
    fn prune_starts_after_target_barrier() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Marshal only receives prune requests here. Its actor never runs.
            let (verify_gate, verify_started, verify_release) = application_gate();
            let (mut mailbox, control, _marshal, _actor) = spawn_processing_with_gates(
                &context,
                "gated-prune",
                Some(PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                }),
                VecDeque::from([verify_gate]),
            )
            .await;

            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let block2 = TestBlock::child(&block1, 2);
            let block3 = TestBlock::child(&block2, 3);

            // Apply blocks 1 and 2 without releasing any flush: the loop must
            // stay live (both blocks applied) while no acknowledgement fires.
            let (acknowledgement, mut waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block1), acknowledgement));
            let (acknowledgement, mut waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block2.clone()), acknowledgement));

            // Queue a verification before pruning starts, then hold it in the
            // application until the prune is waiting on durability.
            let consensus_context = block3.context();
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify"), consensus_context),
                [digested(block3), digested(block2)],
            ));
            assert!(poll!(&mut verify).is_pending());
            verify_started
                .await
                .expect("verification should start before pruning");

            // Block 2 filled the retention window, but once both blocks are applied, pruning stays
            // blocked behind the target at block 1.
            control.applied_at_least(2).await;
            assert_eq!(control.flushes.lock().len(), 1);
            assert!(control.pruned.lock().is_empty());
            assert!(
                poll!(&mut waiter1).is_pending() && poll!(&mut waiter2).is_pending(),
                "acknowledgements must wait for pending flushes",
            );
            verify_release
                .send(())
                .expect("verification should remain active");
            assert!(
                verify.await,
                "pending prune must not block active verification",
            );
            assert!(control.pruned.lock().is_empty());

            // Releasing block 1 makes the prune target durable. Stateful prunes before starting the
            // tracked successor for replayable block 2.
            let release = control.flushes.lock().remove(0);
            let _ = release.send(Ok(()));
            waiter1.await.expect("block 1 acknowledgement");
            control.pruned_at_least(1).await;
            assert_eq!(control.pruned.lock().clone(), vec![1]);
            assert!(
                poll!(&mut waiter2).is_pending(),
                "block 2 must stay unacknowledged while its flush is pending",
            );

            // Releasing block 2's flush releases its acknowledgement.
            let _ = control.next_flush().await.send(Ok(()));
            waiter2.await.expect("block 2 acknowledgement");
        });
    }

    #[test]
    fn finalized_handoff_survives_pending_barrier() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let block2 = TestBlock::child(&block1, 2);
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"handoff-barrier-order", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "handoff-barrier-order",
                scheme,
                None,
                NZUsize!(2),
                false,
            )
            .await;
            let (finalized_gate, finalized_started, finalized_release) = application_gate();
            let capture_calls = Arc::new(AtomicUsize::new(0));
            let applied_finalizations: Arc<Mutex<Vec<Height>>> = Arc::default();
            let app = ReplayGatedApp {
                finalized_gate: Arc::new(Mutex::new(Some(finalized_gate))),
                capture_calls: capture_calls.clone(),
                applied_finalizations: applied_finalizations.clone(),
                ..ReplayGatedApp::new(block1.height(), [])
            };
            let control = FlushControl::default();
            let processor = Processor::new(
                app,
                Shared::new("test", TestDb::gated(control.clone())),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(2));
            let mut mailbox = Mailbox::new(sender);
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            let (acknowledgement, mut waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block1), acknowledgement));
            finalized_started
                .await
                .expect("finalized handoff should start");
            assert_eq!(control.applied.load(Ordering::Relaxed), 1);
            assert_eq!(capture_calls.load(Ordering::SeqCst), 1);
            assert_eq!(applied_finalizations.lock().as_slice(), &[Height::new(1)]);
            assert_eq!(control.flushes.lock().len(), 1);
            assert!(poll!(&mut waiter1).is_pending());

            finalized_release
                .send(())
                .expect("finalized handoff should remain active");

            let (acknowledgement, mut waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block2), acknowledgement));
            control.applied_at_least(2).await;
            assert_eq!(capture_calls.load(Ordering::SeqCst), 2);
            assert_eq!(
                applied_finalizations.lock().as_slice(),
                &[Height::new(1), Height::new(2)],
            );
            assert_eq!(control.flushes.lock().len(), 1);
            assert!(poll!(&mut waiter1).is_pending());
            assert!(poll!(&mut waiter2).is_pending());

            control
                .flushes
                .lock()
                .remove(0)
                .send(Ok(()))
                .expect("first barrier should remain pending");
            waiter1.await.expect("block 1 should be acknowledged");
            assert!(poll!(&mut waiter2).is_pending());

            control
                .next_flush()
                .await
                .send(Ok(()))
                .expect("successor barrier should remain pending");
            waiter2.await.expect("block 2 should be acknowledged");

            actor.abort();
            drop(marshal.guards);
        });
    }

    /// A redelivered receipt for an applied height waits for the flush that covers it.
    #[rstest::rstest]
    #[case::success(true)]
    #[case::failure(false)]
    fn duplicate_reports_wait_for_durability(#[case] succeeds: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _marshal, actor) =
                spawn_processing(&context, "duplicate-durability", None).await;

            // Apply block 1 with its flush held, then report it again.
            let first = TestBlock::child(&TestBlock::new(0, 0), 1);
            let (ack, _waiter) = Exact::handle();
            mailbox.report(Update::Block(digested(first.clone()), ack));
            drop(mailbox.subscribe_databases().await);
            let (ack, mut duplicate) = Exact::handle();
            mailbox.report(Update::Block(digested(first.clone()), ack));

            // The subscription is a FIFO fence after both reports have been handled.
            drop(mailbox.subscribe_databases().await);
            assert_eq!(control.applied.load(Ordering::Relaxed), 1);
            assert!(poll!(&mut duplicate).is_pending());
            assert_eq!(control.flushes.lock().len(), 1);

            let release = control.flushes.lock().remove(0);
            if !succeeds {
                // A failed flush stops processing and cancels the duplicate receipt.
                drop(release);
                actor.await.expect("failed durability stops processing");
                assert!(duplicate.await.is_err());
                return;
            }

            // A successful flush releases the duplicate without applying block 1 again.
            release.send(Ok(())).unwrap();
            duplicate.await.unwrap();
            assert!(control.flushes.lock().is_empty());
            assert_eq!(control.applied.load(Ordering::Relaxed), 1);
            actor.abort();
            let _ = actor.await;
        });
    }

    /// A live floor redelivers an applied suffix. Fresh receipts wait for the flushes that cover
    /// their heights, and verification of the tip's child continues undisturbed.
    #[rstest::rstest]
    #[case::unprocessed_genesis(1, false)]
    #[case::same_start(1, true)]
    #[case::forward_start(2, true)]
    fn live_floor_fences_suffix_ack(#[case] floor_height: u64, #[case] genesis_processed: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let mut signing = context.child("signing");
            let fixture =
                scheme_mocks::fixture(&mut signing, b"_COMMONWARE_GLUE_PROCESSING_LIVE_FLOOR", 1);

            // Build the chain through F+2 and the finalization that installs F.
            let mut blocks = vec![TestBlock::new(0, 0)];
            for view in 1..=floor_height + 2 {
                blocks.push(TestBlock::child(
                    blocks.last().unwrap(),
                    view.try_into().unwrap(),
                ));
            }
            let floor_finalization = fixtures::finalization(
                &fixture,
                floor_height,
                blocks[floor_height as usize].digest(),
            );

            // These are the receipts the observer still holds when the floor is installed.
            let heights: Vec<_> = blocks[usize::from(genesis_processed)..]
                .iter()
                .map(|block| block.height())
                .collect();
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mailbox = Mailbox::<_, GatedApp>::new(sender);

            // The fanout observer keeps Marshal behind the durable application anchor.
            let observer = fixtures::FixtureReporter::new(false);
            let marshal = fixtures::marshal_fixture_with_reporter(
                context.child("marshal"),
                "floor-redelivery",
                fixture.schemes[0].clone(),
                heights.len().try_into().unwrap(),
                Reporters::from((mailbox.clone(), observer.clone())),
            )
            .await;

            // Gate every database flush and the first verification.
            let control = FlushControl::default();
            let (verify_gate, verify_started, verify_release) = application_gate();
            let observed_contexts = Arc::default();
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox.clone(),
                processor: Processor::new(
                    GatedApp {
                        process_gates: Arc::new(Mutex::new(VecDeque::from([verify_gate]))),
                        proposal_gate: Arc::default(),
                        process_valid: true,
                        observed_contexts: Arc::clone(&observed_contexts),
                    },
                    Shared::new("test", TestDb::gated(control.clone())),
                    anchor(0, 0),
                    StatefulMetrics::new(&context),
                    None,
                    Sequential,
                ),
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());

            // Marshal reports genesis on startup. Cases with a processed genesis acknowledge it.
            assert_eq!(marshal.mailbox.get_processed().await, None);
            drop(mailbox.subscribe_databases().await);
            assert_eq!(observer.pending_ack_heights(), [Height::zero()]);
            if genesis_processed {
                assert_eq!(observer.acknowledge_next(), Some(Height::zero()));
                assert_eq!(
                    marshal.mailbox.get_processed().await,
                    Some(Processed::Block(Height::zero()))
                );
            }

            // Finalize blocks 1 through F+2. Flushes through F are released, so F+1 and F+2
            // are applied but not durable.
            let mut ingress = marshal.mailbox.clone();
            for block in &blocks[1..] {
                assert!(
                    ingress
                        .verified(block.context().round, digested(block.clone()))
                        .await
                );
                let finalization = if block.height().get() == floor_height {
                    floor_finalization.clone()
                } else {
                    fixtures::finalization(&fixture, block.height().get(), block.digest())
                };
                ingress.report(Activity::Finalization(finalization));
                let _ = marshal.mailbox.get_processed().await;
                drop(mailbox.subscribe_databases().await);
                assert_eq!(control.flushes.lock().len(), 1);
                if block.height().get() <= floor_height {
                    control.flushes.lock().remove(0).send(Ok(())).unwrap();
                    drop(mailbox.subscribe_databases().await);
                }
            }

            // The observer holds every receipt, so marshal has not advanced.
            assert_eq!(observer.pending_ack_heights(), heights);
            assert_eq!(
                marshal.mailbox.get_processed().await,
                genesis_processed.then_some(Processed::Block(Height::zero()))
            );

            assert_eq!(
                control.applied.load(Ordering::Relaxed),
                floor_height as usize + 2
            );
            assert_eq!(control.flushes.lock().len(), 1);

            // A child of the applied tip remains valid while older heights are redelivered.
            let tip = blocks.last().unwrap();
            let child = TestBlock::child(tip, (floor_height + 3).try_into().unwrap());
            let mut verifier = mailbox.clone();
            let mut verify_child = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify_child"), child.context()),
                [digested(child), digested(tip.clone())],
            ));
            assert!(poll!(&mut verify_child).is_pending());
            verify_started
                .await
                .expect("child verification should start");

            // Installing F records F-1 as processed and redelivers F through F+2 with fresh
            // receipts. Nothing is applied again and no flush is added.
            marshal.mailbox.set_floor(floor_finalization);
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(floor_height - 1)))
            );
            drop(mailbox.subscribe_databases().await);
            let mut expected = heights.clone();
            expected.extend((floor_height..=floor_height + 2).map(Height::new));
            assert_eq!(observer.pending_ack_heights(), expected);
            assert_eq!(
                control.applied.load(Ordering::Relaxed),
                floor_height as usize + 2
            );
            assert_eq!(control.flushes.lock().len(), 1);

            // The verification survives the redelivery and is not restarted.
            assert!(poll!(&mut verify_child).is_pending());
            verify_release
                .send(())
                .expect("redelivery must retain the active verification");
            assert!(verify_child.await);
            assert_eq!(observed_contexts.lock().len(), 1);

            // Release the observer's copies of the receipts from before the floor.
            for height in heights {
                assert_eq!(observer.acknowledge_next(), Some(height));
            }

            // Retired receipts cannot advance the active processed prefix.
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(floor_height - 1)))
            );

            // Release the observer's copies of the fresh receipts. Stateful still holds F+1 and
            // F+2.
            for height in floor_height..=floor_height + 2 {
                assert_eq!(observer.acknowledge_next(), Some(Height::new(height)));
            }

            // The floor block is durable. Its two successors await separate flushes.
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(floor_height)))
            );

            // Releasing F+1's flush acknowledges it and starts the flush for F+2.
            control.flushes.lock().remove(0).send(Ok(())).unwrap();
            drop(mailbox.subscribe_databases().await);
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(floor_height + 1))),
            );
            assert_eq!(control.flushes.lock().len(), 1);

            // Releasing F+2's flush acknowledges it without applying any block again.
            control.flushes.lock().remove(0).send(Ok(())).unwrap();
            drop(mailbox.subscribe_databases().await);
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(floor_height + 2))),
            );
            assert_eq!(
                control.applied.load(Ordering::Relaxed),
                floor_height as usize + 2
            );
            assert!(control.flushes.lock().is_empty());
            actor.abort();
            let _ = actor.await;
            marshal.abort().await;
        });
    }

    /// A live floor above the successor of the applied tip makes marshal deliver a block that
    /// skips an unapplied height. Processing panics instead of applying it.
    #[test]
    #[should_panic(expected = "finalized block skips unapplied heights")]
    fn live_floor_skip_panics() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let mut signing = context.child("signing");
            let fixture =
                scheme_mocks::fixture(&mut signing, b"_COMMONWARE_GLUE_PROCESSING_SKIP", 1);

            // Build the chain through the floor block, two heights above genesis.
            let genesis = TestBlock::new(0, 0);
            let floor = TestBlock::child(&TestBlock::child(&genesis, 1), 2);

            // Marshal delivers finalized blocks to processing anchored at genesis.
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mailbox = Mailbox::<_, GatedApp>::new(sender);
            let marshal = fixtures::marshal_fixture_with_reporter(
                context.child("marshal"),
                "live-floor-skip",
                fixture.schemes[0].clone(),
                NZUsize!(1),
                mailbox.clone(),
            )
            .await;
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox.clone(),
                processor: Processor::new(
                    GatedApp {
                        process_gates: Arc::default(),
                        proposal_gate: Arc::default(),
                        process_valid: true,
                        observed_contexts: Arc::default(),
                    },
                    test_databases(),
                    anchor(0, 0),
                    StatefulMetrics::new(&context),
                    None,
                    Sequential,
                ),
                deferred_verifications: Vec::new(),
            };
            let _actor = context.child("loop").spawn(move |_| processing.run());

            // Genesis is the applied tip, so its startup delivery is acknowledged.
            while marshal.mailbox.get_processed().await != Some(Processed::Block(Height::zero())) {}

            // Installing the floor records the never-stored height 1 as processed, then delivers
            // the floor block.
            assert!(
                marshal
                    .mailbox
                    .verified(floor.context().round, digested(floor.clone()))
                    .await
            );
            marshal
                .mailbox
                .set_floor(fixtures::finalization(&fixture, 2, floor.digest()));
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(1)))
            );

            // Processing handles the floor block before this request and panics.
            drop(mailbox.subscribe_databases().await);
        });
    }

    #[test]
    fn stable_leader_finalizations_coalesce_while_barrier_pending() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _marshal, _actor) =
                spawn_processing(&context, "gated-coalesced-barrier", None).await;

            const BLOCKS: u64 = 3;

            let (acknowledgement, mut waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            let release1 = control.next_flush().await;

            let mut waiters = Vec::with_capacity(BLOCKS as usize - 1);
            let mut parent = TestBlock::new(1, 1);
            for height in 2..=BLOCKS {
                let block = TestBlock::child(&parent, height as u8);
                let (acknowledgement, waiter) = Exact::handle();
                let _ = mailbox.report(Update::Block(digested(block.clone()), acknowledgement));
                waiters.push(waiter);
                parent = block;
            }
            control.applied_at_least(BLOCKS as usize).await;

            assert!(
                control.flushes.lock().is_empty(),
                "a pending barrier must coalesce later finalized state instead of starting a second barrier",
            );
            assert!(poll!(&mut waiter1).is_pending());
            for waiter in &mut waiters {
                assert!(poll!(waiter).is_pending());
            }

            release1
                .send(Ok(()))
                .expect("first barrier should remain pending");
            waiter1.await.expect("first block acknowledgement");
            for waiter in &mut waiters {
                assert!(poll!(waiter).is_pending());
            }

            let release2 = control.next_flush().await;
            assert!(
                control.flushes.lock().is_empty(),
                "one successor barrier must cover every coalesced block",
            );
            release2
                .send(Ok(()))
                .expect("successor barrier should remain pending");
            for acknowledgement in futures::future::join_all(waiters).await {
                acknowledgement.expect("stable-leader block acknowledgement");
            }
            assert!(control.flushes.lock().is_empty());
        });
    }

    #[test]
    fn successor_barrier_drives_verification_holding_database_read() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (verify_gate, verify_started, verify_release) = application_gate();
            let (mut mailbox, control, _marshal, _actor) = spawn_read_gated_processing(
                &context,
                "successor-barrier-read-owner",
                verify_gate,
                None,
            )
            .await;

            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let block2 = TestBlock::child(&block1, 2);
            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block1.clone()), acknowledgement));
            let release1 = control.next_flush().await;

            let (acknowledgement, mut waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block2.clone()), acknowledgement));
            control.applied_at_least(2).await;

            let block3 = TestBlock::child(&block2, 3);
            let consensus_context = block3.context();
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify"), consensus_context),
                [digested(block3), digested(block2)],
            ));
            assert!(poll!(&mut verify).is_pending());
            verify_started
                .await
                .expect("verification should acquire the database read");

            release1
                .send(Ok(()))
                .expect("first barrier should remain pending");
            waiter1.await.expect("first block acknowledgement");
            assert!(poll!(&mut waiter2).is_pending());

            // The successor barrier waits for the read lock while it keeps polling the verification
            // that holds it, so the verification can finish and the barrier can then flush.
            verify_release
                .send(())
                .expect("verification should remain active");
            assert!(verify.await, "the read-holding verification must pass");

            control
                .next_flush()
                .await
                .send(Ok(()))
                .expect("successor barrier should remain pending");
            waiter2.await.expect("second block acknowledgement");
        });
    }

    /// A prune waits for a running candidate execution and lets it finish. Shutdown stops
    /// processing without waiting and drops the execution.
    #[rstest::rstest]
    #[case::shutdown(true)]
    #[case::ordinary_maintenance(false)]
    fn prune_join_preserves_execution_until_shutdown(#[case] shutdown: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (gate, started, release) = application_gate();
            let (mut mailbox, control, _marshal, actor) = spawn_processing_with_gates(
                &context,
                "prune-join-shutdown",
                Some(PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                }),
                VecDeque::from([gate]),
            )
            .await;
            let mut actor = Box::pin(actor);
            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let block2 = TestBlock::child(&block1, 2);
            let candidate = TestBlock::child(&block2, 3);

            // Marshal permits one pending acknowledgement, so block 1 must be durable first.
            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block1), acknowledgement));
            control.next_flush().await.send(Ok(())).unwrap();
            waiter1.await.expect("block 1 must be durable");

            // Finalizing block 2 schedules a prune while a verification of a candidate on block 2
            // executes under the gate.
            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block2.clone()), acknowledgement));
            let mut verifier = mailbox.clone();
            let mut verification = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify"), candidate.context()),
                [digested(candidate), digested(block2)],
            ));
            assert!(poll!(&mut verification).is_pending());
            started.await.expect("candidate execution must start");

            // When block 2's barrier completes, the prune waits for the running execution. The
            // actor keeps running after acknowledging block 2 until it blocks in that wait, so the
            // checks below observe the wait.
            assert_eq!(control.flushes.lock().len(), 1);
            control.flushes.lock().remove(0).send(Ok(())).unwrap();
            waiter2
                .await
                .expect("block 2 must be durable before joining execution");
            assert!(control.flushes.lock().is_empty());
            assert!(control.pruned.lock().is_empty());
            assert!(!release.is_closed());
            assert!(poll!(&mut verification).is_pending());
            assert!(count_running_tasks(&context, "loop") > 0);

            // Shutdown stops processing without waiting for the execution. Ordinary pruning keeps
            // waiting until the execution is released, then lets it finish and prunes.
            if shutdown {
                let result = context
                    .child("stopper")
                    .stop(0, Some(Duration::from_millis(100)))
                    .await;
                assert!(
                    result.is_ok(),
                    "shutdown must preempt the prune join: {result:?}"
                );
                match poll!(&mut actor) {
                    Poll::Ready(result) => result.expect("processing must stop cleanly"),
                    Poll::Pending => panic!("processing must stop while the execution is held"),
                }
                assert!(
                    release.is_closed(),
                    "shutdown must drop candidate execution"
                );
                assert!(control.pruned.lock().is_empty());
                drop(verification);
            } else {
                release
                    .send(())
                    .expect("ordinary pruning must preserve execution");
                assert!(verification.await);
                assert_eq!(control.pruned.lock().as_slice(), [1]);
                drop(verifier);
                drop(mailbox);
                actor
                    .await
                    .expect("processing must finish after ingress closes");
            }
            assert_eq!(count_running_tasks(&context, "loop"), 0);
        });
    }

    /// Finalizing a block waits for a running sibling execution and then rejects it. Shutdown stops
    /// processing without waiting, drops the execution, and cancels the finalized block's
    /// acknowledgement.
    #[rstest::rstest]
    #[case::shutdown(true)]
    #[case::ordinary_maintenance(false)]
    fn finalization_join_preserves_execution_until_shutdown(#[case] shutdown: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let candidate = TestBlock::child(&genesis, 2).with_view(2);
            let app = ReplayGatedApp::new(winner.height(), []);
            let observations = app.clone();
            let control = FlushControl::default();
            let mut signing = context.child("signing");
            let scheme = scheme_mocks::fixture(&mut signing, b"finalize-join-shutdown", 1).schemes
                [0]
            .clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "finalize-join-shutdown",
                scheme,
                None,
                NZUsize!(1),
                false,
            )
            .await;
            let processor = Processor::new(
                app,
                Shared::new("finalize-join-shutdown", TestDb::gated(control.clone())),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Sequential,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let mut processing = Box::pin(
                Processing {
                    context: ContextCell::new(context.child("processing")),
                    mailbox: receiver,
                    provider: (),
                    marshal: marshal.mailbox,
                    processor,
                    deferred_verifications: Vec::new(),
                }
                .run(),
            );
            let _marshal = marshal.guards;

            // Cache the winner through its own verification.
            let mut verifier = mailbox.clone();
            {
                let verified = verify_with(
                    &mut verifier,
                    (context.child("verify_winner"), winner.context()),
                    [digested(winner.clone()), digested(genesis.clone())],
                );
                select! {
                    valid = verified => assert!(valid),
                    _ = &mut processing => panic!("processing must run until the winner is cached"),
                }
            }

            // A losing sibling's verification holds its execution under the gate.
            let (gate, started, release) = application_gate();
            observations
                .gates
                .lock()
                .entry(candidate.height())
                .or_default()
                .push_back(gate);
            let mut verification = Box::pin(verify_with(
                &mut verifier,
                (context.child("verify_candidate"), candidate.context()),
                [digested(candidate), digested(genesis)],
            ));
            assert!(poll!(&mut verification).is_pending());
            select! {
                result = started => result.expect("candidate execution must start"),
                _ = &mut processing => panic!("processing must run until the candidate executes"),
            }

            // The winner finalizes while its sibling is still executing. Finalization waits for
            // that execution before applying anything.
            let (acknowledgement, mut receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner.clone()), acknowledgement));
            assert!(poll!(&mut processing).is_pending());
            assert!(poll!(&mut receipt).is_pending());
            assert_eq!(observations.process_calls.at(winner.height()), 2);
            assert_eq!(observations.capture_calls.load(Ordering::SeqCst), 0);
            assert_eq!(control.applied.load(Ordering::Relaxed), 0);
            assert!(control.flushes.lock().is_empty());
            assert!(!release.is_closed());
            let mut actor = Box::pin(context.child("loop").spawn(move |_| processing));
            assert!(count_running_tasks(&context, "loop") > 0);

            // Shutdown stops processing without waiting for the execution. Ordinary finalization
            // keeps waiting until the execution is released, then rejects the sibling and applies
            // the winner.
            if shutdown {
                let result = context
                    .child("stopper")
                    .stop(0, Some(Duration::from_millis(100)))
                    .await;
                assert!(
                    result.is_ok(),
                    "shutdown must preempt the finalization join: {result:?}"
                );
                match poll!(&mut actor) {
                    Poll::Ready(result) => result.expect("processing must stop cleanly"),
                    Poll::Pending => panic!("processing must stop while the execution is held"),
                }
                assert!(
                    matches!(poll!(&mut receipt), Poll::Ready(Err(_))),
                    "shutdown must cancel the winner receipt"
                );
                assert!(
                    release.is_closed(),
                    "shutdown must drop candidate execution"
                );
                assert_eq!(observations.capture_calls.load(Ordering::SeqCst), 0);
                assert_eq!(control.applied.load(Ordering::Relaxed), 0);
                drop(verification);
            } else {
                release
                    .send(())
                    .expect("ordinary finalization must preserve execution");
                assert!(!verification.await, "the losing candidate must be rejected");
                assert_eq!(observations.capture_calls.load(Ordering::SeqCst), 1);
                assert_eq!(control.applied.load(Ordering::Relaxed), 1);
                assert_eq!(
                    observations.applied_finalizations.lock().as_slice(),
                    [winner.height()],
                );
                assert_eq!(control.flushes.lock().len(), 1);
                control.flushes.lock().remove(0).send(Ok(())).unwrap();
                receipt
                    .await
                    .expect("the cached winner must become durable");
                drop(verifier);
                drop(mailbox);
                actor
                    .await
                    .expect("processing must finish after ingress closes");
            }
            assert_eq!(observations.process_calls.at(winner.height()), 2);
            assert_eq!(observations.finalized_calls.at(winner.height()), 0);
            assert_eq!(count_running_tasks(&context, "loop"), 0);
        });
    }

    #[test]
    fn shutdown_preempts_successor_barrier_waiting_for_verification_reader() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (verify_gate, verify_started, _verify_release) = application_gate();
            let (mut mailbox, control, _marshal, actor) = spawn_read_gated_processing(
                &context,
                "successor-barrier-shutdown",
                verify_gate,
                None,
            )
            .await;

            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let block2 = TestBlock::child(&block1, 2);
            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block1.clone()), acknowledgement));
            let release1 = control.next_flush().await;

            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block2.clone()), acknowledgement));
            control.applied_at_least(2).await;

            let block3 = TestBlock::child(&block2, 3);
            let mut verifier = mailbox.clone();
            let verify = verify_with(
                &mut verifier,
                (context.child("verify"), block3.context()),
                [digested(block3), digested(block2)],
            );
            futures::pin_mut!(verify);
            assert!(poll!(&mut verify).is_pending());
            verify_started
                .await
                .expect("verification should acquire the database read");

            release1
                .send(Ok(()))
                .expect("first barrier should remain pending");
            waiter1.await.expect("first block acknowledgement");

            let stopper = context.child("stopper");
            let stop = context
                .child("stop")
                .spawn(|_| async move { stopper.stop(0, Some(Duration::from_millis(100))).await });
            assert!(
                stop.await.expect("stop task should finish").is_ok(),
                "shutdown must preempt successor barrier acquisition",
            );
            actor.await.expect("processing actor should stop cleanly");
            assert!(
                waiter2.await.is_err(),
                "shutdown must cancel the dirty acknowledgement",
            );
        });
    }

    /// An aborted target flush must stop processing before pruning can discard its recovery state.
    #[test]
    fn aborted_target_flush_prevents_prune() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _marshal, actor) = spawn_processing(
                &context,
                "gated-aborted-prune",
                Some(PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                }),
            )
            .await;

            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::child(&TestBlock::new(1, 1), 2)),
                acknowledgement,
            ));
            control.applied_at_least(2).await;
            assert_eq!(control.flushes.lock().len(), 1);

            drop(control.flushes.lock().remove(0));
            actor.await.expect("processing actor should stop");
            assert!(
                waiter1.await.is_err(),
                "aborted target flush must cancel the first acknowledgement",
            );
            assert!(
                waiter2.await.is_err(),
                "aborted target flush must cancel the second acknowledgement",
            );
            assert!(
                control.pruned.lock().is_empty(),
                "aborted flush must prevent pruning",
            );
        });
    }

    /// While the loop is idle, a completed flush must release its acknowledgement without
    /// displacing a simultaneously reported block, while an incomplete flush must cancel its
    /// acknowledgement when processing stops.
    #[test]
    fn idle_acks_follow_flush_outcome() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _marshal, actor) =
                spawn_processing(&context, "gated-idle", None).await;

            // Park the loop idle with block 1's flush pending. The flush starting means the loop
            // has already reached its next blocking point.
            let (acknowledgement, mut waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            let release1 = control.next_flush().await;
            assert!(poll!(&mut waiter1).is_pending());

            // Release the flush and report block 2 in the same scheduling
            // window: the completion must fire block 1's acknowledgement
            // without displacing the new message.
            let _ = release1.send(Ok(()));
            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::child(&TestBlock::new(1, 1), 2)),
                acknowledgement,
            ));
            waiter1.await.expect("block 1 acknowledgement");
            let release2 = control.next_flush().await;

            // With the loop parked idle on block 2's flush, dropping its release resolves the
            // flush as shutdown. The acknowledgement is canceled so marshal stops without
            // advancing its floor past unflushed state.
            drop(release2);
            actor.await.expect("processing actor should stop");
            assert!(
                waiter2.await.is_err(),
                "unflushed block acknowledgement must be canceled",
            );
        });
    }

    #[test]
    fn ready_aborted_flush_stops_processing() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _marshal, actor) =
                spawn_processing(&context, "gated-ready-abort", None).await;

            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            let release1 = control.next_flush().await;

            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::child(&TestBlock::new(1, 1), 2)),
                acknowledgement,
            ));
            control.applied_at_least(2).await;
            assert!(
                control.flushes.lock().is_empty(),
                "the pending barrier must cover block 2 without starting a second flush",
            );
            drop(release1);

            actor.await.expect("processing actor should stop");
            assert!(control.flushes.lock().is_empty());
            assert!(
                waiter1.await.is_err(),
                "the active unflushed acknowledgement must be canceled",
            );
            assert!(
                waiter2.await.is_err(),
                "the queued unflushed acknowledgement must be canceled",
            );
        });
    }

    /// A prune scheduled before ingress closes still runs once its target is durable, and
    /// processing then stops.
    #[test]
    fn mailbox_eof_finishes_scheduled_prune() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, marshal, actor) = spawn_processing(
                &context,
                "eof-pending-prune",
                Some(PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                }),
            )
            .await;
            let mut actor = Box::pin(actor);
            let (mut prune_started, prune_release) = control.gate_prune();

            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let second = TestBlock::child(&first, 2);
            let (first_ack, first_receipt) = Exact::handle();
            let (second_ack, second_receipt) = Exact::handle();
            let mut first_receipt = Box::pin(first_receipt);
            let mut second_receipt = Box::pin(second_receipt);

            // Queue both reports and close ingress before yielding to the actor.
            let _ = mailbox.report(Update::Block(digested(first), first_ack));
            let _ = mailbox.report(Update::Block(digested(second), second_ack));
            drop(mailbox);

            // Both blocks apply, and the scheduled prune waits for the barrier that covers block 1.
            select! {
                result = &mut actor => {
                    panic!("actor must complete its scheduled prune before exiting: {result:?}");
                },
                _ = control.applied_at_least(2) => {},
            }

            assert!(poll!(&mut actor).is_pending());
            assert!(poll!(&mut first_receipt).is_pending());
            assert!(poll!(&mut second_receipt).is_pending());
            assert!(poll!(&mut prune_started).is_pending());
            assert!(control.pruned.lock().is_empty());
            assert_eq!(control.flushes.lock().len(), 1);

            // Completing that barrier acknowledges block 1 and starts the prune.
            control
                .flushes
                .lock()
                .remove(0)
                .send(Ok(()))
                .expect("the prune target barrier must remain active after EOF");

            select! {
                result = &mut prune_started => {
                    result.expect("scheduled prune must start after its target is durable");
                },
                result = &mut actor => {
                    panic!("EOF must not discard the scheduled prune: {result:?}");
                },
            }
            first_receipt
                .await
                .expect("the durable prune target must be acknowledged");
            assert!(poll!(&mut second_receipt).is_pending());
            assert!(control.pruned.lock().is_empty());
            assert!(poll!(&mut actor).is_pending());

            // Processing stops after the prune, before any barrier makes block 2 durable, so its
            // acknowledgement is cancelled.
            prune_release
                .send(())
                .expect("scheduled prune must remain active");
            actor.await.expect("actor must stop after completing prune");
            assert_eq!(control.pruned.lock().as_slice(), [1]);
            assert!(
                second_receipt.await.is_err(),
                "EOF must cancel the newer acknowledgement without a completed barrier",
            );
            drop(marshal);
        });
    }

    /// Stopping processing with a flush in flight must cancel marshal's acknowledgement.
    #[test]
    fn shutdown_cancels_pending_flush_ack() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _marshal, actor) =
                spawn_processing(&context, "gated-shutdown", None).await;

            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            let release = control.next_flush().await;

            drop(mailbox);
            actor.await.expect("processing actor should stop");
            assert!(
                waiter.await.is_err(),
                "shutdown must cancel in-flight acknowledgements",
            );
            drop(release);
        });
    }

    /// A flush failure must panic the processing loop with the database identified and leave the
    /// block unacknowledged.
    #[test]
    #[should_panic(expected = "database sync failed (type")]
    fn flush_failure_panics_processing() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _marshal, actor) =
                spawn_processing(&context, "gated-failure", None).await;

            let (acknowledgement, _waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            let _ = control
                .next_flush()
                .await
                .send(Err(RuntimeError::WriteFailed));

            // The active barrier panics when the loop next polls it, so the runtime fails before
            // the actor can finish.
            let _ = actor.await;
            unreachable!("processing must panic on the failed flush");
        });
    }

    /// A verification whose selected history never arrives stays pending across a finalization
    /// without delaying it, and the finalization restarts its acquisition.
    #[rstest::rstest]
    #[case::never_resolves(false)]
    #[case::terminal(true)]
    fn unavailable_history_does_not_block_finalization(#[case] terminal: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(move |context| async move {
            let (mut mailbox, control, marshal, actor) =
                spawn_processing(&context, "unavailable-history", None).await;
            let parent = TestBlock::child(&TestBlock::new(0, 0), 1);

            // The verification's history never yields the missing blocks below its parent.
            let clones = Arc::new(AtomicUsize::new(0));
            let (block, unavailable_parent, blocks) = pending_history(clones.clone(), terminal);
            let mut verifier = mailbox.clone();
            let mut verification = Box::pin(verifier.verify(
                (context.child("verify"), block.context()),
                block,
                Ancestry {
                    parent: unavailable_parent,
                    blocks,
                },
            ));
            assert!(poll!(&mut verification).is_pending());

            // Acquisition starts, and the verification abstains by staying pending even when the
            // history is terminally unavailable.
            drop(mailbox.subscribe_databases().await);
            let acquisitions = clones.load(Ordering::SeqCst);
            assert!(acquisitions > 0);
            assert!(poll!(&mut verification).is_pending());

            // Finalization pauses the acquisition, completes, and then restarts it.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent), acknowledgement));
            control.next_flush().await.send(Ok(())).unwrap();
            receipt.await.expect("available finalization must complete");
            assert!(poll!(&mut verification).is_pending());
            assert!(clones.load(Ordering::SeqCst) > acquisitions);

            drop(verification);
            drop(verifier);
            drop(mailbox);
            actor.await.expect("processing actor must stop");
            drop(marshal);
        });
    }

    /// A redelivered applied tip leaves a verification that is still acquiring its block running.
    #[test]
    fn tip_redelivery_keeps_acquiring_verification() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, _control, _marshal, actor) =
                spawn_processing(&context, "tip-redelivery-acquiring", None).await;

            // Start a verification whose selected history never yields its missing blocks.
            let clones = Arc::new(AtomicUsize::new(0));
            let (block, parent, blocks) = pending_history(clones.clone(), false);
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify"), block.context()),
                block,
                Ancestry { parent, blocks },
            ));
            assert!(poll!(&mut verify).is_pending());
            drop(mailbox.subscribe_databases().await);
            let attempts = clones.load(Ordering::SeqCst);

            // Observe the redelivery before checking that acquisition was left running.
            let (ack, waiter) = Exact::handle();
            mailbox.report(Update::Block(digested(TestBlock::new(0, 0)), ack));
            waiter.await.expect("redelivered tip must be acknowledged");
            drop(mailbox.subscribe_databases().await);
            assert_eq!(
                clones.load(Ordering::SeqCst),
                attempts,
                "tip redelivery must not restart an acquiring verification",
            );
            assert!(poll!(&mut verify).is_pending());
            actor.abort();
        });
    }

    /// A request admitted before an earlier caller's cancellation keeps their shared processing.
    #[test]
    fn admitted_verification_keeps_processing_alive() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let shared = TestBlock::child(&genesis, 1);
            let parent = TestBlock::child(&shared, 2);
            let block = TestBlock::child(&parent, 3);
            let height = shared.height();
            let (process_gate, process_started, process_release) = application_gate();
            let (repeat_gate, mut repeat_started, _repeat_release) = application_gate();
            let app = ReplayGatedApp::new(height, [process_gate, repeat_gate]);
            let process_calls = app.process_calls.clone();
            let (mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "admitted-verification", &genesis, app)
                    .await;

            // The gate holds the first verification's processing of the shared block.
            let mut first_mailbox = mailbox.clone();
            let mut first = Box::pin(verify_with(
                &mut first_mailbox,
                (context.child("first"), shared.context()),
                [digested(shared.clone()), digested(genesis)],
            ));
            assert!(poll!(&mut first).is_pending());
            process_started.await.expect("first processing must start");

            // The second verification recovers its parent's state through the shared block, and
            // it is still acquiring that block's body.
            let (blocks, release, acquiring) = gated_blocks(parent.height(), digested(shared));
            let mut second_mailbox = mailbox.clone();
            let mut second = Box::pin(second_mailbox.verify(
                (context.child("second"), block.context()),
                digested(block),
                Ancestry {
                    parent: digested(parent),
                    blocks,
                },
            ));
            assert!(poll!(&mut second).is_pending());
            acquiring.await.expect("second acquisition must start");
            drop(mailbox.subscribe_databases().await);

            // Both wakeups enter the actor's ready queue in this order before it can poll.
            // Acquisition admits the second step, then cancellation removes the first holder.
            release
                .send(())
                .expect("second acquisition must still be waiting");
            drop(first);
            drop(mailbox.subscribe_databases().await);

            assert!(
                !process_release.is_closed(),
                "admitted verification must keep the original processing alive",
            );
            assert!(poll!(&mut repeat_started).is_pending());
            assert_eq!(process_calls.at(height), 1);
            process_release
                .send(())
                .expect("processing must remain alive");
            assert!(second.await);
            assert_eq!(process_calls.at(height), 1);
            actor.abort();
            drop(guards);
        });
    }

    /// A finalization waiting for a competing execution proceeds when that request's caller
    /// cancels, and the cancelled request gets no reply.
    #[test]
    fn cancellation_during_finalization_join_releases_maintenance() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let losing = TestBlock::child(&genesis, 1);
            let winner = TestBlock::child(&genesis, 2);
            let height = winner.height();
            let (gate, started, mut release) = application_gate();
            let app = ReplayGatedApp::new(height, [gate]);
            let process_calls = app.process_calls.clone();
            let finalized_calls = app.finalized_calls.clone();
            let capture_calls = app.capture_calls.clone();
            let (mut mailbox, _, guards, actor) = spawn_replay_gated_processing(
                &context,
                "cancellation-during-finalization-join",
                &genesis,
                app,
            )
            .await;

            // The gate holds the losing request's execution. A second verification never acquires
            // its block and reports when finalization pauses it.
            let mut request = send_managed(
                &context,
                &mailbox,
                Managed::Verify,
                vec![digested(losing), digested(genesis)],
            );
            assert!(poll!(&mut request).is_pending());
            started
                .await
                .expect("losing request must execute its block");
            let Parked {
                request: mut acquiring,
                parked,
                ..
            } = Parked::verification(&mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());

            // Finalizing the winner pauses the acquisition and waits for the losing execution.
            let (acknowledgement, mut receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            parked
                .await
                .expect("finalization must pause the acquisition");
            assert!(poll!(&mut receipt).is_pending());
            assert_eq!(capture_calls.load(Ordering::SeqCst), 0);

            // Cancelling the losing request ends the wait with its gate still held, so the winner
            // is reconstructed and acknowledged.
            drop(request);
            release.closed().await;
            receipt
                .await
                .expect("winner must be acknowledged after the cancellation");
            assert_eq!(process_calls.at(height), 2);
            assert_eq!(finalized_calls.at(height), 1);
            assert_eq!(capture_calls.load(Ordering::SeqCst), 1);

            drop(acquiring);
            actor.abort();
            drop(guards);
        });
    }

    /// Returns a source through `tip` that yields `body` at its height once the returned sender
    /// fires, and a receiver that fires when that acquisition starts.
    fn gated_blocks(
        tip: Height,
        body: Digested<TestBlock>,
    ) -> (
        Blocks<TestBlock>,
        oneshot::Sender<()>,
        oneshot::Receiver<()>,
    ) {
        let (release, gate) = oneshot::channel();
        let gate = futures::FutureExt::shared(gate);
        let (acquired, acquiring) = oneshot::channel();
        let acquired = Mutex::new(Some(acquired));
        let blocks = Blocks::new(
            tip,
            NZUsize!(1),
            |_| None,
            move |height| {
                if let Some(acquired) = acquired.lock().take() {
                    let _ = acquired.send(());
                }
                let gate = gate.clone();
                let body = (height == body.height()).then(|| body.clone());
                async move {
                    gate.await.ok()?;
                    body
                }
            },
        );
        (blocks, release, acquiring)
    }

    /// A finalization pauses a verification's acquisition, and the verification answers from the
    /// restarted acquisition once the finalization completes.
    #[test]
    fn paused_acquisition_restarts_after_finalization() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let missing = TestBlock::child(&genesis, 1);
            let parent = TestBlock::child(&missing, 2);
            let block = TestBlock::child(&parent, 3);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let process_calls = app.process_calls.clone();
            let finalized_calls = app.finalized_calls.clone();
            let (mut mailbox, _, guards, actor) = spawn_replay_gated_processing(
                &context,
                "paused-acquisition-restart",
                &genesis,
                app,
            )
            .await;

            // Recovering the parent's state needs the block below it. That block never arrives.
            let Parked {
                request: mut verification,
                acquired,
                parked,
            } = Parked::verification_of(&mailbox, context.child("verify"), block, parent);
            assert!(poll!(&mut verification).is_pending());
            acquired
                .await
                .expect("verification must start acquiring the missing block");

            // Finalizing the missing block pauses the acquisition and applies the block.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(missing), acknowledgement));
            parked
                .await
                .expect("finalization must pause the acquisition");
            receipt.await.expect("finalized block must be acknowledged");

            // The restarted acquisition starts above the applied block, so it needs no body and
            // processes the parent and the block once each.
            assert!(verification.await);
            assert_eq!(finalized_calls.at(Height::new(1)), 1);
            for height in 1..=3 {
                assert_eq!(process_calls.at(Height::new(height)), 1);
            }
            actor.abort();
            drop(guards);
        });
    }

    type TestDigest = <TestBlock as commonware_cryptography::Digestible>::Digest;

    /// A processing actor over a real marshal. Its application can hold one block's processing
    /// at a gate and then read one selected block from that processing's history.
    struct HeldRead {
        fixture: Fixture<TestScheme>,
        mailbox: Mailbox<deterministic::Context, ReplayGatedApp>,
        marshal: fixtures::MarshalFixture,
        actor: Handle<()>,
        process_calls: ProcessCalls,
        finalized_calls: ProcessCalls,
    }

    /// The held processing's release and the digest it reads once released.
    struct Held {
        release: oneshot::Sender<()>,
        read: oneshot::Receiver<TestDigest>,
    }

    impl Held {
        /// Releases the held processing and returns the digest it read.
        async fn read(self) -> TestDigest {
            self.release
                .send(())
                .expect("a joined request must keep the held processing");
            self.read
                .await
                .expect("held processing must read below its history")
        }
    }

    impl HeldRead {
        /// Starts the actor as [`Self::with_app`] does. Returns a receiver that fires once
        /// `gated`'s processing reaches the gate, after which the processing reads the selected
        /// block at `read`.
        async fn start(
            context: &deterministic::Context,
            prefix: &str,
            gated: &TestBlock,
            read: Height,
            verified: &[&TestBlock],
        ) -> (Self, oneshot::Receiver<()>, Held) {
            let (gate, started, release) = application_gate();
            let (digest, read_digest) = oneshot::channel();
            let app = ReplayGatedApp::new(gated.height(), [gate]);
            *app.history_read.lock() = Some(HistoryRead {
                block: gated.height(),
                height: read,
                digest,
            });
            let harness = Self::with_app(context, prefix, app, verified).await;
            let held = Held {
                release,
                read: read_digest,
            };
            (harness, started, held)
        }

        /// Starts the actor at the genesis anchor over `app`, with `verified` stored in
        /// marshal.
        async fn with_app(
            context: &deterministic::Context,
            prefix: &str,
            app: ReplayGatedApp,
            verified: &[&TestBlock],
        ) -> Self {
            let mut signing = context.child("signing");
            let fixture =
                scheme_mocks::fixture(&mut signing, b"_COMMONWARE_GLUE_PROCESSING_HELD_READ", 1);
            let process_calls = app.process_calls.clone();
            let finalized_calls = app.finalized_calls.clone();

            // Marshal archives finalized blocks and delivers them to the actor.
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mailbox = Mailbox::<_, ReplayGatedApp>::new(sender);
            let marshal = fixtures::marshal_fixture_with_reporter(
                context.child("marshal"),
                prefix,
                fixture.schemes[0].clone(),
                NZUsize!(1),
                mailbox.clone(),
            )
            .await;
            let processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                marshal: marshal.mailbox.clone(),
                processor: Processor::new(
                    app,
                    test_databases(),
                    anchor(0, 0),
                    StatefulMetrics::new(context),
                    None,
                    Sequential,
                ),
                deferred_verifications: Vec::new(),
            };
            let actor = context.child("loop").spawn(move |_| processing.run());
            let ingress = marshal.mailbox.clone();
            for block in verified {
                assert!(
                    ingress
                        .verified(block.context().round, digested((*block).clone()))
                        .await
                );
            }
            Self {
                fixture,
                mailbox,
                marshal,
                actor,
                process_calls,
                finalized_calls,
            }
        }

        /// Builds a verification of `block` on `parent` with selected `history`. It is
        /// sent when first polled.
        fn verification(
            &self,
            context: deterministic::Context,
            block: &TestBlock,
            parent: &TestBlock,
            history: History<TestDigest>,
        ) -> PendingRequest {
            // The marshal adapters build the selected branch the same way, bound to the
            // validated parent.
            let blocks = (self.marshal.mailbox).blocks_with_parent(
                parent.height(),
                parent.digest(),
                history,
            );
            let request = (context, block.context());
            let (block, parent) = (digested(block.clone()), digested(parent.clone()));
            let mut mailbox = self.mailbox.clone();
            Box::pin(async move {
                mailbox
                    .verify(request, block, Ancestry { parent, blocks })
                    .await
            })
        }

        /// Reports `block`'s finalization to marshal.
        fn report(&self, block: &TestBlock) {
            let mut ingress = self.marshal.mailbox.clone();
            ingress.report(Activity::Finalization(fixtures::finalization(
                &self.fixture,
                block.height().get(),
                block.digest(),
            )));
        }

        /// Waits until marshal has processed through `height`.
        async fn processed(&self, context: &deterministic::Context, height: Height) {
            while self.marshal.mailbox.get_processed().await != Some(Processed::Block(height)) {
                context.sleep(Duration::from_millis(1)).await;
            }
        }

        /// Reports `covering`'s finalization while the held processing blocks it. The
        /// finalization pauses an unrelated acquisition once marshal delivers the held block,
        /// so processing stays at `processed`. Returns the paused acquisition.
        async fn cover(
            &self,
            context: &deterministic::Context,
            covering: &TestBlock,
            processed: Height,
        ) -> PendingRequest {
            let Parked {
                request: mut acquiring,
                acquired,
                parked,
            } = Parked::verification(&self.mailbox, context.child("acquiring"));
            assert!(poll!(&mut acquiring).is_pending());
            acquired
                .await
                .expect("actor must start acquiring the unrelated verification");
            self.report(covering);
            parked
                .await
                .expect("the covering finalization must pause the acquisition");
            assert_eq!(
                self.marshal.mailbox.get_processed().await,
                Some(Processed::Block(processed))
            );
            acquiring
        }

        /// Aborts the actor and marshal, waiting for each to exit.
        async fn stop(self) {
            self.actor.abort();
            let _ = self.actor.await;
            self.marshal.abort().await;
        }
    }

    /// The finalization that covers the block while its processing is held.
    #[derive(Clone, Copy, Debug)]
    enum Covering {
        /// The block itself finalizes.
        Block,
        /// The block's child finalizes, so the block finalizes without its own certificate. A
        /// grandchild's recovery owns the processing, since consensus cancels the child's own
        /// requests once it finalizes.
        Descendant,
    }

    /// A descendant keeps a block's shared processing alive after the block's own verification is
    /// dropped. Once a finalization covers the block, that processing reads below its suffix
    /// history. The read finds the validated parent finalized and comes from finalized storage, so
    /// the finalization waiting for the processing is acknowledged and the descendant verifies.
    #[rstest::rstest]
    #[case::block(Covering::Block)]
    #[case::descendant(Covering::Descendant)]
    fn shared_processing_of_a_covered_block_reads_below_its_history(#[case] covering: Covering) {
        // The runner budget is only a hang guard. Processing that cannot read below its history
        // would hold the finalization forever.
        deterministic::Runner::timed(Duration::from_secs(10)).start(move |context| async move {
            let genesis = TestBlock::new(0, 0);
            let grandparent = TestBlock::child(&genesis, 1);
            let parent = TestBlock::child(&grandparent, 2);
            let block = TestBlock::child(&parent, 3);
            let child = TestBlock::child(&block, 4);
            let grandchild = TestBlock::child(&child, 5);

            // The block's processing is held by the gate, then reads the grandparent from the
            // block's selected history.
            let (harness, started, held) = HeldRead::start(
                &context,
                "covered-history",
                &block,
                grandparent.height(),
                &[&grandparent, &parent, &block, &child],
            )
            .await;

            // The grandparent and parent are cached through their verifications.
            assert!(
                harness
                    .verification(
                        context.child("verify_grandparent"),
                        &grandparent,
                        &genesis,
                        History::anchored([genesis.digest()]),
                    )
                    .await
            );
            assert!(
                harness
                    .verification(
                        context.child("verify_parent"),
                        &parent,
                        &grandparent,
                        History::anchored([genesis.digest(), grandparent.digest()]),
                    )
                    .await
            );

            // The block's selected history holds only its parent.
            let history = History::suffix([parent.digest()]);
            let mut verify_block =
                harness.verification(context.child("verify_block"), &block, &parent, history);
            assert!(poll!(&mut verify_block).is_pending());
            started.await.expect("block processing must start");

            // A descendant above the covering finalization stays live, and its recovery joins the
            // block's processing.
            let (owner, owner_parent) = match covering {
                Covering::Block => (&child, &block),
                Covering::Descendant => (&grandchild, &child),
            };
            let mut selected = vec![
                genesis.digest(),
                grandparent.digest(),
                parent.digest(),
                block.digest(),
            ];
            if matches!(covering, Covering::Descendant) {
                selected.push(child.digest());
            }
            let mut verify_owner = harness.verification(
                context.child("verify_owner"),
                owner,
                owner_parent,
                History::anchored(selected),
            );
            assert!(poll!(&mut verify_owner).is_pending());
            await_marshal_replies(&harness.mailbox, &harness.marshal.mailbox).await;

            // Dropping the block's own verification leaves the processing to the descendant.
            drop(verify_block);
            drop(harness.mailbox.subscribe_databases().await);
            assert!(
                !held.release.is_closed(),
                "the descendant's recovery must keep the block's processing"
            );

            // Finalize the grandparent and the parent through marshal, then cover the block.
            harness.report(&grandparent);
            harness.report(&parent);
            harness.processed(&context, parent.height()).await;
            let covered = match covering {
                Covering::Block => &block,
                Covering::Descendant => &child,
            };
            let acquiring = harness.cover(&context, covered, parent.height()).await;

            // The delayed processing reads below the parent.
            assert_eq!(held.read().await, grandparent.digest());

            // The finalization reuses the processing, and the descendant verifies on the block.
            harness.processed(&context, covered.height()).await;
            assert!(verify_owner.await);
            assert_eq!(harness.process_calls.at(block.height()), 1);
            assert_eq!(harness.finalized_calls.at(block.height()), 0);
            match covering {
                Covering::Block => assert_eq!(harness.process_calls.at(child.height()), 1),
                Covering::Descendant => {
                    // The child's finalization may reuse the grandchild's recovery of it or
                    // process it once.
                    assert_eq!(
                        harness.process_calls.at(child.height())
                            + harness.finalized_calls.at(child.height()),
                        1
                    );
                    assert_eq!(harness.process_calls.at(grandchild.height()), 1);
                }
            }

            drop(acquiring);
            harness.stop().await;
        });
    }

    /// A request on a branch that later loses starts a shared processing. After the winning
    /// sibling finalizes, that processing reads below the request's history. The history's lowest
    /// commitment is a canonical ancestor and the read starts from it, so the winning
    /// finalization is acknowledged and the request that joined the processing verifies.
    #[test]
    fn shared_processing_started_on_a_losing_branch_reads_below_its_history() {
        // The runner budget is only a hang guard. A read that could not start from the history's
        // lowest commitment would hold the finalization forever.
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // A canonical chain through `shared` forks into a losing and a winning branch. The
            // siblings are proposed in distinct views, so each view has one notarization.
            let genesis = TestBlock::new(0, 0);
            let applied = TestBlock::child(&genesis, 1);
            let shared = TestBlock::child(&applied, 2);
            let losing = TestBlock::child(&shared, 3).with_view(3);
            let stale = TestBlock::child(&losing, 5).with_view(4);
            let winning = TestBlock::child(&shared, 4).with_view(5);
            let live = TestBlock::child(&winning, 6).with_view(6);

            // The shared block's processing is held by the gate, then reads the applied block
            // below it.
            let (harness, started, held) = HeldRead::start(
                &context,
                "losing-history",
                &shared,
                applied.height(),
                &[&applied, &shared, &losing, &winning, &live],
            )
            .await;

            // Finalizing the applied block leaves no cached state above the branch anchor.
            harness.report(&applied);
            harness.processed(&context, applied.height()).await;

            // The stale request selects the losing tip. Its history is a suffix holding the
            // shared block and the losing tip. Recovering the losing tip starts the shared
            // block's processing above the branch anchor.
            let history = History::suffix([shared.digest(), losing.digest()]);
            let mut verify_stale =
                harness.verification(context.child("verify_stale"), &stale, &losing, history);
            assert!(poll!(&mut verify_stale).is_pending());
            started.await.expect("shared processing must start");

            // The live request selects the winning sibling and joins the shared processing.
            let mut verify_live = harness.verification(
                context.child("verify_live"),
                &live,
                &winning,
                History::anchored([applied.digest(), shared.digest(), winning.digest()]),
            );
            assert!(poll!(&mut verify_live).is_pending());
            await_marshal_replies(&harness.mailbox, &harness.marshal.mailbox).await;

            // Dropping the stale request leaves the shared processing to the live request.
            drop(verify_stale);
            drop(harness.mailbox.subscribe_databases().await);
            assert!(
                !held.release.is_closed(),
                "the live request must keep the shared processing"
            );

            // The winning sibling's finalization covers the shared block while it is held.
            let acquiring = harness.cover(&context, &winning, applied.height()).await;

            // The shared processing reads below the stale request's history.
            assert_eq!(held.read().await, applied.digest());

            // The finalization reuses the processing, and the live request verifies.
            harness.processed(&context, winning.height()).await;
            assert!(verify_live.await);
            assert_eq!(harness.process_calls.at(shared.height()), 1);
            assert_eq!(harness.finalized_calls.at(shared.height()), 0);
            assert_eq!(
                harness.process_calls.at(winning.height())
                    + harness.finalized_calls.at(winning.height()),
                1
            );

            drop(acquiring);
            harness.stop().await;
        });
    }

    /// A child of a block that loses to a competing finalization is being processed when the
    /// winner finalizes. Its processing then reads below its parent through a suffix history.
    /// The read finds the winner finalized at the parent's height. That is a verdict, so the
    /// processing rejects the child. The request answers `false`, and the winner is applied and
    /// acknowledged without a later finalization.
    #[test]
    fn competing_finalization_rejects_request_reading_below_its_losing_parent() {
        // The runner budget is only a hang guard. A read that kept waiting on the losing branch
        // would hold the finalization forever.
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // The losing and the winning block are siblings, and the child extends the losing
            // block in a later view.
            let genesis = TestBlock::new(0, 0);
            let losing = TestBlock::child(&genesis, 1);
            let winning = TestBlock::child(&genesis, 2);
            let child = TestBlock::child(&losing, 3);

            // The child's processing is held by the gate, then reads the block below its parent.
            let (harness, started, held) = HeldRead::start(
                &context,
                "losing-child-history",
                &child,
                genesis.height(),
                &[&winning],
            )
            .await;

            // The child's selected history holds only its parent. Recovering the parent's state
            // processes the losing block, and the child's processing then reaches the gate.
            let history = History::suffix([losing.digest()]);
            let mut verify_child =
                harness.verification(context.child("verify_child"), &child, &losing, history);
            assert!(poll!(&mut verify_child).is_pending());
            started.await.expect("child processing must start");

            // The winner's finalization waits for the held processing.
            let acquiring = harness.cover(&context, &winning, genesis.height()).await;

            // The released processing reads below the losing block and finds the winner finalized
            // at its height. It yields no block and rejects the child.
            held.release
                .send(())
                .expect("the request must keep the held processing");
            assert!(!verify_child.await);
            assert!(held.read.await.is_err());

            // The winner is applied and acknowledged with no later finalization.
            harness.processed(&context, winning.height()).await;
            assert_eq!(harness.process_calls.at(child.height()), 1);
            assert_eq!(harness.finalized_calls.at(winning.height()), 1);

            drop(acquiring);
            harness.stop().await;
        });
    }

    /// Builds `count` successive blocks above `genesis`.
    fn successors(genesis: &TestBlock, count: u8) -> Vec<TestBlock> {
        let mut chain = Vec::new();
        let mut parent = genesis.clone();
        for byte in 1..=count {
            parent = TestBlock::child(&parent, byte);
            chain.push(parent.clone());
        }
        chain
    }

    /// A verification whose history is a suffix recovers every block between the applied state
    /// and its parent by following parent links, although none of them is finalized, and
    /// processes each once from the applied state up.
    #[test]
    fn suffix_history_recovers_forward_from_the_applied_state() {
        // The runner budget is only a hang guard. Recovery that waited for an ancestor to
        // finalize would never finish.
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Marshal stores every block below the verified one and finalizes none of them.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let (parent, block) = (&chain[3], &chain[4]);
            let stored: Vec<_> = chain[..4].iter().collect();
            let app = ReplayGatedApp::new(Height::zero(), []);
            let harness = HeldRead::with_app(&context, "suffix-recovery", app, &stored).await;

            // The verification supplies a suffix holding only the parent.
            let history = History::suffix([parent.digest()]);
            assert!(
                harness
                    .verification(context.child("verify"), block, parent, history)
                    .await
            );

            // Every block is processed once, and marshal finalized nothing.
            for block in &chain {
                assert_eq!(harness.process_calls.at(block.height()), 1);
            }
            assert_eq!(
                harness.marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::zero()))
            );
            harness.stop().await;
        });
    }

    /// With a cached state below a suffix, recovery discovers digests only down to that state
    /// and processes the blocks above it. Marshal holds no body at or below the cached state,
    /// so a search that read further down would never finish.
    #[test]
    fn suffix_history_recovers_from_the_nearest_cached_state() {
        // The runner budget is only a hang guard for that search.
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Marshal stores only the two blocks above the ones that become cached.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let (parent, block) = (&chain[3], &chain[4]);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let stored = [&chain[2], &chain[3]];
            let harness = HeldRead::with_app(&context, "cached-recovery", app, &stored).await;

            // The two lowest blocks are cached through their own verifications.
            let (first, second) = (&chain[0], &chain[1]);
            let history = History::anchored([genesis.digest()]);
            assert!(
                harness
                    .verification(context.child("verify_first"), first, &genesis, history)
                    .await
            );
            let history = History::anchored([genesis.digest(), first.digest()]);
            assert!(
                harness
                    .verification(context.child("verify_second"), second, first, history)
                    .await
            );

            // Recovery through a suffix holding the parent processes only the blocks above the
            // cached ones, so every block is processed once.
            let history = History::suffix([parent.digest()]);
            assert!(
                harness
                    .verification(context.child("verify"), block, parent, history)
                    .await
            );
            for block in &chain {
                assert_eq!(harness.process_calls.at(block.height()), 1);
            }
            harness.stop().await;
        });
    }

    /// A verification stays pending when the search for a cached ancestor needs a digest that
    /// its history cannot supply.
    #[test]
    fn unavailable_history_leaves_the_cached_state_search_pending() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let (parent, block) = (&chain[3], &chain[4]);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let harness = HeldRead::with_app(&context, "unavailable-search", app, &[]).await;

            // One cached state makes recovery search the branch for the nearest cached ancestor.
            let first = &chain[0];
            let history = History::anchored([genesis.digest()]);
            assert!(
                harness
                    .verification(context.child("verify_first"), first, &genesis, history)
                    .await
            );

            // A history that ends at another commitment selects no height, so the digest two
            // heights below the parent is unavailable. That is not a verdict on the block.
            let history = History::suffix([block.digest()]);
            let mut verify = harness.verification(context.child("verify"), block, parent, history);
            assert!(poll!(&mut verify).is_pending());
            await_marshal_replies(&harness.mailbox, &harness.marshal.mailbox).await;
            assert!(
                poll!(&mut verify).is_pending(),
                "unavailable history must leave the verification pending"
            );

            drop(verify);
            harness.stop().await;
        });
    }

    /// A walk below a suffix follows the parent links that its bodies name, and a range checks
    /// each body against those links only. When the lowest missing block names a cached block
    /// in place of the applied state that recovery starts from, the verification is rejected
    /// before that block is processed.
    #[test]
    fn suffix_history_off_the_applied_state_is_rejected() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // The ancestor declares the first height above genesis and names the cached block
            // at that height. Marshal stores the ancestor and the parent that extends it.
            let genesis = TestBlock::new(0, 0);
            let cached = TestBlock::child(&genesis, 1);
            let ancestor = TestBlock::child(&cached, 2).with_height(1);
            let parent = TestBlock::child(&ancestor, 3).with_view(3);
            let block = TestBlock::child(&parent, 4).with_view(4);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let stored = [&ancestor, &parent];
            let harness = HeldRead::with_app(&context, "off-state-recovery", app, &stored).await;

            // The cached block is processed through its own verification.
            let history = History::anchored([genesis.digest()]);
            assert!(
                harness
                    .verification(context.child("verify_cached"), &cached, &genesis, history)
                    .await
            );

            // Recovery starts above genesis and reads the ancestor through the walk. The walk
            // takes the cached block's digest as the one selected below the ancestor.
            let history = History::suffix([parent.digest()]);
            assert!(
                !harness
                    .verification(context.child("verify"), &block, &parent, history)
                    .await
            );

            // Only the cached block was processed.
            assert_eq!(harness.process_calls.at(cached.height()), 1);
            assert_eq!(harness.process_calls.at(parent.height()), 0);
            assert_eq!(harness.process_calls.at(block.height()), 0);
            harness.stop().await;
        });
    }

    /// A walk below a suffix reads each body at the height its position gives it. A body that
    /// declares another height makes the selected history invalid, so a verification whose
    /// search for a cached ancestor reaches that body is rejected.
    #[test]
    fn off_height_history_rejects_the_cached_state_search() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // The parent declares a height two above the block it names. Marshal stores both.
            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let named = TestBlock::child(&genesis, 2).with_view(2);
            let parent = TestBlock::child(&named, 3).with_view(3).with_height(3);
            let block = TestBlock::child(&parent, 4);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let stored = [&named, &parent];
            let harness = HeldRead::with_app(&context, "off-height-search", app, &stored).await;

            // One cached state makes recovery search the branch for the nearest cached ancestor.
            let history = History::anchored([genesis.digest()]);
            assert!(
                harness
                    .verification(context.child("verify_first"), &first, &genesis, history)
                    .await
            );

            // The search needs the digest two heights below the parent. The walk toward it
            // reads the named block one height below the parent, where it does not sit.
            let history = History::suffix([parent.digest()]);
            assert!(
                !harness
                    .verification(context.child("verify"), &block, &parent, history)
                    .await
            );

            // Only the cached block was processed.
            assert_eq!(harness.process_calls.at(first.height()), 1);
            assert_eq!(harness.process_calls.at(parent.height()), 0);
            assert_eq!(harness.process_calls.at(block.height()), 0);
            harness.stop().await;
        });
    }

    /// A retained step's successor with a round at or before the finalized round is rejected
    /// before the application processes it.
    #[test]
    fn finalization_rejects_next_step_with_stale_round() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let finalized = TestBlock::child(&genesis, 1);
            let retained = TestBlock::child(&finalized, 2);
            let stale = TestBlock::child(&retained, 3).with_view(1);
            let (gate, started, release) = application_gate();
            let (finalized_gate, finalized_started, finalized_release) = application_gate();
            let app = ReplayGatedApp {
                finalized_gate: Arc::new(Mutex::new(Some(finalized_gate))),
                ..ReplayGatedApp::new(retained.height(), [gate])
            };
            let process_calls = app.process_calls.clone();
            let (mut mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "stale-round-next-step", &genesis, app)
                    .await;

            // The finalized block is cached through its verification, and marshal serves the
            // other blocks to the handoff's recovery walk.
            let mut verifier = mailbox.clone();
            assert!(
                verify_with(
                    &mut verifier,
                    (context.child("verify_finalized"), finalized.context()),
                    [digested(finalized.clone()), digested(genesis.clone())]
                )
                .await
            );
            assert!(
                marshal
                    .verified(finalized.context().round, digested(finalized.clone()))
                    .await
            );
            assert!(
                marshal
                    .verified(retained.context().round, digested(retained.clone()))
                    .await
            );

            // The gate holds the recovery's processing of the retained block.
            let mut prepare = send_managed(
                &context,
                &mailbox,
                Managed::Prepare,
                vec![
                    digested(stale.clone()),
                    digested(retained.clone()),
                    digested(finalized.clone()),
                ],
            );
            assert!(poll!(&mut prepare).is_pending());
            started
                .await
                .expect("recovery must process the retained block");

            // Finalization retains that processing. Its hook stays open, so the retained step
            // finishes and selects the stale block while the finalization is still active.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(finalized), acknowledgement));
            finalized_started
                .await
                .expect("finalization must reach its hook");
            release
                .send(())
                .expect("retained processing must remain held");
            assert!(!prepare.await, "handoff on the stale block must decline");
            finalized_release
                .send(())
                .expect("finalized hook must remain held");
            receipt.await.expect("finalized block must be acknowledged");
            assert_eq!(process_calls.at(retained.height()), 1);
            assert_eq!(process_calls.at(stale.height()), 0);
            actor.abort();
            drop(guards);
        });
    }
}
