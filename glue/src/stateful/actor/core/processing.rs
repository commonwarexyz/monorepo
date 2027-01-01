use crate::stateful::{
    Application,
    actor::{
        core::{
            mailbox::Message,
            until_stopped,
            verifications::{Handler as Verifications, Request, VerificationRequest},
        },
        processor::{Applied, Processor, Prune},
    },
    db::Barrier,
};
use commonware_actor::mailbox as actor_mailbox;
use commonware_consensus::{
    Heightable,
    simplex::marshal::core::{Mailbox as MarshalMailbox, Variant},
    types::Height,
};
use commonware_macros::{boxed, select, select_loop};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, ContextCell, Handle, Spawner};
use commonware_utils::{
    Acknowledgement as _, Array, acknowledgement::Exact, channel::fallible::OneshotExt,
};
use futures::{
    FutureExt as _,
    future::{Either, pending, ready},
};
use std::collections::VecDeque;
use tracing::{Instrument as _, debug, info_span};

/// Work selected for one iteration of the processing loop.
enum Step<M, P> {
    /// A mailbox message.
    Message(M),
    /// A pending prune selected to run.
    Prune(P),
    /// Completion of the active barrier (see [`Durability::completion`]).
    Barrier(Option<Height>),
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

/// Publishes snapshots of all applied state and starts a barrier covering it.
///
/// Speculative work keeps running while the barrier waits for database access. Returns `false` if
/// the actor stops before the barrier starts. Panics unless [`Durability::needs_barrier`] holds.
async fn start_barrier<E, A, V, T, N>(
    context: &E,
    durability: &mut Durability,
    verifications: &mut Verifications<E, A, V, T, N>,
    processor: &mut Processor<E, A>,
) -> bool
where
    E: Spawner + Clock,
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
    N: Array,
    T: Strategy,
{
    assert!(
        durability.needs_barrier(),
        "barrier requires uncovered applied state and no active barrier",
    );

    let height = durability.applied();
    let barrier = select! {
        _ = context.stopped() => return false,
        barrier = verifications.drive(processor.start_sync()) => barrier,
    };
    durability.set_barrier(height, barrier);
    true
}

/// Serves proposals, verifications, and finalizations against the live database set.
///
/// The loop handles one message, prune or durability barrier at a time. It polls speculative
/// requests while it waits. Proposal builds run in child tasks, so the actor can apply and
/// acknowledge finalized blocks while a build runs.
pub(super) struct Processing<E, A, V, T, N>
where
    A: Application<E>,
    V: Variant,
    N: Array,
{
    /// Runtime context.
    pub(super) context: ContextCell<E>,
    /// Actor ingress.
    pub(super) mailbox: actor_mailbox::Receiver<Message<E, A>>,
    /// Provider cloned into each proposal.
    pub(super) provider: A::Provider,
    /// Strategy for computing the digests of blocks built by the application.
    pub(super) strategy: T,
    /// Marshal mailbox used for lazy block lookup.
    pub(super) marshal: MarshalMailbox<A::Verifier, V, N>,
    /// The processing state of the actor.
    pub(super) processor: Processor<E, A>,

    /// Verification requests deferred until processing starts.
    pub(super) deferred_verifications: Vec<VerificationRequest<E, A>>,
}

impl<E, A, V, T, N> Processing<E, A, V, T, N>
where
    E: Spawner + Clock,
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
    N: Array,
    T: Strategy,
{
    /// Serves requests until the mailbox closes or the actor stops.
    ///
    /// At most one barrier is active, and blocks finalized while it runs are covered by a later
    /// barrier. A marshal acknowledgement is released only once its block is durable. If shutdown
    /// interrupts a barrier, processing stops and every pending acknowledgement is cancelled.
    /// When the mailbox closes normally, finish a scheduled prune before exiting.
    ///
    /// The floor prefetch the processor starts reads throughout, including while a proposal
    /// builds or a block finalizes.
    pub async fn run(self) {
        // Either the prefetch or the request loop can stop processing.
        let build_failure = self.processor.build_failure.clone();
        let warm = self.processor.warm();
        select! {
            error = warm => {
                if !error.is_closed_or_aborted() {
                    panic!("floor prefetch failed: {error}");
                }
            },
            _ = self.serve() => {},
        }

        // A build can report a failure before its task finishes dropping the application.
        build_failure.check();
    }

    /// [`Self::run`] drives floor prefetches alongside this request loop.
    #[boxed]
    async fn serve(mut self) {
        let mut pending_prune = None;
        let mut verifications = Verifications::new(
            self.marshal.clone(),
            self.processor.verifier(),
            self.provider,
            self.strategy,
            self.context.as_present().child("verifications"),
        );
        for request in std::mem::take(&mut self.deferred_verifications) {
            verifications.verify(request);
        }

        let mut durability = Durability::new(self.processor.branch_anchor().height);
        select_loop! {
            self.context,
            on_start => {
                // A busy mailbox can bypass the waiting path. Check both failures
                // before releasing receipts or admitting the next block.
                let completion = durability.completion().now_or_never();
                verifications.check_builds();
                if let Some(completion) = completion
                    && !durability.complete(completion)
                {
                    break;
                }

                // Run a prune as soon as its target is durable and the active barrier has finished.
                // Starting another barrier first could postpone pruning indefinitely.
                let prune_ready = pending_prune.as_ref().is_some_and(|prune: &Prune<_>| {
                    durability.barrier.is_none() && durability.covers(prune.barrier_height)
                });
                if !prune_ready
                    && durability.needs_barrier()
                    && !start_barrier(
                        self.context.as_present(),
                        &mut durability,
                        &mut verifications,
                        &mut self.processor,
                    ).await
                {
                    return;
                }

                // Publish ready verdicts and proposals before admitting another message when
                // possible. The stream may yield while other requests are still ready.
                verifications.complete_ready();

                // A ready prune precedes queued work. Closing ingress cannot cancel a
                // scheduled prune, so keep driving its barrier until the prune can run.
                let next = if let Some(prune) = pending_prune.take_if(|_| prune_ready) {
                    Either::Left(ready(Some(Step::Prune(prune))))
                } else if durability.barrier.is_none() && let Ok(message) = self.mailbox.try_recv() {
                    Either::Left(ready(Some(Step::Message(message))))
                } else {
                    let pruning = pending_prune.is_some();
                    let mailbox = &mut self.mailbox;
                    let durability = &mut durability;
                    let receive = async move {
                        match mailbox.recv().await {
                            None if pruning => pending().await,
                            message => message,
                        }
                    };
                    Either::Right(verifications.drive(async move {
                        select! {
                            completion = durability.completion() => Some(Step::Barrier(completion)),
                            message = receive => message.map(Step::Message),
                        }
                    }))
                };
            },
            on_stopped => {
                debug!("shutdown signal received, stopping processing");
            },
            Some(step) = next else {
                debug!("mailbox closed, stopping processing");
                break;
            } => match step {
                Step::Message(Message::Propose(request, owner)) => {
                    // The proposal recovers its parent and builds as a request of its own. The
                    // loop does not wait for it.
                    if let Some(owner) = owner.upgrade() {
                        let ancestry = owner.lock().take().expect("a build must be admitted only once");
                        verifications.acquire(Request::Recover(request), None, ancestry);
                    }
                }
                Step::Message(Message::Verify(request)) => {
                    verifications.verify(request);
                }
                Step::Message(Message::Finalized {
                    span,
                    block,
                    acknowledgement,
                }) => {
                    // A build may have failed while the actor waited for this block.
                    verifications.check_builds();

                    // Redelivery waits for durability and leaves speculative work running.
                    if self.processor.redelivered(&block) {
                        durability.record_duplicate(block.height(), acknowledgement);
                    } else {
                        // Keep other requests running through apply. Losing branches cannot publish
                        // their results. Shutdown leaves the block unacknowledged for redelivery on
                        // restart.
                        let process = info_span!(parent: &span, "stateful.actor.finalized");
                        let finalize = verifications
                            .drive(self.processor.finalize(
                                &self.context,
                                |tip| self.marshal.finalized_blocks(tip),
                                &block,
                                durability.barrier.is_none(),
                            ))
                            .instrument(process.clone());
                        let Some(Ok(Applied { barrier, prune })) =
                            until_stopped(self.context.as_present(), finalize).await
                        else {
                            debug!(height = block.height().get(), "stopped mid-finalization");
                            break;
                        };
                        let _process = process.enter();
                        debug!(height = block.height().get(), "applied finalized database batch");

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
                }
                Step::Message(Message::SubscribeDatabases { response }) => {
                    response.send_lossy(self.processor.readers());
                }
                Step::Prune(prune) => {
                    // Live branches descend from the anchor and only read history the prune
                    // retains. They can keep running while the actor prunes.
                    assert!(
                        durability.barrier.is_none() && durability.covers(prune.barrier_height),
                        "prune must wait for a completed barrier covering its target",
                    );
                    let pruned = verifications.drive(self.processor.prune(prune, &self.marshal));
                    if until_stopped(self.context.as_present(), pruned).await.is_none() {
                        return;
                    }

                    // Publish the pruned view to release old snapshots. If a barrier is due, it
                    // publishes the view when it starts.
                    if !durability.needs_barrier() {
                        let published = verifications.drive(self.processor.publish_snapshot());
                        if until_stopped(self.context.as_present(), published).await.is_none() {
                            return;
                        }
                    }
                }
                Step::Barrier(completion) => {
                    verifications.check_builds();
                    if !durability.complete(completion) {
                        break;
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Message, Processing, Request, Verifications};
    use crate::stateful::{
        Application, ExecutionError, Finality, Input, Proposed, PruneConfig,
        actor::{
            core::mailbox::{AncestrySlot, Mailbox},
            metrics::Metrics as StatefulMetrics,
            processor::{Next, Processor, Pruning},
        },
        db::{DatabaseSet, Publisher, Reader, Single, SnapshotsOf, Subscriber},
        tests::{
            fixtures,
            mocks::{
                FlushControl, GatedStrategy, TestApp, TestBlock, TestDatabases, TestDb,
                TestMerkleized, TestScheme, TestUnmerkleized, TestVariant, anchor, digested,
                test_databases,
            },
        },
    };
    use commonware_actor::mailbox as actor_mailbox;
    use commonware_consensus::{
        Application as _, Automaton as _, Block as _, CertifiableAutomaton as _,
        CertifiableBlock as _, Handoff, Heightable as _, History, Reporter as _, Reporters,
        simplex::{
            marshal::{
                Update,
                blocks::{Ancestry, Blocks},
                core::{Mailbox as MarshalMailbox, Processed},
                standard::Deferred,
            },
            mocks::scheme as scheme_mocks,
            types::Activity,
        },
        types::{FixedEpocher, Height},
    };
    use commonware_cryptography::{
        Digested, Digestible as _, certificate::mocks::Fixture, ed25519,
    };
    use commonware_macros::select;
    use commonware_parallel::{Sequential, Strategy};
    use commonware_runtime::{
        Clock, ContextCell, Error as RuntimeError, Handle, Metrics as RuntimeMetrics, Name,
        Runner as _, Spawner, Storage, Supervisor as _, deterministic,
        mocks::with_last_budget_unit, reschedule, spawn_cell,
    };
    use commonware_storage::{journal, mmr, qmdb};
    use commonware_utils::{
        NZU64, NZUsize,
        acknowledgement::{Acknowledgement as _, Exact},
        channel::oneshot,
        sync::Mutex,
    };
    use futures::{FutureExt as _, StreamExt as _, poll};
    use rand_core::CryptoRng;
    use std::{
        collections::{BTreeMap, VecDeque},
        num::NonZeroUsize,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::task;
    use tracing::Span;

    /// Returns the selected branch through `tip`, owning `bodies` so every acquisition of one
    /// of them succeeds. A read at any other height stays pending.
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
                async move {
                    match block {
                        Some(block) => Some(block),
                        None => std::future::pending().await,
                    }
                }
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

    /// Tracks the first acquisition and the first drop on cancellation or finalization.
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
            let parent = TestBlock::child(&TestBlock::new(98, 0xf2), 0xf1);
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
        let parent = TestBlock::child(&TestBlock::new(98, 0xf2), 0xf1);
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
        type Verifier = TestScheme;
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
        ) -> Result<Handoff<Proposed<Self, deterministic::Context>>, ExecutionError> {
            self.hold_proposal().await;
            Ok(Handoff::Wait)
        }

        async fn propose(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _ancestry: Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
            self.hold_proposal().await;
            Ok(None)
        }

        async fn process(
            &mut self,
            context: (deterministic::Context, Self::Context),
            _block: Digested<Self::Block>,
            _blocks: Blocks<Self::Block>,
            _batches: TestUnmerkleized,
            finality: Finality,
        ) -> Result<Option<TestMerkleized>, ExecutionError> {
            if finality == Finality::Finalized {
                return Ok(Some(TestMerkleized));
            }
            self.observed_contexts.lock().push(context.0.name());
            let mut gate = self
                .process_gates
                .lock()
                .pop_front()
                .expect("every process call must have a gate");
            let _ = gate.started.send(());
            let _ = (&mut gate.release).await;
            Ok(self.process_valid.then_some(TestMerkleized))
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
        database: Reader<TestDb>,
        gate_height: Height,
        gate: Arc<Mutex<Option<ApplicationGate>>>,
    }

    impl Application<deterministic::Context> for ReadGatedApp {
        type Verifier = TestScheme;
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
        ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
            panic!("read-gated application proposal is not used")
        }

        async fn process(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: Digested<Self::Block>,
            _blocks: Blocks<Self::Block>,
            _batches: TestUnmerkleized,
            _finality: Finality,
        ) -> Result<Option<TestMerkleized>, ExecutionError> {
            if block.height() != self.gate_height {
                return Ok(Some(TestMerkleized));
            }
            let database = self.database.read().await?;
            let Some(mut gate) = self.gate.lock().take() else {
                return std::future::pending().await;
            };
            let _ = gate.started.send(());
            let _ = (&mut gate.release).await;
            drop(database);
            Ok(Some(TestMerkleized))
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
        history_read: Arc<Mutex<Option<HistoryRead>>>,
        instances: Arc<()>,
        gates: ProcessGates,
        proposal_gate: Arc<Mutex<Option<ApplicationGate>>>,
        build_context: Arc<Mutex<Option<(deterministic::Context, Span)>>>,
        finalized_gate: Arc<Mutex<Option<ApplicationGate>>>,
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
                instances: Arc::default(),
                history_read: Arc::default(),
                gates: Arc::default(),
                proposal_gate: Arc::default(),
                build_context: Arc::default(),
                finalized_gate: Arc::default(),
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

        /// Hold the request's application call once its parent is ready.
        fn gate_request(kind: Managed, height: Height, gate: ApplicationGate) -> Self {
            match kind {
                Managed::Verify => Self::new(height, [gate]),
                Managed::Prepare | Managed::Propose => Self {
                    proposal_gate: Arc::new(Mutex::new(Some(gate))),
                    ..Self::new(height, [])
                },
            }
        }
    }

    impl Application<deterministic::Context> for ReplayGatedApp {
        type Verifier = TestScheme;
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
        ) -> Result<Handoff<Proposed<Self, deterministic::Context>>, ExecutionError> {
            Ok(self
                .propose(context, ancestry, batches, input)
                .await?
                .map_or(Handoff::Wait, Handoff::Vote))
        }

        async fn propose(
            &mut self,
            context: (deterministic::Context, Self::Context),
            ancestry: Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
            let gate = self.proposal_gate.lock().take();
            if let Some(mut gate) = gate {
                *self.build_context.lock() = Some((context.0, Span::current()));
                let _ = gate.started.send(());
                let _ = (&mut gate.release).await;
            }
            let parent = ancestry.parent;
            Ok(Some(Proposed {
                block: TestBlock::child(parent.inner(), 9),
                merkleized: TestMerkleized,
            }))
        }

        async fn process(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: Digested<Self::Block>,
            blocks: Blocks<Self::Block>,
            _batches: TestUnmerkleized,
            finality: Finality,
        ) -> Result<Option<TestMerkleized>, ExecutionError> {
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
                    Some(Err(
                        commonware_consensus::simplex::marshal::blocks::Error::Unavailable,
                    )) => {
                        drop(read);
                        return std::future::pending().await;
                    }
                    _ => return Ok(None),
                }
            }
            Ok((self.unexecutable != Some(block.height())).then_some(TestMerkleized))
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

    /// A database subscription is answered in mailbox order, independently of speculative work.
    async fn processing_fence<A: Application<deterministic::Context>>(
        mailbox: &Mailbox<deterministic::Context, A>,
    ) {
        drop(mailbox.subscribe_databases().await);
    }

    /// Spawns a [`Processing`] loop for `app` over an ungated [`TestDb`], on any runtime. Returns
    /// its mailbox, a guard keeping the never-started marshal actor's mailbox open, and the
    /// loop's handle.
    async fn spawn_application<E, A>(
        context: &E,
        prefix: &str,
        app: A,
    ) -> (Mailbox<E, A>, Box<dyn std::any::Any>, Handle<()>)
    where
        E: CryptoRng + Spawner + RuntimeMetrics + Clock + Storage,
        A: Application<
                E,
                Verifier = TestScheme,
                Block = TestBlock,
                Databases = TestDatabases,
                Provider = (),
            >,
    {
        let (mailbox, guards, mut processing) =
            application_processing(context, prefix, app, test_databases()).await;
        let actor = spawn_cell!(processing.context, processing.run());
        (mailbox, guards, actor)
    }

    /// Leave the driver unpolled so a test can control the order of independent wakeups.
    async fn application_processing<E, A>(
        context: &E,
        prefix: &str,
        app: A,
        databases: TestDatabases,
    ) -> (
        Mailbox<E, A>,
        Box<dyn std::any::Any>,
        Processing<E, A, TestVariant, Sequential, ed25519::PublicKey>,
    )
    where
        E: CryptoRng + Spawner + RuntimeMetrics + Clock + Storage,
        A: Application<
                E,
                Verifier = TestScheme,
                Block = TestBlock,
                Databases = TestDatabases,
                Provider = (),
            >,
    {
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
            databases,
            anchor(0, 0),
            StatefulMetrics::new(context),
            None,
            crate::stateful::db::Publisher::new(context).0,
        );
        let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
        let processing = Processing {
            context: ContextCell::new(context.child("processing")),
            mailbox: receiver,
            provider: (),
            strategy: Sequential,
            marshal: marshal.mailbox,
            processor,
            deferred_verifications: Vec::new(),
        };
        (Mailbox::new(sender), marshal.guards, processing)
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
        Subscriber<SnapshotsOf<TestDatabases, deterministic::Context>>,
        Box<dyn std::any::Any>,
        Handle<()>,
    ) {
        spawn_processing_with_gates(
            context,
            prefix,
            prune_config,
            VecDeque::new(),
            None,
            NZUsize!(1),
        )
        .await
    }

    /// Like [`spawn_processing`], with gates for the application's `process` calls and its
    /// next build, and marshal's acknowledgement window.
    async fn spawn_processing_with_gates(
        context: &deterministic::Context,
        prefix: &str,
        prune_config: Option<PruneConfig>,
        process_gates: VecDeque<ApplicationGate>,
        proposal_gate: Option<ApplicationGate>,
        max_pending_acks: NonZeroUsize,
    ) -> (
        Mailbox<deterministic::Context, GatedApp>,
        FlushControl,
        Subscriber<SnapshotsOf<TestDatabases, deterministic::Context>>,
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
            max_pending_acks,
            false,
        )
        .await;

        let control = FlushControl::default();
        let databases = Single::from(TestDb::gated(control.clone()));
        let pruning =
            prune_config.map(|config| Pruning::new(config, marshal.mailbox.max_pending_acks(), 0));
        let app = GatedApp {
            process_gates: Arc::new(Mutex::new(process_gates)),
            proposal_gate: Arc::new(Mutex::new(proposal_gate)),
            process_valid: true,
            observed_contexts: Arc::default(),
        };
        let (publisher, subscriber) = Publisher::new(context);
        let mut processor = Processor::new(
            app,
            databases,
            anchor(0, 0),
            StatefulMetrics::new(context),
            pruning,
            publisher,
        );
        let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
        processor.publish_snapshot().await;
        let mut processing = Processing {
            context: ContextCell::new(context.child("processing")),
            mailbox: receiver,
            provider: (),
            strategy: Sequential,
            marshal: marshal.mailbox,
            processor,
            deferred_verifications: Vec::new(),
        };
        let actor = spawn_cell!(processing.context, processing.run());
        (
            Mailbox::new(sender),
            control,
            subscriber,
            marshal.guards,
            actor,
        )
    }

    /// The value of the `publications` counter.
    fn publications(context: &deterministic::Context) -> u64 {
        context
            .encode()
            .lines()
            .find_map(|line| line.strip_prefix("publications_total "))
            .expect("counter must be registered")
            .parse()
            .expect("counter must be an integer")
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
        let databases = Single::from(TestDb::gated(control.clone()));
        let app = ReadGatedApp {
            database: databases.reader(),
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
            crate::stateful::db::Publisher::new(context).0,
        );
        let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
        let mut processing = Processing {
            context: ContextCell::new(context.child("processing")),
            mailbox: receiver,
            provider: (),
            strategy: Sequential,
            marshal: marshal.mailbox,
            processor,
            deferred_verifications: Vec::new(),
        };
        let actor = spawn_cell!(processing.context, processing.run());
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
                spawn_application(&context, "concurrent-verify", app).await;

            let genesis = TestBlock::new(0, 0);
            let first_block = TestBlock::child(&genesis, 1);
            let first_genesis = genesis.clone();
            let mut first_mailbox = mailbox.clone();
            let first = context.child("first").spawn(move |task_context| {
                let consensus_context = first_block.context();
                async move {
                    first_mailbox
                        .verify(
                            (task_context, consensus_context),
                            digested(first_block),
                            parent_branch([digested(first_genesis)]),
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
                    mailbox
                        .verify(
                            (task_context, consensus_context),
                            digested(second_block),
                            parent_branch([digested(genesis)]),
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
                spawn_application(&context, "verify-attributes", app).await;

            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let block_context = block.context();
            let request_context = context
                .child("request")
                .with_attribute("round", "request-round")
                .with_attribute("owner", "request")
                .with_attribute("shard", 4);
            let mut verify = Box::pin(mailbox.verify(
                (request_context, block_context),
                digested(block),
                parent_branch([digested(genesis)]),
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
                spawn_application(&context, "caller-cancellation", app).await;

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
            let (second_gate, second_started, second_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([first_gate, second_gate]))),
                proposal_gate: Arc::new(Mutex::new(None)),
                process_valid: true,
                observed_contexts: Arc::default(),
            };
            let (mut mailbox, _marshal, actor) =
                spawn_application(&context, "incomplete-verify", app).await;
            let subscriber = mailbox.clone();

            // Each incomplete verification is dropped only after the actor has answered a later
            // database subscription, and so has received the verification and started acquiring
            // its blocks.
            let genesis = TestBlock::new(0, 0);
            let block1 = TestBlock::child(&genesis, 1);
            let Parked {
                request: mut incomplete,
                ..
            } = Parked::verification(&mailbox, context.child("empty"));
            assert!(poll!(&mut incomplete).is_pending());
            processing_fence(&subscriber).await;
            drop(incomplete);

            let mut first = Box::pin(mailbox.verify(
                (context.child("first"), block1.context()),
                digested(block1.clone()),
                parent_branch([digested(genesis)]),
            ));
            assert!(poll!(&mut first).is_pending());
            first_started
                .await
                .expect("later verification should start");
            first_release
                .send(())
                .expect("later verification should remain active");
            assert!(first.await);

            let block2 = TestBlock::child(&block1, 2);
            let Parked {
                request: mut incomplete,
                ..
            } = Parked::verification(&mailbox, context.child("missing_parent"));
            assert!(poll!(&mut incomplete).is_pending());
            processing_fence(&subscriber).await;
            drop(incomplete);

            let mut second = Box::pin(mailbox.verify(
                (context.child("second"), block2.context()),
                digested(block2),
                parent_branch([digested(block1)]),
            ));
            assert!(poll!(&mut second).is_pending());
            second_started
                .await
                .expect("later verification should start");
            second_release
                .send(())
                .expect("later verification should remain active");
            assert!(second.await);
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
                spawn_application(&context, "rejected-verify", app).await;

            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let mut verify = Box::pin(mailbox.verify(
                (context.child("verify"), block.context()),
                digested(block),
                parent_branch([digested(genesis)]),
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
                mailbox
                    .verify(
                        (context.child("verify_child"), child.context()),
                        digested(child.clone()),
                        parent_branch([digested(parent.clone())]),
                    )
                    .await
            );
            assert_eq!(process_calls.at(parent.height()), 1);
            assert_eq!(process_calls.at(child.height()), 1);

            // The recovered state answers the parent's own verifications from the cache.
            for label in ["verify_parent", "verify_parent_again"] {
                assert!(
                    mailbox
                        .verify(
                            (context.child(label), parent.context()),
                            digested(parent.clone()),
                            parent_branch([digested(genesis.clone())]),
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
        spawn_replay_gated_processing_with(context, prefix, genesis, app, Sequential).await
    }

    /// Like [`spawn_replay_gated_processing`], computing the digests of built blocks on
    /// `strategy`.
    async fn spawn_replay_gated_processing_with<T: Strategy>(
        context: &deterministic::Context,
        prefix: &str,
        genesis: &TestBlock,
        app: ReplayGatedApp,
        strategy: T,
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
            crate::stateful::db::Publisher::new(context).0,
        );
        let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
        let mut processing = Processing {
            context: ContextCell::new(context.child("processing")),
            mailbox: receiver,
            provider: (),
            strategy,
            marshal: marshal.mailbox.clone(),
            processor,
            deferred_verifications: Vec::new(),
        };
        let actor = spawn_cell!(processing.context, processing.run());
        (Mailbox::new(sender), marshal.mailbox, marshal.guards, actor)
    }

    /// Resolves once the actor has received every earlier message and handled marshal's replies
    /// to the requests those messages started. The actor and marshal each answer in order: the
    /// first fence shows that the actor has received the messages and sent their marshal requests,
    /// the marshal query that marshal has answered those requests, and the second fence that the
    /// actor has handled the answers.
    async fn await_marshal_replies<A>(
        mailbox: &Mailbox<deterministic::Context, A>,
        marshal: &MarshalMailbox<TestScheme, TestVariant>,
    ) where
        A: Application<
                deterministic::Context,
                Block = TestBlock,
                Context = <TestApp as Application<deterministic::Context>>::Context,
                Input = (),
            >,
    {
        processing_fence(mailbox).await;
        marshal.get_processed().await;
        processing_fence(mailbox).await;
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
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify_child"), child.context()),
                digested(child),
                parent_branch([digested(parent.clone())]),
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
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify_child"), child.context()),
                digested(child),
                parent_branch([digested(parent.clone())]),
            ));
            assert!(poll!(&mut verify).is_pending());
            await_marshal_replies(&mailbox, &marshal).await;
            assert!(poll!(&mut verify).is_pending());
            assert_eq!(process_calls.at(parent.height()), 1);

            // Cancelling the proposal leaves the replay running. Once the actor answers a later
            // database subscription it has observed the cancellation, and releasing the replay
            // answers the verification without processing the parent again.
            drop(proposal);
            processing_fence(&mailbox).await;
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
            processing_fence(&mailbox).await;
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
            processing_fence(&mailbox).await;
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

    /// Both verifications must reject the losing block, including the one that releases
    /// the winner's reconstruction before its batches are ready.
    #[test]
    fn shared_verification_answered_after_competing_finalization_votes_false() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let competing = TestBlock::child(&genesis, 2);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::new(block.height(), [gate]);
            let gates = app.gates.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "late-shared-verdict", &genesis, app).await;

            // Both verifications join one held processing of the block. Their answers are shared
            // futures, so the application can wait for one from inside the actor.
            let verify = |name: &'static str| {
                let mut verifier = mailbox.clone();
                let request = (context.child(name), block.context());
                let blocks = [digested(block.clone()), digested(genesis.clone())];
                async move { verify_with(&mut verifier, request, blocks).await }
                    .boxed()
                    .shared()
            };
            let (mut first, mut second) = (verify("first"), verify("second"));
            assert!(poll!(&mut first).is_pending());
            started
                .await
                .expect("the first verification must process the block");
            assert!(poll!(&mut second).is_pending());
            processing_fence(&mailbox).await;

            // The competing block's reconstruction is held until either verification is answered.
            let (reconstructing_tx, reconstructing) = oneshot::channel();
            gates
                .lock()
                .entry(competing.height())
                .or_default()
                .push_back(ApplicationGate {
                    started: reconstructing_tx,
                    release: futures::future::select(first.clone(), second.clone())
                        .map(|_| ())
                        .boxed(),
                });
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(competing), acknowledgement));
            reconstructing
                .await
                .expect("the competing block must be reconstructed");

            // The winner is already selected. Releasing its reconstruction must not
            // require either request to approve the competing block.
            release.send(()).expect("processing must remain held");
            assert_eq!([first.await, second.await], [false, false]);
            receipt.await.expect("competing block must be acknowledged");
            actor.abort();
            drop(guards);
        });
    }

    /// Finalizing a block whose processing a verification started reuses that processing. The
    /// block is processed once and never reconstructed.
    #[test]
    fn finalization_reuses_winning_execution() {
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
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify"), block.context()),
                digested(block.clone()),
                parent_branch([digested(genesis)]),
            ));
            assert!(poll!(&mut verify).is_pending());
            candidate_started
                .await
                .expect("verification must process the block");

            // Queue finalization before releasing the candidate. Whether the actor joins
            // the processing or finds its cached result, it must execute the block only once.
            let (acknowledgement, waiter) = Exact::handle();
            let mut waiter = Box::pin(waiter);
            let _ = mailbox.report(Update::Block(digested(block.clone()), acknowledgement));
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
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify"), child.context()),
                digested(child.clone()),
                parent_branch([digested(block.clone())]),
            ));
            assert!(poll!(&mut verify).is_pending());
            block_started
                .await
                .expect("recovery must process the block");

            // The block finalizes while its processing is held.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block.clone()), acknowledgement));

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
            actor.abort();
            drop(guards);
        });
    }

    /// A competing finalization does not wait for a request executing another block. Once that
    /// execution finishes, its result is stale and the request is rejected. A verification votes
    /// `false`, and a build on the block declines.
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

            // The competing block applies while the execution is still held.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(competing), acknowledgement));
            waiter.await.expect("competing block must be acknowledged");
            assert_eq!(capture_calls.load(Ordering::SeqCst), 1);
            assert!(poll!(&mut request).is_pending());

            // The parent was discarded while this execution was paused. Its result must be
            // rejected.
            release.send(()).unwrap();
            assert!(!request.await);
            actor.abort();
            drop(guards);
        });
    }

    /// A losing request that already reached execution has seen the whole path to the
    /// anchor. No peer needs to supply a discarded ancestor a second time.
    #[rstest::rstest]
    #[case::verify(Managed::Verify)]
    #[case::recover(Managed::Propose)]
    fn discarded_execution_does_not_fetch_missing_ancestors(#[case] kind: Managed) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::new(Height::new(4), [gate]);
            let (mut mailbox, marshal, _guards, actor) =
                spawn_replay_gated_processing(&context, "discarded-execution", &genesis, app).await;

            // Cache the losing fork through height 3, leaving height 2 out of marshal.
            let mut parent = genesis.clone();
            for view in 2..=4 {
                let child = TestBlock::child(&parent, view);
                assert!(
                    send_managed(
                        &context,
                        &mailbox,
                        Managed::Verify,
                        vec![digested(child.clone()), digested(parent)],
                    )
                    .await
                );
                parent = child;
            }

            // Recovery uses the cached parent. The gate proves
            // that this request already reached execution on the complete cached path.
            assert!(
                marshal
                    .verified(parent.context().round, digested(parent.clone()))
                    .await
            );
            let leaf = TestBlock::child(&parent, 5);
            let mut request = send_managed(
                &context,
                &mailbox,
                kind,
                vec![digested(leaf), digested(parent)],
            );
            assert!(poll!(&mut request).is_pending());
            started.await.unwrap();

            // The first finalization decides the fork, even if the provider never returns
            // its second block.
            let (ack, receipt) = Exact::handle();
            let winner = TestBlock::child(&genesis, 1);
            let _ = mailbox.report(Update::Block(digested(winner), ack));
            receipt.await.unwrap();
            release.send(()).unwrap();
            await_marshal_replies(&mailbox, &marshal).await;
            assert_eq!(poll!(&mut request), Poll::Ready(false));
            actor.abort();
        });
    }

    /// A fork from the applied databases that is still creating its batches when a competing block
    /// applies is refused, so the block is never processed on the winner's state.
    #[test]
    fn fork_from_anchor_is_refused_after_competing_finalization() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let winner = TestBlock::child(&genesis, 2);
            let height = block.height();
            let app = ReplayGatedApp::new(height, []);
            let process_calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "fork-gate", &genesis, app).await;

            // The verification forks from the anchor and parks while creating its batches.
            let (forking, release) = TestDb::gate_next_new_batch();
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify"), block.context()),
                digested(block),
                parent_branch([digested(genesis)]),
            ));
            assert!(poll!(&mut verify).is_pending());
            forking
                .await
                .expect("verification must fork from the anchor");

            // The competing block applies, and the parked fork then finds the anchor moved.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            receipt.await.expect("winner must be acknowledged");
            release.send(()).unwrap();
            assert!(!verify.await);

            // Only the winner's reconstruction processed a block at this height.
            assert_eq!(process_calls.at(height), 1);
            actor.abort();
            drop(guards);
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
                first_verifier
                    .verify(
                        (context.child("verify_first"), first.context()),
                        digested(first.clone()),
                        parent_branch([digested(genesis)]),
                    )
                    .await
            );
            let (block, parent) = if recover_parent {
                (tip.clone(), losing.clone())
            } else {
                (losing.clone(), first.clone())
            };
            let mut losing_verifier = mailbox.clone();
            let mut verify_losing = Box::pin(losing_verifier.verify(
                (context.child("verify_losing"), block.context()),
                digested(block),
                parent_branch([digested(parent)]),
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

    /// Finalization reuses the state of a parent's shared execution. The original verification
    /// accepts the parent, and the waiting build caches a child of it.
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

            // The parent finalizes while its shared execution is held, and finalization reuses
            // that execution's state.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent.clone()), acknowledgement));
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
                mailbox
                    .verify(
                        (context.child("verify_built"), built.context()),
                        digested(built.clone()),
                        parent_branch([digested(parent)]),
                    )
                    .await
            );
            assert_eq!(process_calls.at(built.height()), 0);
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
                !mailbox
                    .verify(
                        (context.child("verify_child"), child.context()),
                        digested(child.clone()),
                        parent_branch([digested(parent.clone())]),
                    )
                    .await
            );
            assert_eq!(process_calls.at(parent.height()), 1);
            assert_eq!(process_calls.at(child.height()), 0);
            actor.abort();
            drop(guards);
        });
    }

    #[test]
    fn conflicting_processed_block_is_rejected() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut mailbox, control, _subscriber, _marshal, actor) =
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
                !mailbox
                    .verify(
                        (context.child("verify"), conflicting.context()),
                        digested(conflicting),
                        parent_branch([digested(genesis)]),
                    )
                    .await,
                "conflicting block at the processed height must be rejected",
            );
            actor.abort();
        });
    }

    /// A parked build holds back neither an active verification nor a message received after it.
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
                spawn_application(&context, "propose-verify", app).await;

            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let mut verifier = mailbox.clone();
            let verify_genesis = genesis.clone();
            let consensus_context = block.context();
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify"), consensus_context),
                digested(block),
                parent_branch([digested(verify_genesis)]),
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

            // The actor handles a message received after the build started.
            processing_fence(&subscriber).await;

            // The active verification answers while the proposal remains held.
            verify_release
                .send(())
                .expect("verification should remain active");
            assert!(verify.await);
            assert!(poll!(&mut proposal).is_pending());

            proposal_release
                .send(())
                .expect("proposal should remain active");
            assert!(proposal.await.is_none());
            actor.abort();
        });
    }

    #[test]
    fn interrupted_verification_has_no_verdict() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Interrupt the first candidate's storage call while the actor stays live.
            let (called, entered) = oneshot::channel();
            let called = Mutex::new(Some(called));
            let app = TestApp::default().with_process_hook(move || {
                if let Some(called) = called.lock().take() {
                    called.send(()).unwrap();
                    return Err(qmdb::Error::<mmr::Family>::Runtime(RuntimeError::Aborted).into());
                }
                Ok(())
            });
            let (mut mailbox, _marshal, actor) =
                spawn_application(&context, "interrupted-verify", app).await;
            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let mut caller = mailbox.clone();
            let mut verify = Box::pin(caller.verify(
                (context.child("first"), first.context()),
                digested(first),
                parent_branch([digested(genesis.clone())]),
            ));
            assert!(poll!(&mut verify).is_pending());
            entered.await.unwrap();

            // The next candidate is rejected. Only its caller receives a verdict.
            let second = TestBlock::child(&genesis, 2);
            let valid = mailbox
                .verify(
                    (context.child("second"), second.context()),
                    digested(second),
                    parent_branch([digested(genesis)]),
                )
                .await;
            assert!(!valid);
            assert!(poll!(&mut verify).is_pending());
            drop(verify);
            actor.abort();
        });
    }

    #[rstest::rstest]
    #[case::closed(|| RuntimeError::Closed)]
    #[case::aborted(|| RuntimeError::Aborted)]
    #[case::failed(|| RuntimeError::ReadFailed)]
    fn interrupted_finalized_read(#[case] error: fn() -> RuntimeError) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // A real read error can arrive in the same poll that signals shutdown.
            let stop = context.child("stop");
            let app = TestApp::default().with_process_hook(move || {
                if !error().is_closed_or_aborted() {
                    let _ = stop.child("signal").stop(0, None).now_or_never();
                }
                Err(qmdb::Error::<mmr::Family>::Journal(journal::Error::Runtime(error())).into())
            });
            let control = FlushControl::default();
            let databases = Single::from(TestDb::gated(control.clone()));
            let (mut mailbox, _guards, processing) =
                application_processing(&context, "finalize-read", app, databases).await;
            let (ack, receipt) = Exact::handle();
            let block = TestBlock::child(&TestBlock::new(0, 0), 1);
            let _ = mailbox.report(Update::Block(digested(block), ack));

            // Neither exit may apply the block or acknowledge it to Marshal.
            let result = std::panic::AssertUnwindSafe(processing.run())
                .catch_unwind()
                .await;
            assert_eq!(control.applied.load(Ordering::Relaxed), 0);
            assert!(receipt.await.is_err());
            if error().is_closed_or_aborted() {
                result.expect("interruption must stop processing quietly");
            } else {
                let failure = result.expect_err("a failed read must stop the owner");
                let message = failure.downcast_ref::<String>().unwrap();
                assert!(
                    message.contains("journal error: runtime error: read failed"),
                    "{message}"
                );
            }
        });
    }

    #[rstest::rstest]
    #[case::build(true)]
    #[case::verify(false)]
    #[should_panic(expected = "storage failure: injected")]
    fn execution_failure_during_shutdown(#[case] build: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Signal shutdown during the application call, after the actor chose to poll it.
            let stop = context.child("stop");
            let fail = move || {
                let _ = stop.child("signal").stop(0, None).now_or_never();
                Err(ExecutionError::Fatal("injected".into()))
            };
            let app = if build {
                TestApp::default().with_build_hook(fail)
            } else {
                TestApp::default().with_process_hook(fail)
            };
            let (mut mailbox, _guards, processing) =
                application_processing(&context, "execution-failure", app, test_databases()).await;

            // Keep the request alive until the actor observes the failure.
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let request = (context.child("request"), block.context());
            if build {
                let mut proposal =
                    Box::pin(mailbox.propose(request, parent_branch([digested(genesis)]), ()));
                assert!(poll!(&mut proposal).is_pending());
                processing.run().await;
            } else {
                let mut verification = Box::pin(mailbox.verify(
                    request,
                    digested(block),
                    parent_branch([digested(genesis)]),
                ));
                assert!(poll!(&mut verification).is_pending());
                processing.run().await;
            }
        });
    }

    #[rstest::rstest]
    #[case::closed(RuntimeError::Closed)]
    #[case::aborted(RuntimeError::Aborted)]
    #[should_panic(expected = "floor prefetch failed")]
    #[case::failed(RuntimeError::ReadFailed)]
    fn floor_prefetch_error_stops_processing(#[case] error: RuntimeError) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Hold the block's sync open while the floor read runs.
            let (mut mailbox, control, _subscriber, _marshal, actor) =
                spawn_processing(&context, "prefetch-error", None).await;
            let (release, read) = oneshot::channel();
            *control.prefetch.lock() = Some(Handle::from_receiver(read));
            let block = TestBlock::child(&TestBlock::new(0, 0), 1);
            let (ack, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block), ack));
            control.prefetched_at_least(1).await;
            let _flush = control.next_flush().await;

            // An interruption stops processing without acknowledging the block.
            release.send(Err(error)).unwrap();
            actor.await.unwrap();
            assert!(waiter.await.is_err());
        });
    }

    /// A floor prefetch that a verification starts while a proposal builds runs before the build
    /// finishes.
    #[test]
    fn floor_prefetch_runs_while_proposal_builds() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (verify_gate, _, verify_release) = application_gate();
            verify_release
                .send(())
                .expect("verification gate must be open");
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let (mut mailbox, control, _subscriber, _marshal, actor) = spawn_processing_with_gates(
                &context,
                "propose-prefetch",
                None,
                VecDeque::from([verify_gate]),
                Some(proposal_gate),
                NZUsize!(1),
            )
            .await;
            let mut verifier = mailbox.clone();

            let genesis = TestBlock::new(0, 0);
            let mut proposal = Box::pin(mailbox.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&genesis, 2).context(),
                ),
                parent_branch([digested(genesis.clone())]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            proposal_started.await.expect("proposal should start");

            // Verifying a block starts the prefetch of its children's floors.
            let block = TestBlock::child(&genesis, 1);
            assert!(
                verifier
                    .verify(
                        (context.child("verify"), block.context()),
                        digested(block),
                        parent_branch([digested(genesis)]),
                    )
                    .await
            );
            control.prefetched_at_least(1).await;

            proposal_release
                .send(())
                .expect("proposal should remain active");
            let _ = proposal.await;
            actor.abort();
        });
    }

    /// A ready verification starts processing its child before the actor drains the queue.
    #[test]
    fn ready_verification_advances_before_ingress_is_drained() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            const BACKLOG: usize = 16;

            // Check the last queued input when the child starts processing.
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&block, 2);
            let (send_last, last) = oneshot::channel::<Arc<AncestrySlot<TestBlock>>>();
            let (block_gate, block_started, block_release) = application_gate();
            let (child_entered, _child_started) = oneshot::channel();
            let (record_queued, queued_at_start) = oneshot::channel();
            let child_gate = ApplicationGate {
                started: child_entered,
                release: Box::pin(async move {
                    let _ = record_queued.send(last.await.unwrap().lock().is_some());
                }),
            };
            let app = ReplayGatedApp::new(block.height(), [block_gate])
                .with_gates(child.height(), [child_gate]);
            let (mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "ready-work", &genesis, app).await;

            // The block's processing is held, and the child's verification waits for it.
            let mut verify_block = send_managed(
                &context,
                &mailbox,
                Managed::Verify,
                vec![digested(block.clone()), digested(genesis)],
            );
            assert!(poll!(&mut verify_block).is_pending());
            block_started.await.expect("verification must start");
            let mut verify_child = send_managed(
                &context,
                &mailbox,
                Managed::Verify,
                vec![digested(child), digested(block.clone())],
            );
            assert!(poll!(&mut verify_child).is_pending());
            await_marshal_replies(&mailbox, &marshal).await;

            // Admission takes the input synchronously. A nonempty last slot
            // proves the actor has not drained the backlog, even if some jobs
            // have yet to receive their first poll.
            let queued: Vec<_> = (0..BACKLOG)
                .map(|_| {
                    mailbox.enqueue_verification(
                        Span::none(),
                        digested(TestBlock::child(&block, 3)),
                        fixtures::ancestry(digested(block.clone())),
                    )
                })
                .collect();
            let tail = queued.last().unwrap().0.clone();
            assert!(tail.lock().is_some());
            assert!(send_last.send(tail).is_ok());

            // The released verification answers and its child starts before the loop has
            // received the whole backlog.
            block_release
                .send(())
                .expect("verification must remain active");
            let still_queued = queued_at_start.await.expect("child processing must start");
            assert!(
                still_queued,
                "ready verification must advance before ingress is drained",
            );
            assert!(verify_block.await);
            assert!(verify_child.await);

            drop(queued);
            actor.abort();
            drop(guards);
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
                spawn_application(&context, "propose-new-verify", app).await;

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
            let mut verify = Box::pin(mailbox.verify(
                (context.child("verify"), consensus_context),
                digested(block),
                parent_branch([digested(genesis)]),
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

    /// Application tasks spawned by builds, both the total started and the number still running.
    fn application_tasks(context: &deterministic::Context) -> (u64, u64) {
        let count = |metric: &str| {
            context
                .encode()
                .lines()
                .filter(|line| line.starts_with(metric) && line.contains("build_application"))
                .map(|line| {
                    line.rsplit(' ')
                        .next()
                        .and_then(|value| value.parse::<u64>().ok())
                        .expect("task metric must be an integer")
                })
                .sum()
        };
        (
            count("runtime_tasks_spawned_total"),
            count("runtime_tasks_running"),
        )
    }

    /// The application call of a build runs in a task of its own, spawned under the actor, and
    /// that task ends with the call. The loop handles a message while the task is parked.
    #[test]
    fn build_runs_the_application_in_its_own_task() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (gate, started, release) = application_gate();
            let (mailbox, _control, _subscriber, _marshal, actor) = spawn_processing_with_gates(
                &context,
                "build-task",
                None,
                VecDeque::new(),
                Some(gate),
                NZUsize!(1),
            )
            .await;
            assert_eq!(application_tasks(&context), (0, 0));

            // A build on genesis parks inside the application, in its task.
            let genesis = TestBlock::new(0, 0);
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&genesis, 1).context(),
                ),
                parent_branch([digested(genesis)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            started.await.expect("the build must start");
            assert_eq!(application_tasks(&context), (1, 1));
            processing_fence(&mailbox).await;

            // The task ends once the call returns.
            release.send(()).expect("the build must still be parked");
            assert!(proposal.await.is_none());
            while application_tasks(&context) != (1, 0) {
                reschedule().await;
            }
            actor.abort();
        });
    }

    /// The build carries its tracing span into the application and supervises its own helpers.
    #[rstest::rstest]
    #[case::prepare(Managed::Prepare, "stateful.actor.prepare")]
    #[case::propose(Managed::Propose, "stateful.actor.propose")]
    fn build_task_context(#[case] request: Managed, #[case] expected_span: &str) {
        let _tracing = tracing::subscriber::set_default(tracing_subscriber::Registry::default());
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Park the build after it receives its runtime context.
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp {
                proposal_gate: Arc::new(Mutex::new(Some(gate))),
                ..ReplayGatedApp::new(Height::new(1), [])
            };
            let observed = app.build_context.clone();
            let (mailbox, _guards, processing) =
                application_processing(&context, "build-helper", app, test_databases()).await;
            let mut actor = Box::pin(processing.run());
            let genesis = TestBlock::new(0, 0);
            let round = TestBlock::child(&genesis, 1).context().round.to_string();
            let caller = context.child("caller").spawn(move |caller| async move {
                send_managed(&caller, &mailbox, request, vec![digested(genesis)]).await
            });
            select! {
                result = started => result.expect("build must start"),
                _ = &mut actor => panic!("build must start before the actor exits"),
            }

            // Stop the caller without giving the actor a turn to abort the build.
            caller.abort();
            assert!(caller.await.is_err());
            let (build, span) = observed
                .lock()
                .take()
                .expect("build must record its context");
            let helper = build.child("helper").spawn(|_| async {});
            helper.await.expect("build helpers must stay live");
            assert!(build.name().attributes.contains(&("round".into(), round)));
            assert_eq!(span.metadata().unwrap().name(), expected_span);

            // Let the actor observe the closed mailbox and finish.
            release.send(()).expect("build must still be waiting");
            actor.await;
        });
    }

    /// On a multithreaded runtime, the actor applies and acknowledges a finalized block
    /// while the application builds without yielding.
    #[test]
    fn spinning_build_does_not_hold_the_actor() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            // The build reports that it entered the application, then spins until released.
            let (entered, started) = oneshot::channel();
            let entered = Mutex::new(Some(entered));
            let release = Arc::new(AtomicBool::new(false));
            let app = TestApp::default().with_build_hook({
                let release = release.clone();
                move || {
                    if let Some(entered) = entered.lock().take() {
                        let _ = entered.send(());
                    }
                    while !release.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    Ok(())
                }
            });
            let (mut mailbox, _marshal, actor) =
                spawn_application(&context, "spinning-build", app).await;
            let genesis = TestBlock::new(0, 0);
            let mut proposer = mailbox.clone();
            let proposal_context = (
                context.child("propose"),
                TestBlock::child(&genesis, 2).context(),
            );
            let parent = digested(genesis.clone());
            let proposal = context.child("proposer").spawn(move |_| async move {
                proposer
                    .propose(proposal_context, parent_branch([parent]), ())
                    .await
            });
            started.await.expect("the build must start");

            // A finalized block is applied and acknowledged while the build spins. The deadline
            // only ends a run in which the spinning build holds the actor.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::child(&genesis, 1)),
                acknowledgement,
            ));
            let acknowledged = select! {
                receipt = receipt => receipt.is_ok(),
                _ = context.sleep(Duration::from_secs(30)) => false,
            };
            release.store(true, Ordering::Release);
            assert!(
                acknowledged,
                "the block must be acknowledged while the build spins",
            );
            assert!(proposal.await.expect("the proposer must finish").is_none());
            actor.abort();
        });
    }

    /// A caught child panic still takes down the actor if the caller leaves before
    /// the actor observes the completed task.
    #[rstest::rstest]
    #[case::retained(false, false)]
    #[case::left(true, false)]
    #[case::last_sender(true, true)]
    fn caller_drop_does_not_hide_completed_build_panic(
        #[case] cancelled: bool,
        #[case] close: bool,
    ) {
        let runner =
            deterministic::Runner::new(deterministic::Config::new().with_catch_panics(true));
        runner.start(|context| async move {
            let (started, entered) = oneshot::channel();
            let started = Mutex::new(Some(started));
            let app = TestApp::default().with_build_hook(move || {
                started.lock().take().unwrap().send(()).unwrap();
                panic!("injected build panic");
            });
            let (mut mailbox, _guards, processing) =
                application_processing(&context, "build-failure", app, test_databases()).await;

            // Stop polling the actor as soon as the child has panicked.
            let mut actor = Box::pin(std::panic::AssertUnwindSafe(processing.run()).catch_unwind());
            let genesis = TestBlock::new(0, 0);
            let mut proposal = Box::pin(mailbox.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&genesis, 1).context(),
                ),
                parent_branch([digested(genesis)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            select! {
                _ = entered => {},
                _ = &mut actor => panic!("build must start before the actor exits"),
            }
            assert_eq!(application_tasks(&context), (1, 0));

            // The actor must surface the completed failure whichever caller remains.
            if cancelled {
                drop(proposal);
                if close {
                    drop(mailbox);
                }
            }
            assert!(
                matches!(poll!(&mut actor), Poll::Ready(Err(_))),
                "actor must surface a completed application panic"
            );
        });
    }

    #[derive(Clone, Copy)]
    enum BuildRace {
        Idle,
        Interrupted,
        Durable,
        NextBlock,
    }

    /// A fatal error or panic stops the actor before it applies or acknowledges
    /// another block, even while the build task is still dropping its clone.
    #[rstest::rstest]
    #[case::idle(BuildRace::Idle)]
    #[case::interrupted(BuildRace::Interrupted)]
    #[case::durable(BuildRace::Durable)]
    #[case::next_block(BuildRace::NextBlock)]
    fn build_failure_during_clone_cleanup(
        #[case] race: BuildRace,
        #[values(false, true)] panics: bool,
    ) {
        let config = commonware_runtime::tokio::Config::new().with_catch_panics(true);
        commonware_runtime::tokio::Runner::new(config).start(|context| async move {
            // Hold the build until the actor reaches the selected wait, then hold its cleanup.
            let (building, running) = oneshot::channel();
            let (fail, wait) = std::sync::mpsc::channel();
            let build = Mutex::new(Some((building, wait)));
            let (started, entered) = oneshot::channel();
            let (release, gate) = std::sync::mpsc::channel();
            let cleanup = Mutex::new(Some((started, gate)));
            let app = TestApp::default()
                .with_build_hook(move || {
                    let (building, wait) = build.lock().take().unwrap();
                    building.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(30)).unwrap();
                    assert!(!panics, "injected build panic");
                    Err(ExecutionError::Fatal("failure before cleanup".into()))
                })
                .with_build_cleanup(move || {
                    let (started, gate) = cleanup
                        .lock()
                        .take()
                        .expect("only one proposal must enter cleanup");
                    started.send(()).unwrap();
                    gate.recv_timeout(Duration::from_secs(30))
                        .expect("actor must exit without waiting for cleanup");
                });
            let control = FlushControl::default();
            let databases = Single::from(TestDb::gated(control.clone()));
            let (mut mailbox, _guards, processing) =
                application_processing(&context, "build-cleanup", app, databases).await;
            let mut actor = Box::pin(std::panic::AssertUnwindSafe(processing.run()).catch_unwind());

            // Hold the first flush and propose on its applied state.
            let one = TestBlock::child(&TestBlock::new(0, 0), 1);
            let two = TestBlock::child(&one, 2);
            let (ack, mut receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(one.clone()), ack));
            let flush = select! {
                release = control.next_flush() => release,
                _ = &mut actor => panic!("flush must start before the actor exits"),
            };
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (context.child("propose"), two.context()),
                parent_branch([digested(one)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            select! {
                result = running => result.unwrap(),
                _ = &mut actor => panic!("build must start before the actor exits"),
            }

            // In the idle case only the failure can wake the actor.
            let mut entered = entered;
            fail.send(()).unwrap();
            if !matches!(race, BuildRace::Idle) {
                (&mut entered).await.unwrap();
            }
            match race {
                BuildRace::Idle => {}
                BuildRace::Interrupted => drop(flush),
                BuildRace::Durable => flush.send(Ok(())).unwrap(),
                BuildRace::NextBlock => {
                    let (ack, _waiter) = Exact::handle();
                    let _ = mailbox.report(Update::Block(digested(two), ack));
                    flush.send(Ok(())).unwrap();
                }
            }
            let result = select! {
                _ = context.sleep(Duration::from_secs(3)) => None,
                result = &mut actor => Some(result),
                _ = &mut receipt => None,
            };
            if matches!(race, BuildRace::Idle) {
                entered.await.unwrap();
            }
            release.send(()).expect("worker must still be in cleanup");

            // Neither the pending acknowledgement nor a new apply may pass the failure.
            assert_eq!(control.applied.load(Ordering::Relaxed), 1);
            let result = result.expect("actor must stop before acknowledging another block");
            assert!(receipt.await.is_err());
            assert!(proposal.await.is_none());
            let error = result.expect_err("actor must surface the application failure");
            let message = error
                .downcast_ref::<String>()
                .expect("build failure must carry a message");
            let expected = if panics {
                "application panicked"
            } else {
                "failure before cleanup"
            };
            assert!(message.contains(expected), "{message}");
        });
    }

    /// An interrupted storage call cancels receipts. The actor still owns a build
    /// failure it has already recorded.
    #[rstest::rstest]
    #[case::flush(false)]
    #[case::prefetch(true)]
    fn interrupted_storage_observes_completed_build(
        #[case] prefetch: bool,
        #[values(true, false)] fatal: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // The actor polls the application only through the child handle.
            let (started, entered) = oneshot::channel();
            let started = Mutex::new(Some(started));
            let app = TestApp::default().with_build_hook(move || {
                started.lock().take().unwrap().send(()).unwrap();
                if fatal {
                    return Err(ExecutionError::Fatal("injected build failure".into()));
                }
                Ok(())
            });
            let control = FlushControl::default();
            let (interrupt, read) = oneshot::channel();
            *control.prefetch.lock() = Some(Handle::from_receiver(read));
            let databases = Single::from(TestDb::gated(control.clone()));
            let (mut mailbox, _guards, processing) =
                application_processing(&context, "build-flush", app, databases).await;
            let mut actor = Box::pin(std::panic::AssertUnwindSafe(processing.run()).catch_unwind());

            // Hold a flush at height 1, then park a verification with a live caller.
            let one = TestBlock::child(&TestBlock::new(0, 0), 1);
            let two = TestBlock::child(&one, 2);
            let (ack, mut receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(one.clone()), ack));
            let release = select! {
                release = control.next_flush() => release,
                _ = &mut actor => panic!("flush must start before the actor exits"),
            };
            let Parked {
                request: mut waiting,
                mut acquired,
                ..
            } = Parked::verification(&mailbox, context.child("verify"));
            assert!(poll!(&mut waiting).is_pending());

            // Let the build settle before interrupting either storage call.
            let mut proposal = Box::pin(mailbox.propose(
                (context.child("propose"), two.context()),
                parent_branch([digested(one)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            select! {
                _ = entered => {},
                _ = &mut actor => panic!("build must start before the actor exits"),
            }
            assert_eq!(application_tasks(&context), (1, 0));
            assert!(matches!(poll!(&mut acquired), Poll::Ready(Ok(()))));
            assert!(poll!(&mut receipt).is_pending());
            if prefetch {
                interrupt.send(Err(RuntimeError::Closed)).unwrap();
            } else {
                drop(release);
            }

            // Only the completed application failure can take down the actor.
            let result = actor.await;
            assert!(receipt.await.is_err());
            if fatal {
                let error = result.expect_err("actor must surface the completed failure");
                let message = error
                    .downcast_ref::<String>()
                    .expect("build failure must carry a message");
                assert!(message.contains("injected build failure"), "{message}");
            } else {
                result.expect("an interrupted storage call must stop cleanly");
            }
        });
    }

    /// A build whose caller leaves while its block digest is being computed caches nothing, even
    /// if the digest is ready by the time the actor looks at the build again.
    #[rstest::rstest]
    #[case::paused(false)]
    #[case::inline(true)]
    fn build_cancelled_during_digest_caches_nothing(#[case] inline: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let app = ReplayGatedApp::new(Height::new(1), []);
            let process_calls = app.process_calls.clone();
            let (entered, started) = oneshot::channel();
            let (release, gate) = oneshot::channel::<Option<PendingRequest>>();
            let strategy = GatedStrategy::new(async move {
                let _ = entered.send(());
                drop(gate.await);
            });
            let (mut mailbox, _marshal, guards, actor) = spawn_replay_gated_processing_with(
                &context,
                "cancelled-digest",
                &genesis,
                app,
                strategy,
            )
            .await;

            // The caller stays alive until hashing begins.
            let mut build = send_managed(
                &context,
                &mailbox,
                Managed::Propose,
                vec![digested(genesis.clone())],
            );
            assert!(poll!(&mut build).is_pending());
            if inline {
                // Drop the caller inside the digest job, without yielding to the actor.
                assert!(release.send(Some(build)).is_ok());
                started.await.unwrap();
            } else {
                // Leave while the digest job is pending, then let it finish.
                started.await.unwrap();
                drop(build);
                let _ = release.send(None);
            }
            processing_fence(&mailbox).await;

            // A fresh verification must process the uncached block.
            let built = TestBlock::child(&genesis, 9);
            assert!(
                mailbox
                    .verify(
                        (context.child("verify_built"), built.context()),
                        digested(built.clone()),
                        parent_branch([digested(genesis)]),
                    )
                    .await
            );
            assert_eq!(process_calls.at(built.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    /// A build cancelled by its caller ends at once. Its application call is dropped with the
    /// batches it holds, and so is the application clone it ran on. The actor keeps serving.
    #[test]
    fn cancelled_build_releases_its_work() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let (proposal_gate, proposal_started, mut proposal_release) = application_gate();
            let app = ReplayGatedApp {
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                ..ReplayGatedApp::new(Height::new(1), [])
            };
            let instances = Arc::downgrade(&app.instances);
            let (mut mailbox, _marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "cancelled-build", &genesis, app).await;

            // Once the loop runs, the actor holds its own instance and the template that
            // processing calls and builds clone.
            processing_fence(&mailbox).await;
            let idle = instances.strong_count();

            // A build on genesis parks inside the application, on a clone of its own.
            let mut proposal = send_managed(
                &context,
                &mailbox,
                Managed::Propose,
                vec![digested(genesis.clone())],
            );
            assert!(poll!(&mut proposal).is_pending());
            proposal_started.await.expect("the build must start");
            assert_eq!(instances.strong_count(), idle + 1);

            // Cancelling drops the application call, which holds the batches, and then the clone.
            drop(proposal);
            proposal_release.closed().await;
            while instances.strong_count() != idle {
                reschedule().await;
            }

            // The actor still applies a finalized block.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::child(&genesis, 1)),
                acknowledgement,
            ));
            waiter
                .await
                .expect("finalized block must be acknowledged after the cancellation");
            actor.abort();
            drop(guards);
        });
    }

    /// A build whose branch lost while it was parked returns state the cache refuses, because a
    /// finalization discarded the build's parent. The proposal declines and nothing is cached.
    #[rstest::rstest]
    #[case::prepare(Managed::Prepare)]
    #[case::propose(Managed::Propose)]
    fn build_on_losing_branch_is_refused_by_the_cache(#[case] build: Managed) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let winner = TestBlock::child(&genesis, 2);
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let app = ReplayGatedApp {
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                ..ReplayGatedApp::new(Height::new(1), [])
            };
            let process_calls = app.process_calls.clone();
            let (mut mailbox, _marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "refused-build", &genesis, app).await;

            // The parent's state is cached, and a build on it parks inside the application.
            let blocks = vec![digested(parent.clone()), digested(genesis.clone())];
            assert!(send_managed(&context, &mailbox, Managed::Verify, blocks.clone()).await);
            let mut build = send_managed(&context, &mailbox, build, blocks);
            assert!(poll!(&mut build).is_pending());
            proposal_started.await.expect("the build must start");

            // A competing block is finalized and acknowledged while the build is parked. It
            // discards the parent's state.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            waiter
                .await
                .expect("competing block must be acknowledged during the build");

            // The released build returns a block, and the cache refuses its state.
            proposal_release
                .send(())
                .expect("the build must still be parked");
            assert!(!build.await, "a build on a losing branch must decline");

            // A direct verification could reject the built block by its parent alone.
            // A child would run if the losing build had leaked state into the cache.
            let built = TestBlock::child(&parent, 9);
            let child = TestBlock::child(&built, 10);
            assert!(
                !mailbox
                    .verify(
                        (context.child("verify_child"), child.context()),
                        digested(child.clone()),
                        parent_branch([digested(built)]),
                    )
                    .await
            );
            assert_eq!(process_calls.at(child.height()), 0);
            actor.abort();
            drop(guards);
        });
    }

    /// A build whose parent is finalized while it is parked still succeeds, since the parent
    /// became the branch anchor, and its state is cached.
    #[rstest::rstest]
    #[case::prepare(Managed::Prepare)]
    #[case::propose(Managed::Propose)]
    fn build_completes_after_its_parent_is_finalized(#[case] build: Managed) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let app = ReplayGatedApp {
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                ..ReplayGatedApp::new(Height::new(1), [])
            };
            let (process_calls, finalized_calls) =
                (app.process_calls.clone(), app.finalized_calls.clone());
            let (mut mailbox, _marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "finalized-parent", &genesis, app).await;

            // The parent's state is cached, and a build on it parks inside the application.
            let blocks = vec![digested(parent.clone()), digested(genesis)];
            assert!(send_managed(&context, &mailbox, Managed::Verify, blocks.clone()).await);
            let mut build = send_managed(&context, &mailbox, build, blocks);
            assert!(poll!(&mut build).is_pending());
            proposal_started.await.expect("the build must start");

            // The parent is finalized from its cached state while the build is parked.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent.clone()), acknowledgement));
            waiter
                .await
                .expect("the parent must be acknowledged during the build");
            assert_eq!(finalized_calls.at(parent.height()), 0);

            // The released build completes on the finalized parent.
            proposal_release
                .send(())
                .expect("the build must still be parked");
            assert!(
                build.await,
                "the build must complete on its finalized parent"
            );

            // The build cached the state of its block.
            let built = TestBlock::child(&parent, 9);
            assert!(
                mailbox
                    .verify(
                        (context.child("verify_built"), built.context()),
                        digested(built.clone()),
                        parent_branch([digested(parent)]),
                    )
                    .await
            );
            assert_eq!(process_calls.at(built.height()), 0);
            actor.abort();
            drop(guards);
        });
    }

    /// A verification of a block that descends from a block being built does not wait for the
    /// build. It processes the block being built as a candidate, and the build then finds that
    /// state cached.
    #[test]
    fn verification_of_descendant_proceeds_during_build() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let built = TestBlock::child(&genesis, 9);
            let child = TestBlock::child(&built, 3);
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let app = ReplayGatedApp {
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                ..ReplayGatedApp::new(Height::new(1), [])
            };
            let process_calls = app.process_calls.clone();
            let (mut mailbox, _marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "descendant-of-build", &genesis, app).await;

            // The build of the block parks inside the application.
            let mut build = send_managed(
                &context,
                &mailbox,
                Managed::Propose,
                vec![digested(genesis.clone())],
            );
            assert!(poll!(&mut build).is_pending());
            proposal_started.await.expect("the build must start");

            // A verification of the block's child processes the block and then the child.
            assert!(
                mailbox
                    .verify(
                        (context.child("verify_child"), child.context()),
                        digested(child.clone()),
                        parent_branch([digested(built.clone()), digested(genesis),]),
                    )
                    .await
            );
            assert_eq!(process_calls.at(built.height()), 1);
            assert_eq!(process_calls.at(child.height()), 1);

            // The released build answers with the block, whose state is already cached.
            proposal_release
                .send(())
                .expect("the build must still be parked");
            assert!(build.await, "the build must complete");
            assert_eq!(process_calls.at(built.height()), 1);
            actor.abort();
            drop(guards);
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
                crate::stateful::db::Publisher::new(&context).0,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox.clone(),
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());
            let mailbox = Mailbox::new(sender);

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
            assert!(proposal.await.is_none(), "incomplete ancestry must decline");
            actor.abort();
            let _ = actor.await;
        });
    }

    /// A handoff build holds back neither the certification of its own parent nor a finalization.
    /// The build parks inside the application, a finalization report arrives ahead of the
    /// parent's verification, and both complete while the build is parked.
    #[test]
    fn parent_certifies_and_ancestor_finalizes_during_handoff_build() {
        // The runner budget is only a hang guard. The build stays parked until the parent
        // certifies, so a verification or finalization that waited for the build would never
        // complete.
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
                crate::stateful::db::Publisher::new(&context).0,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox.clone(),
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());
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
            let mut verify_outgoing = Box::pin(verifier.verify(
                (context.child("outgoing"), outgoing.context()),
                digested(outgoing.clone()),
                parent_branch([digested(genesis.clone())]),
            ));
            assert!(poll!(&mut verify_outgoing).is_pending());
            outgoing_started
                .await
                .expect("outgoing verification should start");
            outgoing_release
                .send(())
                .expect("outgoing verification should remain active");
            assert!(verify_outgoing.await);

            // The handoff build on the uncertified parent processes the parent and then parks
            // inside the application.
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

            // The outgoing block is finalized and acknowledged while the build is parked.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(outgoing.clone()), acknowledgement));
            waiter
                .await
                .expect("finalization must be acknowledged during the build");

            // The parent verifies and certifies from its processed state, still during the build.
            let parent_history = History::anchored([genesis.digest(), outgoing.digest()]);
            let optimistic =
                deferred.verify(parent.context(), parent.digest(), parent_history.clone());
            assert_eq!(optimistic.await, Ok(true));
            let certify = deferred.certify(parent.context().round, parent.digest(), parent_history);
            assert_eq!(certify.await, Ok(true));
            assert!(poll!(&mut handoff).is_pending());

            // The build ends once released.
            proposal_release
                .send(())
                .expect("handoff build should remain active");
            assert!(handoff.await.expect("handoff should resolve").is_wait());
            actor.abort();
            let _ = actor.await;
            marshal.abort().await;
        });
    }

    /// Messages received while a build is parked are handled in mailbox order.
    #[test]
    fn messages_keep_mailbox_order_during_build() {
        // The runner budget is only a hang guard. The build stays parked for the whole test, so
        // a message waiting for it would never be handled.
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let second = TestBlock::child(&first, 2);
            let (proposal_gate, proposal_started, proposal_release) = application_gate();
            let (apply_gate, apply_started, apply_release) = application_gate();
            let applied_finalizations: Arc<Mutex<Vec<Height>>> = Arc::default();
            let app = ReplayGatedApp {
                proposal_gate: Arc::new(Mutex::new(Some(proposal_gate))),
                applied_finalizations: applied_finalizations.clone(),
                ..ReplayGatedApp::new(second.height(), [apply_gate])
            };
            let (mut mailbox, _marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "build-order", &genesis, app).await;

            // A build on genesis parks inside the application.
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

            // Two finalizations arrive, each followed by a marker.
            let (acknowledgement, first_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(first), acknowledgement));
            let first_subscriber = mailbox.clone();
            let mut first_marker = Box::pin(first_subscriber.subscribe_databases());
            assert!(poll!(&mut first_marker).is_pending());
            let (acknowledgement, second_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(second), acknowledgement));
            let second_subscriber = mailbox.clone();
            let mut second_marker = Box::pin(second_subscriber.subscribe_databases());
            assert!(poll!(&mut second_marker).is_pending());

            // Reconstructing the second finalized block holds the actor between the two markers.
            apply_started
                .await
                .expect("second finalization should start");
            assert_eq!(applied_finalizations.lock().as_slice(), [Height::new(1)]);
            drop(first_marker.await);
            assert!(poll!(&mut second_marker).is_pending());
            apply_release
                .send(())
                .expect("second finalization should remain active");
            drop(second_marker.await);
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

            // The build was parked throughout.
            assert!(poll!(&mut proposal).is_pending());
            assert!(!proposal_release.is_closed());
            actor.abort();
            drop(guards);
        });
    }

    /// A finalization fences the verifications running when it arrives. Work on the finalized
    /// branch continues, work on a competing branch is rejected, and the winner is processed once.
    #[test]
    fn finalization_fences_running_verifications() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let losing = TestBlock::child(&genesis, 2);
            let child = TestBlock::child(&winner, 3);
            let losing_child = TestBlock::child(&losing, 4);
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"finalization-fence", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture_with_finalized_block(
                context.child("marshal"),
                "finalization-fence",
                scheme,
                &genesis,
                NZUsize!(1),
                true,
            )
            .await;
            let (winner_gate, winner_started, winner_release) = application_gate();
            let (child_gate, child_started, child_release) = application_gate();
            let (losing_gate, losing_started, losing_release) = application_gate();
            let app = GatedApp {
                process_gates: Arc::new(Mutex::new(VecDeque::from([
                    winner_gate,
                    losing_gate,
                    child_gate,
                ]))),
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
                crate::stateful::db::Publisher::new(&context).0,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());

            // The winner's verification holds the winner's processing, the child's verification
            // waits on it, and the losing child's verification holds the processing of its
            // parent.
            let mut winner_verifier = mailbox.clone();
            let mut verify_winner = Box::pin(winner_verifier.verify(
                (context.child("verify_winner"), winner.context()),
                digested(winner.clone()),
                parent_branch([digested(genesis)]),
            ));
            assert!(poll!(&mut verify_winner).is_pending());
            winner_started
                .await
                .expect("winner verification should start");
            let mut child_verifier = mailbox.clone();
            let mut verify_child = Box::pin(child_verifier.verify(
                (context.child("verify_child"), child.context()),
                digested(child),
                parent_branch([digested(winner.clone())]),
            ));
            assert!(poll!(&mut verify_child).is_pending());
            let mut losing_verifier = mailbox.clone();
            let mut verify_losing = Box::pin(losing_verifier.verify(
                (context.child("verify_losing"), losing_child.context()),
                digested(losing_child),
                parent_branch([digested(losing)]),
            ));
            assert!(poll!(&mut verify_losing).is_pending());
            losing_started
                .await
                .expect("losing parent must be processed");
            assert!(poll!(&mut verify_child).is_pending());

            // The winner is finalized while all three verifications run. Its finalization needs
            // only the winner's processing and does not cancel the losing branch's.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            winner_release
                .send(())
                .expect("the winner must still be processing");
            waiter
                .await
                .expect("finalized winner should be acknowledged");
            assert!(verify_winner.await, "finalized block must be accepted");

            // The losing parent's processing ends on a branch that lost.
            losing_release
                .send(())
                .expect("the losing block must still be processing");
            assert!(!verify_losing.await, "competing branch must be rejected");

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
                spawn_application(&context, "finalize-compatible", app).await;

            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let child = TestBlock::child(&parent, 2);
            let mut parent_verifier = mailbox.clone();
            let parent_genesis = genesis.clone();
            let parent_context = parent.context();
            let mut verify_parent = Box::pin(parent_verifier.verify(
                (context.child("verify_parent"), parent_context),
                digested(parent.clone()),
                parent_branch([digested(parent_genesis)]),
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
            let mut verify_child = Box::pin(child_verifier.verify(
                (context.child("verify_child"), child_context),
                digested(child),
                parent_branch([digested(parent.clone())]),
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

    /// Finalization does not wait for a verification on a losing fork, which fails once its
    /// processing ends.
    #[test]
    fn finalization_proceeds_past_incompatible_verification() {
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
                spawn_application(&context, "finalize-incompatible", app).await;

            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let losing_parent = TestBlock::child(&genesis, 2);
            let losing_child = TestBlock::child(&losing_parent, 3);
            let mut fork_verifier = mailbox.clone();
            let fork_genesis = genesis.clone();
            let fork_context = losing_parent.context();
            let mut verify_fork = Box::pin(fork_verifier.verify(
                (context.child("verify_fork"), fork_context),
                digested(losing_parent.clone()),
                parent_branch([digested(fork_genesis)]),
            ));
            assert!(poll!(&mut verify_fork).is_pending());
            fork_started.await.expect("fork verification should start");
            fork_release
                .send(())
                .expect("fork verification should remain active");
            assert!(verify_fork.await);

            let child_context = losing_child.context();
            let mut child_verifier = mailbox.clone();
            let mut verify_child = Box::pin(child_verifier.verify(
                (context.child("verify_child"), child_context),
                digested(losing_child),
                parent_branch([digested(losing_parent)]),
            ));
            assert!(poll!(&mut verify_child).is_pending());
            child_started
                .await
                .expect("losing child verification should start");

            // The winner applies while the losing processing is still held.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            waiter.await.expect("winning block should be acknowledged");

            // The released processing cannot publish on a discarded parent.
            assert!(!child_release.is_closed());
            child_release.send(()).unwrap();
            assert!(
                !verify_child.await,
                "verification on a finalized-away fork must fail",
            );
            actor.abort();
        });
    }

    /// A grandchild still processing when its fork loses cannot cache its result
    /// or vote for that branch after the winner applies.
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
                spawn_application(&context, "finalize-deep-incompatible", app).await;

            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let losing_parent = TestBlock::child(&genesis, 2);
            let losing_child = TestBlock::child(&losing_parent, 3);
            let losing_grandchild = TestBlock::child(&losing_child, 4);

            let mut parent_verifier = mailbox.clone();
            let mut verify_parent = Box::pin(parent_verifier.verify(
                (context.child("verify_parent"), losing_parent.context()),
                digested(losing_parent.clone()),
                parent_branch([digested(genesis.clone())]),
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
            let mut verify_child = Box::pin(child_verifier.verify(
                (context.child("verify_child"), losing_child.context()),
                digested(losing_child.clone()),
                parent_branch([digested(losing_parent)]),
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
            let mut verify_grandchild = Box::pin(grandchild_verifier.verify(
                (
                    context.child("verify_grandchild"),
                    losing_grandchild.context(),
                ),
                digested(losing_grandchild),
                parent_branch([digested(losing_child.clone())]),
            ));
            assert!(poll!(&mut verify_grandchild).is_pending());
            grandchild_started
                .await
                .expect("losing grandchild verification should start");

            // The winner applies while the losing processing is still held.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            waiter.await.expect("winning block should be acknowledged");

            // Even a deep descendant can be rejected without fetching the discarded parent.
            assert!(!grandchild_release.is_closed());
            grandchild_release.send(()).unwrap();
            assert!(
                !verify_grandchild.await,
                "verification on a finalized-away fork must fail",
            );
            actor.abort();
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
                crate::stateful::db::Publisher::new(&context).0,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());

            let mut verifier = mailbox.clone();
            let mut verify_child = Box::pin(verifier.verify(
                (context.child("verify_child"), child.context()),
                digested(child),
                parent_branch([digested(finalized.clone())]),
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
                crate::stateful::db::Publisher::new(&context).0,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(1));
            let mut mailbox = Mailbox::new(sender);
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());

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
                crate::stateful::db::Publisher::new(&context).0,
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
                    mailbox
                        .verify(
                            (task_context, consensus_context),
                            digested(block),
                            parent_branch([digested(genesis)]),
                        )
                        .await
                }
            });
            let request = match receiver.recv().await {
                Some(Message::Verify(request)) => request,
                _ => panic!("deferred verification request must arrive"),
            };

            // Resume the deferred verification after state sync.
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: vec![request],
            };
            let actor = spawn_cell!(processing.context, processing.run());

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
            let mut first = Box::pin(first_verifier.verify(
                (context.child("first_verify"), consensus_context.clone()),
                digested(first_child),
                parent_branch([digested(parent.clone())]),
            ));
            let mut second_verifier = mailbox.clone();
            let mut second = Box::pin(second_verifier.verify(
                (context.child("second_verify"), consensus_context),
                digested(second_child),
                parent_branch([digested(parent.clone())]),
            ));
            assert!(poll!(&mut first).is_pending());
            assert!(poll!(&mut second).is_pending());
            apply_started.await.expect("replay must start");

            // The parent finalizes while its shared execution is held, and finalization reuses
            // that execution's state.
            let (acknowledgement, waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent.clone()), acknowledgement));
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
                crate::stateful::db::Publisher::new(&context).0,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut mailbox = Mailbox::new(sender);
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());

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
            let mut verify_first = Box::pin(first_verifier.verify(
                (context.child("verify_first"), first.context()),
                digested(first.clone()),
                parent_branch([digested(genesis)]),
            ));
            assert!(poll!(&mut verify_first).is_pending());
            processing_fence(&mailbox).await;
            assert!(poll!(&mut verify_first).is_pending());

            // The descendant's own processing is held once its ancestors are recovered.
            let (gate, verify_started, verify_release) = application_gate();
            gates
                .lock()
                .entry(child.height())
                .or_default()
                .push_back(gate);

            // The first block finalizes while its shared execution is held. Finalization reuses
            // that execution's state, then the descendant advances.
            let (acknowledgement, first_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(first.clone()), acknowledgement));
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

    /// Pruning waits for the flush that covers its target without waiting for newer state.
    #[test]
    fn prune_starts_after_target_barrier() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Marshal only receives prune requests here. Its actor never runs.
            let (verify_gate, verify_started, verify_release) = application_gate();
            let (mut mailbox, control, _subscriber, _marshal, _actor) =
                spawn_processing_with_gates(
                    &context,
                    "gated-prune",
                    Some(PruneConfig {
                        maintenance_interval: NZUsize!(1),
                        retained_marshal_blocks: 0,
                        retained_qmdb_blocks: 0,
                    }),
                    VecDeque::from([verify_gate]),
                    None,
                    NZUsize!(1),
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
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify"), consensus_context),
                digested(block3),
                parent_branch([digested(block2)]),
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
                Single::from(TestDb::gated(control.clone())),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                crate::stateful::db::Publisher::new(&context).0,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(2));
            let mut mailbox = Mailbox::new(sender);
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox,
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());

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
            let (mut mailbox, control, _subscriber, _marshal, actor) =
                spawn_processing(&context, "duplicate-durability", None).await;

            // Apply block 1 with its flush held, then report it again.
            let first = TestBlock::child(&TestBlock::new(0, 0), 1);
            let (ack, _waiter) = Exact::handle();
            mailbox.report(Update::Block(digested(first.clone()), ack));
            processing_fence(&mailbox).await;
            let (ack, mut duplicate) = Exact::handle();
            mailbox.report(Update::Block(digested(first.clone()), ack));

            // The subscription is a FIFO fence after both reports have been handled.
            processing_fence(&mailbox).await;
            assert_eq!(control.applied.load(Ordering::Relaxed), 1);
            assert!(poll!(&mut duplicate).is_pending());
            assert_eq!(control.flushes.lock().len(), 1);

            let release = control.flushes.lock().remove(0);
            if !succeeds {
                // A flush the runtime closed stops processing and cancels the duplicate receipt.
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
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox.clone(),
                processor: Processor::new(
                    GatedApp {
                        process_gates: Arc::new(Mutex::new(VecDeque::from([verify_gate]))),
                        proposal_gate: Arc::default(),
                        process_valid: true,
                        observed_contexts: Arc::clone(&observed_contexts),
                    },
                    Single::from(TestDb::gated(control.clone())),
                    anchor(0, 0),
                    StatefulMetrics::new(&context),
                    None,
                    crate::stateful::db::Publisher::new(&context).0,
                ),
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());

            // Marshal reports genesis on startup. Cases with a processed genesis acknowledge it.
            assert_eq!(marshal.mailbox.get_processed().await, None);
            processing_fence(&mailbox).await;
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
                processing_fence(&mailbox).await;
                assert_eq!(control.flushes.lock().len(), 1);
                if block.height().get() <= floor_height {
                    control.flushes.lock().remove(0).send(Ok(())).unwrap();
                    processing_fence(&mailbox).await;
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
            let mut verify_child = Box::pin(verifier.verify(
                (context.child("verify_child"), child.context()),
                digested(child),
                parent_branch([digested(tip.clone())]),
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
            processing_fence(&mailbox).await;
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
            processing_fence(&mailbox).await;
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(floor_height + 1))),
            );
            assert_eq!(control.flushes.lock().len(), 1);

            // Releasing F+2's flush acknowledges it without applying any block again.
            control.flushes.lock().remove(0).send(Ok(())).unwrap();
            processing_fence(&mailbox).await;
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
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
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
                    crate::stateful::db::Publisher::new(&context).0,
                ),
                deferred_verifications: Vec::new(),
            };
            let _actor = spawn_cell!(processing.context, processing.run());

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
            processing_fence(&mailbox).await;
        });
    }

    #[test]
    fn stable_leader_finalizations_coalesce_while_barrier_pending() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _subscriber, _marshal, _actor) =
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
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify"), consensus_context),
                digested(block3),
                parent_branch([digested(block2)]),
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
            let verify = verifier.verify(
                (context.child("verify"), block3.context()),
                digested(block3),
                parent_branch([digested(block2)]),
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

            // The consensus task can observe actor exit before its own cancellation.
            assert!(
                poll!(&mut verify).is_pending(),
                "shutdown cannot decide validity"
            );
        });
    }

    /// An aborted target flush must stop processing before pruning can discard its recovery state.
    #[test]
    fn aborted_target_flush_prevents_prune() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _subscriber, _marshal, actor) = spawn_processing(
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

    /// A prune publishes fresh snapshots, so serving stops pinning the pruned
    /// state.
    #[test]
    fn prune_publishes_fresh_snapshots() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Marshal holds up to two unacknowledged blocks, so the retention window is three.
            let (mut mailbox, control, subscriber, _marshal, _actor) = spawn_processing_with_gates(
                &context,
                "gated-prune-snapshots",
                Some(PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                }),
                VecDeque::new(),
                None,
                NZUsize!(2),
            )
            .await;

            // Block 1 starts a sync, and block 2 applies while it runs.
            let block1 = TestBlock::new(1, 1);
            let block2 = TestBlock::child(&block1, 2);
            let block3 = TestBlock::child(&block2, 3);
            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block1), acknowledgement));
            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block2), acknowledgement));
            control.applied_at_least(2).await;

            // Block 1 becomes durable, and block 2's successor sync starts.
            let release = control.next_flush().await;
            let _ = release.send(Ok(()));
            waiter1.await.expect("block 1 must be acknowledged");
            let release = control.next_flush().await;

            // Block 3 fills the retention window, scheduling a prune at block 1. The prune
            // runs once block 2's sync completes.
            let (acknowledgement, waiter3) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(block3), acknowledgement));
            control.applied_at_least(3).await;
            let _ = release.send(Ok(()));
            waiter2.await.expect("block 2 must be acknowledged");
            control.pruned_at_least(1).await;
            assert_eq!(control.pruned.lock().clone(), vec![1]);

            // After startup and the first two syncs, block 3's successor sync
            // publishes the fourth snapshot.
            while publications(&context) < 4 {
                reschedule().await;
            }
            assert_eq!(
                subscriber.latest(),
                Some((3, Some(1))),
                "the fresh snapshots must serve block 3's pruned state"
            );

            // The successor sync covers block 3, and the prune published nothing of its own.
            let release = control.next_flush().await;
            let _ = release.send(Ok(()));
            waiter3.await.expect("block 3 must be acknowledged");
            assert_eq!(publications(&context), 4);
        });
    }

    /// A prune whose applied state is already durable publishes fresh snapshots itself.
    #[test]
    fn durable_prune_publishes_fresh_snapshots() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, subscriber, _marshal, _actor) = spawn_processing(
                &context,
                "gated-durable-prune",
                Some(PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                }),
            )
            .await;

            // Block 1 applies and becomes durable.
            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            let release = control.next_flush().await;
            let _ = release.send(Ok(()));
            waiter1.await.expect("block 1 must be acknowledged");

            // Block 2 fills the retention window, scheduling a prune at block 1, and starts its
            // own flush. Startup, block 1's sync, and block 2's sync have published.
            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::child(&TestBlock::new(1, 1), 2)),
                acknowledgement,
            ));
            let release = control.next_flush().await;
            assert_eq!(publications(&context), 3);
            assert!(
                control.pruned.lock().is_empty(),
                "pruning must wait for the active flush"
            );

            // Once block 2 is durable, the prune runs and publishes on its own.
            let _ = release.send(Ok(()));
            waiter2.await.expect("block 2 must be acknowledged");
            control.pruned_at_least(1).await;
            assert_eq!(control.pruned.lock().clone(), vec![1]);
            while publications(&context) < 4 {
                reschedule().await;
            }
            assert_eq!(subscriber.latest(), Some((2, Some(1))));
        });
    }

    /// Snapshots serve at apply, ahead of their flushes. Acknowledgements still
    /// release only as flushes complete.
    #[test]
    fn snapshots_serve_before_their_flushes_complete() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, subscriber, _marshal, _actor) = spawn_processing_with_gates(
                &context,
                "gated-out-of-order",
                None,
                VecDeque::new(),
                None,
                NZUsize!(2),
            )
            .await;

            // A request for block 1 arrives during apply, before the writer publishes it.
            let (applying, resume) = TestDb::gate_next_apply();
            let (acknowledgement, mut waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            applying.await.unwrap();
            assert_eq!(subscriber.latest(), Some((0, None)));
            let first = subscriber.for_serve(|&(tip, _)| tip < 1).unwrap();
            let mut first = std::pin::pin!(first);
            assert!(
                poll!(&mut first).is_pending(),
                "the request must wait for publication"
            );
            resume.send(()).unwrap();
            assert_eq!(first.await, Some((1, None)));

            // Apply another block while the first flush is still outstanding.
            let (acknowledgement, mut waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::child(&TestBlock::new(1, 1), 2)),
                acknowledgement,
            ));
            control.applied_at_least(2).await;

            // Block 1's snapshots already published while its flush is parked.
            let next = subscriber.for_serve(|&(tip, _)| tip < 2).unwrap();
            assert_eq!(
                subscriber.latest(),
                Some((1, None)),
                "snapshots must serve before their flush completes",
            );
            let mut next = std::pin::pin!(next);
            assert!(poll!(&mut next).is_pending());
            assert!(poll!(&mut waiter1).is_pending());

            // Completing the first sync acknowledges block 1. The successor sync
            // publishes block 2's snapshots when it starts, ahead of its own flush.
            let release = control.next_flush().await;
            let _ = release.send(Ok(()));
            waiter1.await.expect("block 1 must be acknowledged");

            let release = control.next_flush().await;
            assert_eq!(
                next.await,
                Some((2, None)),
                "the successor sync must publish block 2's snapshots at start",
            );
            assert!(poll!(&mut waiter2).is_pending());
            release.send(Ok(())).unwrap();
            waiter2.await.expect("block 2 must be acknowledged");
        });
    }

    /// While the loop is idle, a completed flush must release its acknowledgement without
    /// displacing a simultaneously reported block, while an incomplete flush must cancel its
    /// acknowledgement when processing stops.
    #[test]
    fn idle_acks_follow_flush_outcome() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _subscriber, _marshal, actor) =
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
            let (mut mailbox, control, _subscriber, _marshal, actor) =
                spawn_processing(&context, "gated-ready-abort", None).await;

            let (acknowledgement, waiter1) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::new(1, 1)),
                acknowledgement,
            ));
            let release1 = control.next_flush().await;

            let second = TestBlock::child(&TestBlock::new(1, 1), 2);
            let (acknowledgement, waiter2) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(second.clone()), acknowledgement));
            control.applied_at_least(2).await;
            assert!(
                control.flushes.lock().is_empty(),
                "the pending barrier must cover block 2 without starting a second flush",
            );

            // The actor has an unanswered verification in its inbox when the flush is interrupted.
            let third = digested(TestBlock::child(&second, 3));
            let queued = Arc::downgrade(&third.inner_shared());
            let mut verify = Box::pin(mailbox.verify(
                (context.child("verify"), third.context()),
                third,
                parent_branch([digested(second)]),
            ));
            assert!(poll!(&mut verify).is_pending());
            assert!(queued.upgrade().is_some());
            drop(release1);

            // The runtime is still live. Neither a verdict nor an acknowledgement is justified.
            actor.await.expect("processing actor should stop");
            assert!(poll!(&mut verify).is_pending());
            assert!(queued.upgrade().is_none());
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

    /// A final barrier covers the scheduled prune when ingress closes.
    #[test]
    fn mailbox_eof_finishes_scheduled_prune() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut mailbox, control, _subscriber, _marshal, actor) = spawn_processing(
                &context,
                "eof-pending-prune",
                Some(PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                }),
            )
            .await;

            // Respect the one-block acknowledgement window.
            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let second = TestBlock::child(&first, 2);
            let (ack, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(first), ack));
            control.next_flush().await.send(Ok(())).unwrap();
            receipt.await.unwrap();

            // Closing ingress while the next barrier is held must leave the scheduled
            // prune and its covering barrier live.
            let (ack, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(second), ack));
            let flush = control.next_flush().await;

            // The waiting prune leaves the actor free to answer the mailbox.
            processing_fence(&mailbox).await;
            assert!(control.pruned.lock().is_empty());
            drop(mailbox);
            reschedule().await;
            flush
                .send(Ok(()))
                .expect("the barrier must survive mailbox closure");
            actor.await.unwrap();
            receipt
                .await
                .expect("the completed barrier must release block 2");
            assert_eq!(control.pruned.lock().as_slice(), [1]);
        });
    }

    /// A build parked inside the application does not delay a finalized block. The block applies,
    /// its barrier completes and its acknowledgement is released while the build stays parked.
    #[test]
    fn parked_build_does_not_delay_finalization() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (gate, started, release) = application_gate();
            let (mut mailbox, control, _subscriber, _marshal, actor) = spawn_processing_with_gates(
                &context,
                "parked-build",
                None,
                VecDeque::new(),
                Some(gate),
                NZUsize!(1),
            )
            .await;

            // A build on genesis parks inside the application.
            let genesis = TestBlock::new(0, 0);
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&genesis, 2).context(),
                ),
                parent_branch([digested(genesis.clone())]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            started.await.expect("the build must start");

            // Block 1 applies, its barrier completes and it is acknowledged.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(
                digested(TestBlock::child(&genesis, 1)),
                acknowledgement,
            ));
            control.applied_at_least(1).await;
            control.next_flush().await.send(Ok(())).unwrap();
            receipt
                .await
                .expect("block 1 must be acknowledged during the build");

            // The build is still parked, and ends once released.
            assert!(poll!(&mut proposal).is_pending());
            release.send(()).expect("the build must still be parked");
            assert!(proposal.await.is_none());
            actor.abort();
        });
    }

    /// Stopping the actor while a build is parked inside the application ends the loop cleanly.
    /// The build is dropped and its proposal stays unanswered.
    #[rstest::rstest]
    fn shutdown_ends_parked_build(#[values(true, false)] interrupted_flush: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (gate, started, mut release) = application_gate();
            let (mut mailbox, control, _subscriber, _marshal, actor) = spawn_processing_with_gates(
                &context,
                "shutdown-build",
                None,
                VecDeque::new(),
                Some(gate),
                NZUsize!(1),
            )
            .await;

            // A build on genesis parks inside the application.
            let genesis = TestBlock::new(0, 0);
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&genesis, 1).context(),
                ),
                parent_branch([digested(genesis)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            started.await.expect("the build must start");

            // Both kinds of shutdown must leave an unfinished build behind.
            if interrupted_flush {
                let (ack, receipt) = Exact::handle();
                let _ = mailbox.report(Update::Block(digested(TestBlock::new(1, 1)), ack));
                drop(control.next_flush().await);
                assert!(receipt.await.is_err());
            } else {
                let stopper = context.child("stopper");
                let stop = context.child("stop").spawn(|_| async move {
                    stopper.stop(0, Some(Duration::from_millis(100))).await
                });
                assert!(
                    stop.await.expect("stop task should finish").is_ok(),
                    "shutdown must not wait for the build",
                );
            }
            actor.await.expect("processing actor should stop cleanly");
            release.closed().await;
            assert!(proposal.await.is_none());
        });
    }

    /// Stopping processing with a flush in flight must cancel marshal's acknowledgement.
    #[test]
    fn shutdown_cancels_pending_flush_ack() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, _subscriber, _marshal, actor) =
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
            let (mut mailbox, control, _subscriber, _marshal, actor) =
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

    /// A live actor sees the failed flush before reading its mailbox. A stop cancels the wait.
    #[rstest::rstest]
    #[case::mailbox_closed(false, false)]
    #[case::next_block(true, false)]
    #[case::shutdown(false, true)]
    fn flush_failure_races_ingress_or_shutdown(#[case] report: bool, #[case] stop: bool) {
        let config = deterministic::Config::new()
            .with_timeout(Some(Duration::from_secs(10)))
            .with_catch_panics(true);
        deterministic::Runner::new(config).start(|context| async move {
            // Park the actor with a live barrier and no messages.
            let (mut mailbox, control, _subscriber, _marshal, actor) =
                spawn_processing(&context, "flush-race", None).await;
            let one = TestBlock::new(1, 1);
            let (ack, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(one.clone()), ack));
            let flush = control.next_flush().await;

            // Schedule both events before the actor runs again.
            let mut shutdown = std::pin::pin!(context.child("stop").stop(0, None));
            let (next, _receipt) = Exact::handle();
            if stop {
                assert!(poll!(&mut shutdown).is_pending());
            } else if report {
                let _ = mailbox.report(Update::Block(digested(TestBlock::child(&one, 2)), next));
            } else {
                drop(mailbox);
            }
            flush.send(Err(RuntimeError::WriteFailed)).unwrap();

            // Neither exit may apply another block or release the receipt.
            if stop {
                actor.await.expect("shutdown cancels the flush wait");
            } else {
                assert!(matches!(actor.await, Err(RuntimeError::Exited)));
            }
            assert_eq!(control.applied.load(Ordering::Relaxed), 1);
            assert!(receipt.await.is_err());
        });
    }

    /// A flush can spend the last task budget unit between two ready writes.
    #[test]
    fn flush_failure_precedes_ingress_at_the_budget_limit() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Park processing on a flush with two outstanding writes.
            let (index, synced) = oneshot::channel();
            let (value, result) = oneshot::channel();
            let flush = Handle::from_future(async move {
                synced.await.unwrap();
                result.await.unwrap()
            });
            let (app, hooks) = TestApp::observe_finalization();
            let databases = Single::from(TestDb::with_sync(flush));
            let (mut mailbox, _guards, processing) =
                application_processing(&context, "flush-budget", app, databases).await;
            let mut actor = Box::pin(std::panic::AssertUnwindSafe(processing.run()).catch_unwind());
            let one = TestBlock::new(1, 1);
            let (ack, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(one.clone()), ack));
            assert!(poll!(&mut actor).is_pending());
            assert_eq!(hooks.load(Ordering::SeqCst), 2);

            // Wake the actor with a successful write, a failed write and the next block.
            index.send(()).unwrap();
            value.send(Err(RuntimeError::WriteFailed)).unwrap();
            let (next, _next_receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(TestBlock::child(&one, 2)), next));
            let error = with_last_budget_unit(actor).unwrap_err();

            // The failure must surface before either hook for block two.
            let message = error.downcast_ref::<String>().unwrap();
            assert!(message.contains("database sync failed"), "{message}");
            assert_eq!(hooks.load(Ordering::SeqCst), 2);
            assert!(receipt.await.is_err());
        });
    }

    /// A verification whose selected history never arrives stays pending across a finalization
    /// without delaying it, and the finalization restarts its acquisition.
    #[rstest::rstest]
    #[case::never_resolves(false)]
    #[case::terminal(true)]
    fn unavailable_history_does_not_block_finalization(#[case] terminal: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(move |context| async move {
            let (mut mailbox, control, _subscriber, marshal, actor) =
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
            processing_fence(&mailbox).await;
            let acquisitions = clones.load(Ordering::SeqCst);
            assert!(acquisitions > 0);
            assert!(poll!(&mut verification).is_pending());

            // The new anchor restarts acquisition without waiting for the missing history.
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
            let (mut mailbox, _control, _subscriber, _marshal, actor) =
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
            processing_fence(&mailbox).await;
            let attempts = clones.load(Ordering::SeqCst);

            // Observe the redelivery before checking that acquisition was left running.
            let (ack, waiter) = Exact::handle();
            mailbox.report(Update::Block(digested(TestBlock::new(0, 0)), ack));
            waiter.await.expect("redelivered tip must be acknowledged");
            processing_fence(&mailbox).await;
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
            processing_fence(&mailbox).await;

            // Both wakeups enter the actor's ready queue in this order before it can poll.
            // Acquisition admits the second step, then cancellation removes the first holder.
            release
                .send(())
                .expect("second acquisition must still be waiting");
            drop(first);
            processing_fence(&mailbox).await;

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

    /// Holds one body request. A second acquisition would abandon the original read.
    fn gated_blocks(
        tip: Height,
        body: Digested<TestBlock>,
    ) -> (
        Blocks<TestBlock>,
        oneshot::Sender<()>,
        oneshot::Receiver<()>,
    ) {
        let (release, gate) = oneshot::channel();
        let (acquired, acquiring) = oneshot::channel();
        let request = Mutex::new(Some((acquired, gate)));
        let blocks = Blocks::new(
            tip,
            NZUsize!(1),
            |_| None,
            move |height| {
                let (acquired, gate) = request.lock().take().expect("read restarted");
                let _ = acquired.send(());
                let body = (height == body.height()).then(|| body.clone());
                async move {
                    gate.await.ok()?;
                    body
                }
            },
        );
        (blocks, release, acquiring)
    }

    /// Caching a missing ancestor releases replay without another body delivery
    /// or a finalization. A sibling at the same height leaves the read in place.
    #[rstest::rstest]
    #[case::verify(Managed::Verify)]
    #[case::prepare(Managed::Prepare)]
    #[case::propose(Managed::Propose)]
    fn replay_wakes_when_another_request_caches_the_missing_state(#[case] kind: Managed) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let one = TestBlock::child(&genesis, 1);
            let sibling = TestBlock::child(&genesis, 7);
            let two = TestBlock::child(&one, 2);
            let three = TestBlock::child(&two, 3);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::gate_request(kind, three.height(), gate);
            let calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "cache-wake", &genesis, app).await;

            // Hold the only reply for block 1 until the request drops the read.
            let (blocks, held, acquiring) = gated_blocks(two.height(), digested(one.clone()));
            let ancestry = Ancestry {
                parent: digested(two.clone()),
                blocks,
            };
            let runtime = context.child("waiting");
            let mut waiter = mailbox.clone();
            let mut request = std::pin::pin!(async move {
                match kind {
                    Managed::Verify => {
                        waiter
                            .verify((runtime, three.context()), digested(three), ancestry)
                            .await
                    }
                    Managed::Propose => waiter
                        .propose((runtime, three.context()), ancestry, ())
                        .await
                        .is_some(),
                    Managed::Prepare => matches!(
                        waiter
                            .prepare((runtime, three.context()), ancestry, ())
                            .await,
                        Handoff::Vote(_)
                    ),
                }
            });
            assert!(poll!(&mut request).is_pending());
            acquiring.await.unwrap();

            // Only the matching state lets the original request reach the application.
            for block in [sibling, one] {
                assert!(!held.is_closed());
                assert!(
                    verify_with(
                        &mut mailbox,
                        (context.child("supply"), block.context()),
                        [digested(block), digested(genesis.clone())],
                    )
                    .await
                );
                processing_fence(&mailbox).await;
            }
            started.await.unwrap();
            assert!(held.is_closed());
            assert_eq!(calls.at(Height::new(1)), 2);
            assert_eq!(calls.at(two.height()), 1);
            release.send(()).unwrap();
            assert!(request.await);
            actor.abort();
            drop(guards);
        });
    }

    /// A finished read can still be superseded by the state it failed to acquire.
    #[rstest::rstest]
    #[case::direct(false, false)]
    #[case::sparse(true, false)]
    #[case::evicted_metadata(false, true)]
    fn cached_ancestor_releases_an_unavailable_read(#[case] sparse: bool, #[case] evict: bool) {
        deterministic::Runner::default().start(|context| async move {
            // The request holds block 4. Its source cannot serve block 1.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, driver) =
                application_processing(&context, "exhausted-cache", app, test_databases()).await;
            let verifier = driver.processor.verifier();
            let parent = digested(chain[3].clone());
            let block = digested(chain[4].clone());
            let absent = Arc::new(AtomicBool::new(sparse));
            let invisible = absent.clone();
            let prefix: Vec<_> = chain[..=usize::from(sparse)]
                .iter()
                .cloned()
                .map(digested)
                .collect();
            let digests: Vec<_> = chain.iter().map(|block| block.digest()).collect();
            let (seen, mut started) = oneshot::channel();
            let seen = Mutex::new(Some(seen));
            let blocks = Blocks::new(
                parent.height(),
                NZUsize!(1),
                move |height| {
                    height
                        .previous()
                        .filter(|h| !invisible.load(Ordering::Relaxed) || *h != Height::zero())
                        .map(|h| digests[h.get() as usize])
                },
                move |height| {
                    if height == Height::new(1) {
                        seen.lock()
                            .take()
                            .expect("repeated missing read")
                            .send(())
                            .unwrap();
                    }
                    let result = (height > Height::new(1))
                        .then(|| digested(chain[height.get() as usize - 1].clone()));
                    async move { result }
                },
            );
            let prepared = verifier.prepare(&context, Some(block), Ancestry { parent, blocks });
            let prepared = verifier
                .acquire(context.child("search"), driver.marshal.clone(), prepared)
                .await
                .unwrap();
            let mut read = futures::stream::FuturesUnordered::from_iter([verifier.acquire(
                context.child("read"),
                driver.marshal,
                prepared,
            )]);
            assert!(poll!(read.next()).is_pending());
            assert_eq!(started.try_recv(), Ok(()));

            if evict {
                absent.store(true, Ordering::Relaxed);
            }

            // Supplying only that state must let replay resume without a seal or prune.
            for block in prefix {
                let parent = block.height().previous().unwrap();
                verifier
                    .process(
                        context.child("cache"),
                        block,
                        fixtures::pending_blocks(parent),
                    )
                    .await
                    .unwrap();
            }
            assert!(matches!(
                poll!(read.next()),
                std::task::Poll::Ready(Some(Ok(_)))
            ));
        });
    }

    /// An observed digest cannot move to another height on the selected branch.
    #[rstest::rstest]
    #[case::next(2, 2, false)]
    #[case::queued(3, 3, false)]
    #[case::interior(3, 2, false)]
    #[case::sparse(3, 2, true)]
    fn replay_checks_the_position_of_a_missing_body(
        #[case] position: u8,
        #[case] first: u8,
        #[case] sparse: bool,
        #[values(false, true)] misplaced: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Apply block 1 and let its execution leave the cache.
            let genesis = TestBlock::new(0, 0);
            let one = TestBlock::child(&genesis, 1);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, mut driver) =
                application_processing(&context, "missing-position", app, test_databases()).await;
            let applied = driver
                .processor
                .finalize(
                    &context,
                    |tip| driver.marshal.finalized_blocks(tip),
                    &digested(one.clone()),
                    true,
                )
                .await
                .unwrap();
            assert!(applied.barrier.unwrap().durable().await);

            // An unrelated cached branch makes the search sample height 3.
            // With a hole at 4 the search samples the cached heights directly.
            let verifier = driver.processor.verifier();
            let interior = position > first;
            if interior {
                let other = TestBlock::child(&one, 10);
                for block in [other.clone(), TestBlock::child(&other, 11)] {
                    let tip = block.height().previous().unwrap();
                    verifier
                        .process(
                            context.child("cache"),
                            digested(block),
                            fixtures::pending_blocks(tip),
                        )
                        .await
                        .unwrap();
                }
            }

            // Substitute A1 at the marked position or leave the branch intact.
            //
            //     next       A1 -> [2] ->  3  -> P4 -> C5
            //     queued     A1 ->  2  -> [3] -> P4 -> C5
            //     interior   A1 ->  2  -> [3] ->  4 -> 5 -> P6 -> C7
            //     sparse     A1 ->  2  -> [3] ->  ? -> 5 -> P6 -> C7
            let tip = if interior { 6 } else { 4 };
            let mut parent = one.clone();
            let mut selected = BTreeMap::new();
            for index in 2..=tip {
                let height = u64::from(index);
                parent = if misplaced && index == position {
                    one.clone()
                } else {
                    TestBlock::child(&parent, index)
                        .with_height(height)
                        .with_view(height)
                };
                if first <= index && index < tip && !(sparse && index == 4) {
                    selected.insert(Height::new(height), parent.digest());
                }
            }
            let block = TestBlock::child(&parent, tip + 1);
            let requested = Arc::new(AtomicBool::new(false));
            let seen = requested.clone();
            let blocks = Blocks::new(
                parent.height(),
                NZUsize!(1),
                move |height| selected.get(&height).copied(),
                move |height| {
                    assert_eq!(height, Height::new(u64::from(first)));
                    seen.store(true, Ordering::Relaxed);
                    async { None }
                },
            );

            // In the queued case, advance past A1 before the first poll.
            let ancestry = Ancestry {
                parent: digested(parent),
                blocks,
            };
            let prepared = verifier.prepare(&context, Some(digested(block)), ancestry);
            let search =
                verifier.acquire(context.child("search"), driver.marshal.clone(), prepared);
            if first == 3 {
                let next = driver
                    .processor
                    .finalize(
                        &context,
                        |tip| driver.marshal.finalized_blocks(tip),
                        &digested(TestBlock::child(&one, 2)),
                        true,
                    )
                    .await
                    .unwrap();
                assert!(next.barrier.unwrap().durable().await);
            }

            // Only an unknown position permits a read of the missing body.
            let result = async {
                let prepared = search.await?;
                verifier
                    .acquire(context.child("read"), driver.marshal, prepared)
                    .await
            }
            .now_or_never();
            assert_eq!(requested.load(Ordering::Relaxed), !misplaced);
            if misplaced {
                assert!(matches!(
                    result,
                    Some(Err(
                        crate::stateful::actor::processor::PrepareBatchesError::Invalid
                    ))
                ));
            } else {
                assert!(result.is_none());
            }
        });
    }

    /// An ancestor's round can disprove a selected link even at the expected height.
    #[rstest::rstest]
    fn replay_checks_a_sampled_round_before_requesting_a_lower_body(
        #[values(false, true)] selected: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Apply A1 and cache A2. The sparse reader cannot identify A2.
            let genesis = TestBlock::new(0, 0);
            let one = TestBlock::child(&genesis, 1);
            let two = TestBlock::child(&one, 2);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (mut mailbox, _guards, mut driver) =
                application_processing(&context, "sampled-round", app, test_databases()).await;
            let applied = driver
                .processor
                .finalize(
                    &context,
                    |tip| driver.marshal.finalized_blocks(tip),
                    &digested(one.clone()),
                    true,
                )
                .await
                .unwrap();
            assert!(applied.barrier.unwrap().durable().await);
            let verifier = driver.processor.verifier();
            verifier
                .process(
                    context.child("cache"),
                    digested(two.clone()),
                    fixtures::pending_blocks(one.height()),
                )
                .await
                .unwrap();

            // The queued reader sees only X3 above the missing body at height 2.
            let three = TestBlock::child(&two, 3).with_view(1);
            let four = TestBlock::child(&three, 4);
            let five = TestBlock::child(&four, 5);
            let six = TestBlock::child(&five, 6);
            let digest = three.digest();
            let requested = Arc::new(AtomicBool::new(false));
            let seen = requested.clone();
            let blocks = Blocks::new(
                five.height(),
                NZUsize!(1),
                move |height| (height == Height::new(3)).then_some(digest),
                move |height| {
                    assert_eq!(height, Height::new(2));
                    seen.store(true, Ordering::Relaxed);
                    async { None }
                },
            );
            let ancestry = Ancestry {
                parent: digested(five),
                blocks,
            };
            let prepared = verifier.prepare(&context, Some(digested(six)), ancestry);
            let prepared = verifier
                .acquire(context.child("search"), driver.marshal.clone(), prepared)
                .await
                .unwrap();
            let read = verifier.acquire(context.child("read"), driver.marshal.clone(), prepared);

            // Independent replay establishes the stale round of X3 or of its sibling.
            let stale = if selected {
                three
            } else {
                TestBlock::child(&two, 9).with_view(1)
            };
            let parent = TestBlock::child(&stale, 10);
            let child = TestBlock::child(&parent, 11);
            let actor = spawn_cell!(driver.context, driver.run());
            assert!(
                !verify_with(
                    &mut mailbox,
                    (context.child("prove"), child.context()),
                    [child, parent, stale, two].into_iter().map(digested),
                )
                .await
            );

            // A different stale block says nothing about the selected commitment.
            let result = read.now_or_never();
            assert_eq!(requested.load(Ordering::Relaxed), !selected);
            if selected {
                assert!(matches!(
                    result,
                    Some(Err(
                        crate::stateful::actor::processor::PrepareBatchesError::Invalid
                    ))
                ));
            } else {
                assert!(result.is_none());
            }
            actor.abort();
        });
    }

    /// An execution can disprove a sampled position before or during the first read.
    #[rstest::rstest]
    #[case::matching(0, 0)]
    #[case::at_gap(3, 0)]
    #[case::above_gap(4, 0)]
    #[case::known_first(4, 1)]
    #[case::resident(4, 2)]
    #[case::unrelated(0, 2)]
    fn replay_rechecks_sampled_positions_after_a_fill(
        #[values(false, true)] parked: bool,
        #[case] misplaced: u8,
        #[case] prefix: u8,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // An unrelated entry starts a search through the resident commitments.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 4);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, driver) =
                application_processing(&context, "sampled-position", app, test_databases()).await;
            let verifier = driver.processor.verifier();
            let cache = async |block: &TestBlock| {
                verifier
                    .process(
                        context.child("cache"),
                        digested(block.clone()),
                        fixtures::pending_blocks(block.height().previous().unwrap()),
                    )
                    .await
                    .unwrap();
            };
            cache(&TestBlock::child(&genesis, 9)).await;

            // The first two positions can both be missing, just the second
            // can be missing, or Marshal can hold the entire suffix.
            //
            //     selected   Y1 -> Y2 -> Y3 -> Y4 -> Q5 -> P6 -> C7
            //     cached     A1 -> X2     ^     ^
            //                         substitute X2 at either height
            let mut selected = Vec::new();
            let mut parent = genesis.clone();
            for index in 1..=6 {
                let height = u64::from(index);
                let id = if prefix == 0 { index } else { 10 + index };
                parent = if index == misplaced {
                    chain[1].clone()
                } else {
                    TestBlock::child(&parent, id)
                        .with_height(height)
                        .with_view(height)
                };
                selected.push(parent.digest());
            }
            let block = TestBlock::child(&parent, 7);

            // The callback also observes whether a body was requested.
            let (seen, mut sampled) = oneshot::channel();
            let seen = Mutex::new(Some(seen));
            let (begin, mut started) = oneshot::channel();
            let begin = Mutex::new(Some(begin));
            let blocks = if prefix == 2 {
                let history = History::suffix(selected);
                driver
                    .marshal
                    .blocks_with_parent(parent.height(), parent.digest(), history)
            } else {
                Blocks::new(
                    parent.height(),
                    NZUsize!(1),
                    move |height| match height.get() {
                        1 if prefix == 1 => Some(selected[0]),
                        4 => Some(selected[3]),
                        3 => {
                            seen.lock().take().unwrap().send(()).unwrap();
                            Some(selected[2])
                        }
                        _ => None,
                    },
                    move |height| {
                        assert_eq!(height, Height::new(1));
                        begin.lock().take().unwrap().send(()).unwrap();
                        async { None }
                    },
                )
            };

            // Complete the search and optionally park its first range read.
            let ancestry = Ancestry {
                parent: digested(parent),
                blocks,
            };
            let prepared = verifier.prepare(&context, Some(digested(block)), ancestry);
            let prepared = verifier
                .acquire(context.child("search"), driver.marshal.clone(), prepared)
                .await
                .unwrap();
            if prefix != 2 {
                assert_eq!(sampled.try_recv(), Ok(()));
            }
            let mut read = futures::stream::FuturesUnordered::from_iter([verifier.acquire(
                context.child("read"),
                driver.marshal,
                prepared,
            )]);
            if parked {
                assert!(poll!(read.next()).is_pending());
            }

            // Fill before the first read or while it waits without a body.
            for block in &chain[..2] {
                cache(block).await;
            }
            let result = poll!(read.next());
            if prefix != 2 {
                assert_eq!(started.try_recv().is_ok(), parked || misplaced == 0);
            }
            if misplaced != 0 {
                assert!(matches!(
                    result,
                    Poll::Ready(Some(Err(
                        crate::stateful::actor::processor::PrepareBatchesError::Invalid
                    )))
                ));
            } else {
                assert!(result.is_pending());
                if prefix == 0 {
                    cache(&chain[2]).await;
                    assert!(matches!(poll!(read.next()), Poll::Ready(Some(Ok(_)))));
                }
            }
        });
    }

    /// A queued range can miss the cache notification before its first poll.
    #[rstest::rstest]
    #[case::adjacent(2, 1, false)]
    #[case::sealed(2, 1, true)]
    #[case::across_gap(3, 2, false)]
    #[case::unknown_lower_link(3, 1, false)]
    fn queued_replay_skips_a_newly_cached_block(
        #[case] height: usize,
        #[case] cached: usize,
        #[case] seal: bool,
        #[values(false, true)] verify: bool,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 4);
            let parent = &chain[height - 1];
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, mut driver) =
                application_processing(&context, "queued-replay", app, test_databases()).await;
            let verifier = driver.processor.verifier();

            // Finish the search, leaving the read of block 1 queued.
            let requested = Arc::new(AtomicBool::new(false));
            let seen = requested.clone();
            let blocks = Blocks::new(
                parent.height(),
                NZUsize!(1),
                |_| None,
                move |height| {
                    assert_eq!(height, Height::new(1));
                    assert!(!seen.swap(true, Ordering::Relaxed));
                    std::future::pending()
                },
            );
            let ancestry = Ancestry {
                parent: digested(parent.clone()),
                blocks,
            };
            let candidate = verify.then(|| digested(chain[height].clone()));
            let prepared = verifier.prepare(&context, candidate, ancestry);
            let mut prepared = verifier
                .acquire(context.child("search"), driver.marshal.clone(), prepared)
                .await
                .unwrap();
            assert!(matches!(
                verifier.next(&context, &mut prepared),
                Ok(Next::Acquire)
            ));

            // Another job supplies the prefix before the read gets a chance to run.
            for block in &chain[..cached] {
                verifier
                    .process(
                        context.child("supply"),
                        digested(block.clone()),
                        fixtures::pending_blocks(block.height().previous().unwrap()),
                    )
                    .await
                    .unwrap();
            }
            if seal {
                let applied = driver
                    .processor
                    .finalize(
                        &context,
                        |tip| driver.marshal.finalized_blocks(tip),
                        &digested(chain[0].clone()),
                        true,
                    )
                    .await
                    .unwrap();
                assert!(applied.barrier.unwrap().durable().await);
            }

            // Only the held parent's immediate predecessor is identified across the gap.
            let result = verifier
                .acquire(context.child("read"), driver.marshal, prepared)
                .now_or_never();
            let missing = cached < height - 1;
            assert_eq!(requested.load(Ordering::Relaxed), missing);
            if missing {
                assert!(result.is_none());
                return;
            }
            let mut prepared = result.unwrap().unwrap();
            assert!(matches!(
                verifier.next(&context, &mut prepared),
                Ok(Next::Process(block, _)) if block.digest() == parent.digest()
            ));
        });
    }

    /// While one caller waits for a body, another proves the step. The next
    /// finalization either retains that result or rules it out.
    #[rstest::rstest]
    #[case::replay_for_verification(Managed::Verify)]
    #[case::replay_for_proposal(Managed::Propose)]
    fn finalization_decides_a_step_proved_by_another_caller(
        #[case] kind: Managed,
        #[values(true, false)] retained: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let one = TestBlock::child(&genesis, 1);
            let two = TestBlock::child(&one, 2);
            let three = TestBlock::child(&two, 3);
            let four = TestBlock::child(&three, 4);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::gate_request(kind, four.height(), gate);
            let calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "retained-verdict", &genesis, app).await;

            // The request holds block 3 and waits on block 2. Another caller supplies
            // the entire path and processes block 3 before finalization selects a fork.
            let verify = |block: &TestBlock, parent: &TestBlock| {
                send_managed(
                    &context,
                    &mailbox,
                    Managed::Verify,
                    vec![digested(block.clone()), digested(parent.clone())],
                )
            };
            assert!(verify(&one, &genesis).await);
            let blocks = if matches!(kind, Managed::Verify) {
                vec![digested(four), digested(three.clone())]
            } else {
                vec![digested(three.clone())]
            };
            let mut request = send_managed(&context, &mailbox, kind, blocks);
            assert!(poll!(&mut request).is_pending());
            processing_fence(&mailbox).await;

            // Hold the request above the recovered state while finalization selects a fork.
            assert!(verify(&two, &one).await);
            assert!(verify(&three, &two).await);
            started.await.unwrap();
            let winner = if retained {
                one
            } else {
                TestBlock::child(&genesis, 7)
            };
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            receipt.await.unwrap();

            // Leave block 2 unavailable and send no further finalizations.
            release.send(()).unwrap();
            assert_eq!(request.await, retained);
            assert_eq!(calls.at(three.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    #[derive(Clone, Copy)]
    enum ParentEnd {
        Rejected,
        Cancelled,
        BeforeSeal,
        AfterAck,
    }

    /// A child can lack its parent's body even while another caller is processing it.
    /// Discarding the grandparent decides the child on either side of that processing.
    #[rstest::rstest]
    #[case::rejected_before_selection(ParentEnd::Rejected, true)]
    #[case::cancelled_before_selection(ParentEnd::Cancelled, true)]
    #[case::cancelled_on_winning_branch(ParentEnd::Cancelled, false)]
    #[case::before_seal(ParentEnd::BeforeSeal, true)]
    #[case::after_ack(ParentEnd::AfterAck, true)]
    fn finalization_decides_a_child_of_a_losing_flight(
        #[case] end: ParentEnd,
        #[case] competing: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Block 1 has cached state. Only the second caller supplies block 2.
            //
            //     0 -> 1 -> 2 -> 3
            //      \        ^    ^
            //       1'   running waiting
            let genesis = TestBlock::new(0, 0);
            let one = TestBlock::child(&genesis, 1);
            let two = TestBlock::child(&one, 2);
            let three = TestBlock::child(&two, 3);
            let winner = if competing {
                TestBlock::child(&genesis, 4)
            } else {
                one.clone()
            };
            let (gate, started, mut release) = application_gate();
            let app = ReplayGatedApp {
                unexecutable: matches!(end, ParentEnd::Rejected).then_some(two.height()),
                ..ReplayGatedApp::new(two.height(), [gate])
            };
            let gates = app.gates.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "losing-parent", &genesis, app).await;
            let verify = |blocks| send_managed(&context, &mailbox, Managed::Verify, blocks);
            assert!(verify(vec![digested(one.clone()), digested(genesis)]).await);
            let mut child = verify(vec![digested(TestBlock::child(&three, 5)), digested(three)]);
            assert!(poll!(&mut child).is_pending());
            processing_fence(&mailbox).await;
            let mut parent = verify(vec![digested(two), digested(one)]);
            assert!(poll!(&mut parent).is_pending());
            started.await.unwrap();

            if matches!(end, ParentEnd::Rejected | ParentEnd::Cancelled) {
                // The flight leaves no cached result. Cancellation alone proves no loss.
                if matches!(end, ParentEnd::Cancelled) {
                    drop(parent);
                    release.closed().await;
                } else {
                    release.send(()).unwrap();
                    assert!(!parent.await);
                }
                assert!(poll!(&mut child).is_pending());
                let (ack, receipt) = Exact::handle();
                let _ = mailbox.report(Update::Block(digested(winner), ack));
                receipt.await.unwrap();
            } else {
                // Select the competing first block and hold its reconstruction.
                let (reconstruct, entered, finish) = application_gate();
                gates
                    .lock()
                    .entry(winner.height())
                    .or_default()
                    .push_back(reconstruct);
                let (acknowledgement, receipt) = Exact::handle();
                let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
                entered.await.unwrap();

                // The parent can leave the registry before the child wakes or
                // remain there through both notifications.
                if matches!(end, ParentEnd::BeforeSeal) {
                    release.send(()).unwrap();
                    assert!(!parent.await);
                    finish.send(()).unwrap();
                    receipt.await.unwrap();
                } else {
                    finish.send(()).unwrap();
                    receipt.await.unwrap();
                    processing_fence(&mailbox).await;
                    release.send(()).unwrap();
                    assert!(!parent.await);
                }
            }

            // Leave block 2 unavailable and send no further finalizations.
            processing_fence(&mailbox).await;
            if competing {
                assert_eq!(poll!(&mut child), Poll::Ready(false));
            } else {
                assert!(poll!(&mut child).is_pending());
            }
            actor.abort();
            drop(guards);
        });
    }

    /// An unexecuted step above the finalized height must come from a later
    /// round. The missing parent cannot change that comparison.
    #[rstest::rstest]
    #[case::earlier(1)]
    #[case::same(3)]
    #[case::later(5)]
    fn finalization_decides_a_step_by_round(
        #[case] view: u64,
        #[values(true, false)] replay: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Both paths hold block 3 but lack the body of block 2.
            let genesis = TestBlock::new(0, 0);
            let one = TestBlock::child(&genesis, 1);
            let two = TestBlock::child(&one, 2);
            let three = TestBlock::child(&two, 3);
            let winner = TestBlock::child(&genesis, 7).with_view(view);
            let app = ReplayGatedApp::new(two.height(), []);
            let calls = app.process_calls.clone();
            let (mut mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "round-verdict", &genesis, app).await;
            let blocks = if replay {
                vec![
                    digested(TestBlock::child(&three, 4)),
                    digested(three.clone()),
                ]
            } else {
                vec![digested(three.clone())]
            };
            let kind = if replay {
                Managed::Verify
            } else {
                Managed::Propose
            };
            let mut request = send_managed(&context, &mailbox, kind, blocks);
            assert!(poll!(&mut request).is_pending());
            await_marshal_replies(&mailbox, &marshal).await;
            assert!(poll!(&mut request).is_pending());

            // A lower round leaves the ancestry undecided. No body is delivered.
            let (ack, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), ack));
            receipt.await.unwrap();
            processing_fence(&mailbox).await;
            if view >= 3 {
                assert_eq!(poll!(&mut request), Poll::Ready(false));
            } else {
                assert!(poll!(&mut request).is_pending());
            }
            assert_eq!(calls.at(three.height()), 0);
            actor.abort();
            drop(guards);
        });
    }

    /// Another caller can cache the candidate or its missing ancestor during the hook.
    #[rstest::rstest]
    #[case::candidate(true)]
    #[case::missing_ancestor(false)]
    fn replay_uses_state_cached_during_the_finalization_hook(#[case] candidate: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let winner = TestBlock::child(&genesis, 1);
            let missing = TestBlock::child(&winner, 2);
            let parent = TestBlock::child(&missing, 3);
            let block = TestBlock::child(&parent, 4);
            let (gate, started, release) = application_gate();
            let (hook, entered, finish) = application_gate();
            let app = ReplayGatedApp {
                finalized_gate: Arc::new(Mutex::new(Some(hook))),
                ..ReplayGatedApp::new(missing.height(), [gate])
            };
            let calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "hook-verdict", &genesis, app).await;

            // An unrelated request is still missing history after the parent seals.
            let reads = Arc::new(AtomicUsize::new(0));
            let (other, ancestor, blocks) = pending_history(reads.clone(), false);
            let mut verifier = mailbox.clone();
            let mut reading = std::pin::pin!(verifier.verify(
                (context.child("reading"), other.context()),
                other,
                Ancestry {
                    parent: ancestor,
                    blocks
                },
            ));
            assert!(poll!(&mut reading).is_pending());

            // Only the second caller supplies the missing ancestor.
            //
            //     winner -> missing -> parent -> block
            //        1         2          3        4
            let verify = |blocks| send_managed(&context, &mailbox, Managed::Verify, blocks);
            assert!(verify(vec![digested(winner.clone()), digested(genesis)]).await);
            let mut first = verify(vec![digested(block.clone()), digested(parent.clone())]);
            assert!(poll!(&mut first).is_pending());
            processing_fence(&mailbox).await;
            let mut second = verify(if candidate {
                vec![
                    digested(block.clone()),
                    digested(parent),
                    digested(missing.clone()),
                    digested(winner.clone()),
                ]
            } else {
                vec![digested(missing.clone()), digested(winner.clone())]
            });
            assert!(poll!(&mut second).is_pending());
            started.await.unwrap();

            // The second caller fills the cache while the winner's hook is running.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            entered.await.unwrap();
            let after_seal = reads.load(Ordering::SeqCst);
            assert!(after_seal > 0);
            release.send(()).unwrap();
            assert!(second.await);
            assert!(first.await);

            // Both requests completed before the hook returned. The unrelated read keeps
            // its place through both the cache fills and the end of the hook.
            finish.send(()).unwrap();
            receipt.await.unwrap();
            assert_eq!(calls.at(missing.height()), 1);
            assert_eq!(calls.at(block.height()), 1);
            assert_eq!(reads.load(Ordering::SeqCst), after_seal);
            assert!(poll!(&mut reading).is_pending());
            actor.abort();
            drop(guards);
        });
    }

    /// A delayed request keeps its block through a fetch and between replay steps.
    /// Finalization can overtake a request before the next acquisition.
    #[rstest::rstest]
    #[case::before_candidate(1, false, false)]
    #[case::waiting_for_grandparent(3, false, false)]
    #[case::before_requested_step(2, true, false)]
    #[case::before_intermediate_step(3, true, false)]
    #[case::before_fetch_above_new_anchor(5, true, false)]
    #[case::proposal_on_old_parent(2, true, true)]
    #[case::proposal_at_anchor(3, true, true)]
    fn delayed_replay_keeps_the_requested_block(
        #[case] height: usize,
        #[case] start_replay: bool,
        #[case] propose: bool,
        #[values(true, false)] canonical: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Keep the canonical blocks available in marshal while Glue is still at genesis.
            let genesis = TestBlock::new(0, 0);
            let one = TestBlock::child(&genesis, 1);
            let two = TestBlock::child(&one, 2);
            let three = TestBlock::child(&two, 3);
            let chain = [genesis, one, two, three];
            let mut signing = context.child("signing");
            let fixture = scheme_mocks::fixture(&mut signing, b"canonical", 1);
            let mut marshal = fixtures::marshal_fixture_with_finalized_block(
                context.child("marshal"),
                "canonical",
                fixture.schemes[0].clone(),
                &chain[0],
                NZUsize!(3),
                true,
            )
            .await;
            for block in &chain[1..] {
                assert!(
                    marshal
                        .mailbox
                        .verified(block.context().round, digested(block.clone()))
                        .await
                );
                marshal
                    .mailbox
                    .report(Activity::Finalization(fixtures::finalization(
                        &fixture,
                        block.height().get(),
                        block.digest(),
                    )));
                while marshal.mailbox.get_processed().await
                    != Some(Processed::Block(block.height()))
                {
                    reschedule().await;
                }
            }

            // Drive the same steps as the actor, with the verifier and the writer sharing state.
            let mut processor = Processor::new(
                ReplayGatedApp::new(Height::new(1), []),
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Publisher::new(&context).0,
            );
            let mut verifications = Verifications::new(
                marshal.mailbox.clone(),
                processor.verifier(),
                (),
                Sequential,
                context.child("verifications"),
            );
            let (sender, mut receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(1));
            let mut mailbox = Mailbox::new(sender);

            // A competing branch diverges at the requested height or at the
            // last finalization if both the candidate and its parent stay ahead.
            let mut selected = chain.to_vec();
            if !canonical {
                selected.truncate(height.min(3));
            }
            while selected.len() <= height {
                let next = TestBlock::child(selected.last().unwrap(), 6 + selected.len() as u8);
                selected.push(next);
            }
            let block = selected[height].clone();
            let tip = if propose { height } else { height - 1 };
            let parent = digested(selected[tip].clone());
            let history = History::anchored(
                selected[..=tip]
                    .iter()
                    .map(|b| b.digest())
                    .collect::<Vec<_>>(),
            );
            let blocks =
                marshal
                    .mailbox
                    .blocks_with_parent(parent.height(), parent.digest(), history);
            let ancestry = Ancestry { parent, blocks };
            let mut request = std::pin::pin!(async {
                let runtime = context.child("request");
                if propose {
                    let child = TestBlock::child(&block, 9);
                    mailbox
                        .propose((runtime, child.context()), ancestry, ())
                        .await
                        .is_some()
                } else {
                    mailbox
                        .verify(
                            (runtime, block.context()),
                            digested(block.clone()),
                            ancestry,
                        )
                        .await
                }
            });
            assert!(poll!(&mut request).is_pending());
            match receiver.recv().await {
                Some(Message::Verify(verify)) => verifications.verify(verify),
                Some(Message::Propose(proposal, owner)) => {
                    let ancestry = owner.upgrade().unwrap().lock().take().unwrap();
                    verifications.acquire(Request::Recover(proposal), None, ancestry);
                }
                _ => panic!("request must be speculative"),
            }
            if start_replay {
                verifications.complete_next().await;
            }

            // All three finalizations can finish before the request next runs.
            // If it started processing block one, that finalization joins its work.
            for block in &chain[1..] {
                let applied = processor
                    .finalize(
                        &context,
                        |tip| marshal.mailbox.finalized_blocks(tip),
                        &digested(block.clone()),
                        true,
                    )
                    .await
                    .unwrap();
                assert!(applied.barrier.unwrap().durable().await);
            }

            // A verification can use history. A build needs a current parent.
            verifications.complete_ready();
            let expected = canonical && (!propose || height == 3);
            assert_eq!(verifications.drive(request).await, expected);
            marshal.abort().await;
        });
    }

    /// A conflicting finalized parent decides a verification one height early.
    /// With the same parent, the canonical block decides it at the verified height.
    #[rstest::rstest]
    #[case::canonical(true, true)]
    #[case::competing(true, false)]
    #[case::losing_parent(false, false)]
    fn verification_compares_held_parent_with_finalized_state(
        #[case] same_parent: bool,
        #[case] canonical: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let finalized = TestBlock::child(&parent, 2);
            let block = if canonical {
                finalized.clone()
            } else {
                TestBlock::child(&parent, 3)
            };
            let app = ReplayGatedApp::new(block.height(), []);
            let (mut mailbox, _, guards, actor) = spawn_replay_gated_processing(
                &context,
                "finalized-during-parent-wait",
                &genesis,
                app,
            )
            .await;

            // Stop at the first height that decides this request.
            let chain = if same_parent {
                vec![parent.clone(), finalized]
            } else {
                vec![TestBlock::child(&genesis, 4)]
            };
            for finalized in chain {
                let (acknowledgement, receipt) = Exact::handle();
                let _ = mailbox.report(Update::Block(digested(finalized), acknowledgement));
                receipt.await.expect("finalized block must be acknowledged");
            }
            let verified = mailbox
                .verify(
                    (context.child("verify"), block.context()),
                    digested(block),
                    fixtures::ancestry(digested(parent)),
                )
                .await;
            assert_eq!(verified, canonical);
            actor.abort();
            drop(guards);
        });
    }

    /// Builds and verifications waiting on missing ancestors finish when finalization
    /// decides whether their blocks are canonical.
    #[test]
    fn finalization_answers_verification_waiting_on_grandparent() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // The candidate's parent and grandparent both conflict with the canonical chain.
            let genesis = TestBlock::new(0, 0);
            let canonical1 = TestBlock::child(&genesis, 1);
            let canonical2 = TestBlock::child(&canonical1, 2);
            let grandparent = TestBlock::child(&genesis, 4);
            let parent = TestBlock::child(&grandparent, 5);
            let block = TestBlock::child(&parent, 6);
            let app = ReplayGatedApp::new(block.height(), []);
            let (mut mailbox, marshal, guards, actor) = spawn_replay_gated_processing(
                &context,
                "finalized-during-grandparent-wait",
                &genesis,
                app,
            )
            .await;

            // Both builds wait for a missing ancestor. Only one parent will finalize.
            let mut prepare = send_managed(
                &context,
                &mailbox,
                Managed::Prepare,
                vec![digested(parent.clone())],
            );
            assert!(poll!(&mut prepare).is_pending());
            let mut propose = send_managed(
                &context,
                &mailbox,
                Managed::Propose,
                vec![digested(canonical2.clone())],
            );
            assert!(poll!(&mut propose).is_pending());

            // The verification also needs the missing ancestor of the losing parent.
            let mut verifier = mailbox.clone();
            let mut verification = Box::pin(verifier.verify(
                (context.child("verify"), block.context()),
                digested(block.clone()),
                parent_branch([digested(parent)]),
            ));
            assert!(poll!(&mut verification).is_pending());
            await_marshal_replies(&mailbox, &marshal).await;
            assert!(poll!(&mut prepare).is_pending());
            assert!(poll!(&mut propose).is_pending());

            // The conflict is decisive at height 1. Neither request can rely on
            // another finalized block or on the missing grandparent arriving.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(canonical1), acknowledgement));
            receipt.await.unwrap();
            assert!(!prepare.await, "a build on the losing parent must decline");
            assert!(!verification.await, "the losing fork must be rejected");

            // A build waiting on the winning fork can use the finalized parent.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(canonical2), acknowledgement));
            receipt.await.unwrap();
            assert!(propose.await, "the finalized parent must be usable");
            actor.abort();
            drop(guards);
        });
    }

    /// A competing execution cannot delay finalization. A late verification
    /// recognizes the applied winner without another execution.
    #[test]
    fn late_block_verifies_after_its_finalization() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let losing = TestBlock::child(&genesis, 1);
            let winner = TestBlock::child(&genesis, 2);
            let height = winner.height();
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::new(height, [gate]);
            let process_calls = app.process_calls.clone();
            let finalized_calls = app.finalized_calls.clone();
            let capture_calls = app.capture_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "late-block-verification", &genesis, app)
                    .await;

            // Hold the competing execution until after the winner is acknowledged.
            let mut losing_request = send_managed(
                &context,
                &mailbox,
                Managed::Verify,
                vec![digested(losing), digested(genesis.clone())],
            );
            assert!(poll!(&mut losing_request).is_pending());
            started
                .await
                .expect("losing request must execute its block");

            // Finalize the winner before submitting its verification.
            let winner = digested(winner);
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(winner.clone(), acknowledgement));
            receipt.await.expect("winner must be acknowledged");

            // Only the applied branch can still verify.
            assert!(
                mailbox
                    .verify(
                        (context.child("winner"), winner.context()),
                        winner,
                        fixtures::ancestry(digested(genesis)),
                    )
                    .await
            );
            release.send(()).unwrap();
            assert!(!losing_request.await);
            assert_eq!(process_calls.at(height), 2);
            assert_eq!(finalized_calls.at(height), 1);
            assert_eq!(capture_calls.load(Ordering::SeqCst), 1);
            actor.abort();
            drop(guards);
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
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "stale-round-next-step", &genesis, app)
                    .await;

            // Cache the first block before it finalizes.
            let mut verifier = mailbox.clone();
            assert!(
                verifier
                    .verify(
                        (context.child("verify_finalized"), finalized.context()),
                        digested(finalized.clone()),
                        parent_branch([digested(genesis.clone())]),
                    )
                    .await
            );

            // The selected branch identifies the cached state at height 1.
            // Hold replay at height 2 before it can reach the stale round.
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
            assert_eq!(process_calls.at(finalized.height()), 1);

            // Finalization lets that processing continue. Its hook stays open, so the processing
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

    /// A lookup can report a miss after another job has located the predecessor.
    #[rstest::rstest]
    fn historical_lookup_rechecks_live_processing(#[values(false, true)] misplaced: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // The applied chain extends through A4. The archive has no copy of C3.
            let mut signing = context.child("signing");
            let scheme =
                scheme_mocks::fixture(&mut signing, b"live-predecessor", 1).schemes[0].clone();
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                "live-predecessor",
                scheme,
                None,
                NZUsize!(1),
                true,
            )
            .await;
            let (gate, started, _release) = application_gate();
            let processor = Processor::new(
                ReplayGatedApp::new(Height::new(5), [gate]),
                test_databases(),
                anchor(4, 4),
                StatefulMetrics::new(&context),
                None,
                Publisher::new(&context).0,
            );
            let verifier = processor.verifier();

            // Park C3 on its canonical lookup before the predecessor is known.
            let five = TestBlock::child(&TestBlock::new(4, 4), 5);
            let predecessor = if misplaced {
                five.clone()
            } else {
                TestBlock::new(1, 9)
            };
            let parent = TestBlock::child(&predecessor, 10)
                .with_height(2)
                .with_view(6);
            let child = TestBlock::child(&parent, 11).with_view(7);
            let ancestry = Ancestry {
                blocks: fixtures::pending_blocks(parent.height()),
                parent: digested(parent),
            };
            let prepared = verifier.prepare(&context, Some(digested(child)), ancestry);
            let mut lookup = futures::stream::FuturesUnordered::from_iter([verifier.acquire(
                context.child("lookup"),
                marshal.mailbox.clone(),
                prepared,
            )]);
            assert!(poll!(lookup.next()).is_pending());

            // Start B5 without a cache fill or seal. Its height is already known.
            let mut processing = Box::pin(verifier.process(
                context.child("processing"),
                digested(five),
                fixtures::pending_blocks(Height::new(4)),
            ));
            assert!(poll!(&mut processing).is_pending());
            started.await.unwrap();

            // Only the historical request naming B5 at height 1 has been disproved.
            select! {
                result = lookup.next() => {
                    assert!(misplaced);
                    assert!(matches!(
                        result,
                        Some(Err(crate::stateful::actor::processor::PrepareBatchesError::Invalid))
                    ));
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    assert!(!misplaced, "missed the known predecessor position");
                },
            }
            assert!(poll!(&mut processing).is_pending());
            marshal.abort().await;
        });
    }

    #[rstest::rstest]
    #[case::pending_then_cached(false, false)]
    #[case::missing_then_cached(true, false)]
    #[case::pending_then_sealed(false, true)]
    #[case::missing_then_sealed(true, true)]
    fn missing_canonical_block_leaves_verification_pending_unless_disproved(
        #[case] responds: bool,
        #[case] seal: bool,
    ) {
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
                responds,
            )
            .await;
            let app = ReplayGatedApp::new(Height::zero(), []);
            let processor = Processor::new(
                app,
                test_databases(),
                anchor(0, 0),
                StatefulMetrics::new(&context),
                None,
                Publisher::new(&context).0,
            );
            let (sender, receiver) = actor_mailbox::new(context.child("mailbox"), NZUsize!(8));
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox.clone(),
                processor,
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());
            let mut mailbox = Mailbox::new(sender);

            // Apply four blocks without retaining their bodies in Marshal.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            for block in &chain[..4] {
                let (acknowledgement, waiter) = Exact::handle();
                let _ = mailbox.report(Update::Block(digested(block.clone()), acknowledgement));
                waiter.await.expect("finalized block must be acknowledged");
            }

            // A different block at height 1 stays pending without the canonical body.
            let conflicting = TestBlock::child(&genesis, 8);
            let mut verify = Box::pin(verify_with(
                &mut mailbox,
                (context.child("verify"), conflicting.context()),
                [digested(conflicting), digested(genesis)],
            ));
            assert!(poll!(&mut verify).is_pending());
            context.sleep(Duration::from_secs(1)).await;
            assert!(poll!(&mut verify).is_pending());
            drop(verify);

            // C3 and P2 agree. Their predecessor may contradict a known position.
            //
            //     applied    G -> A1 -> A2 -> A3 -> A4 -> B5 (executed later)
            //     selected        ?  -> P2 -> C3
            let historical = |id, predecessor: &TestBlock| {
                let parent = TestBlock::child(predecessor, id)
                    .with_height(2)
                    .with_view(6);
                let child = TestBlock::child(&parent, id + 1).with_view(7);
                let mut verifier = mailbox.clone();
                let call = (context.child("historical"), child.context());
                Box::pin(async move {
                    verify_with(&mut verifier, call, [digested(child), digested(parent)]).await
                })
            };
            let mut unknown = historical(10, &TestBlock::new(1, 9));
            let mut applied = historical(12, &chain[3]);
            let mut waiting = historical(14, &chain[4]);
            assert!(poll!(&mut unknown).is_pending());
            assert!(poll!(&mut applied).is_pending());
            assert!(poll!(&mut waiting).is_pending());
            context.sleep(Duration::from_secs(1)).await;
            assert_eq!(poll!(&mut applied), Poll::Ready(false));
            assert!(poll!(&mut waiting).is_pending());
            assert!(poll!(&mut unknown).is_pending());

            // Both speculative execution and direct finalization locate B5 at height 5.
            if seal {
                let (acknowledgement, waiter) = Exact::handle();
                let _ = mailbox
                    .clone()
                    .report(Update::Block(digested(chain[4].clone()), acknowledgement));
                waiter.await.expect("finalized block must be acknowledged");
            } else {
                assert!(
                    verify_with(
                        &mut mailbox.clone(),
                        (context.child("cache"), chain[4].context()),
                        [digested(chain[4].clone()), digested(chain[3].clone())],
                    )
                    .await
                );
            }

            // The proof settles both an existing request and a new one.
            let mut late = historical(16, &chain[4]);
            assert!(poll!(&mut late).is_pending());
            context.sleep(Duration::from_secs(1)).await;
            assert_eq!(poll!(&mut late), Poll::Ready(false));
            assert_eq!(poll!(&mut waiting), Poll::Ready(false));
            assert!(poll!(&mut unknown).is_pending());

            actor.abort();
            let _ = actor.await;
            if responds {
                marshal.abort().await;
            }
        });
    }

    #[test]
    fn acquisition_restarts_after_finalization() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let missing = TestBlock::child(&genesis, 1);
            let parent = TestBlock::child(&missing, 2);
            let block = TestBlock::child(&parent, 3);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let process_calls = app.process_calls.clone();
            let finalized_calls = app.finalized_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "acquisition-restart", &genesis, app).await;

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

            // Finalizing the missing block makes the pending acquisition unnecessary.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(missing), acknowledgement));
            parked
                .await
                .expect("finalization must release the obsolete acquisition");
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
            let mut processing = Processing {
                context: ContextCell::new(context.child("processing")),
                mailbox: receiver,
                provider: (),
                strategy: Sequential,
                marshal: marshal.mailbox.clone(),
                processor: Processor::new(
                    app,
                    test_databases(),
                    anchor(0, 0),
                    StatefulMetrics::new(context),
                    None,
                    Publisher::new(context).0,
                ),
                deferred_verifications: Vec::new(),
            };
            let actor = spawn_cell!(processing.context, processing.run());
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

        /// Wait for the covering proof to reach marshal while the shared block is held.
        async fn cover(&self, covering: &TestBlock, processed: Height) {
            self.report(covering);
            while self
                .marshal
                .mailbox
                .get_finalization(covering.height())
                .await
                .is_none()
            {
                reschedule().await;
            }
            assert_eq!(
                self.marshal.mailbox.get_processed().await,
                Some(Processed::Block(processed))
            );
        }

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
            processing_fence(&harness.mailbox).await;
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
            harness.cover(covered, parent.height()).await;

            // The delayed processing reads below the parent.
            assert_eq!(held.read().await, grandparent.digest());

            // The finalization reuses the processing, and the descendant verifies on the block.
            harness.processed(&context, covered.height()).await;
            assert!(verify_owner.await);
            assert_eq!(harness.process_calls.at(block.height()), 1);
            assert_eq!(harness.finalized_calls.at(block.height()), 0);
            assert_eq!(harness.process_calls.at(child.height()), 1);
            if matches!(covering, Covering::Descendant) {
                assert_eq!(harness.process_calls.at(grandchild.height()), 1);
            }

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
            processing_fence(&harness.mailbox).await;
            assert!(
                !held.release.is_closed(),
                "the live request must keep the shared processing"
            );

            // The winning sibling's finalization covers the shared block while it is held.
            harness.cover(&winning, applied.height()).await;

            // The shared processing reads below the stale request's history.
            assert_eq!(held.read().await, applied.digest());

            // The finalization reuses the processing, and the live request verifies.
            harness.processed(&context, winning.height()).await;
            assert!(verify_live.await);
            assert_eq!(harness.process_calls.at(shared.height()), 1);
            assert_eq!(harness.finalized_calls.at(shared.height()), 0);
            assert_eq!(harness.process_calls.at(winning.height()), 1);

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
        // The runner budget detects a finalization waiting on the losing branch.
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

            // The winner is acknowledged while the child's processing is still held.
            harness.report(&winning);
            harness.processed(&context, winning.height()).await;

            // The released processing reads below the losing block and finds the winner finalized
            // at its height. It yields no block and rejects the child.
            held.release
                .send(())
                .expect("the request must keep the held processing");
            assert!(!verify_child.await);
            assert!(held.read.await.is_err());

            // The application executes the child and reconstructs the winner once each.
            assert_eq!(harness.process_calls.at(child.height()), 1);
            assert_eq!(harness.finalized_calls.at(winning.height()), 1);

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

    /// A finalized sibling rules out the selected branch even if the next body never arrives.
    #[rstest::rstest]
    #[case::before_replay(false, false, false)]
    #[case::during_replay(true, false, false)]
    #[case::matching_prefix(true, true, false)]
    #[case::opaque_rival(true, false, true)]
    #[case::opaque_match(true, true, true)]
    fn replay_compares_the_selected_anchor_before_fetching(
        #[case] in_progress: bool,
        #[case] matches: bool,
        #[case] opaque: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // The request holds block 3. Nothing can serve block 2.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 4);
            let [one, two, three, four] = &chain[..] else {
                unreachable!()
            };
            let rival = TestBlock::child(&genesis, 9);
            let winner = if matches { one } else { &rival };
            let app = ReplayGatedApp::new(Height::zero(), []);
            let harness = HeldRead::with_app(&context, "replay-anchor", app, &[one, &rival]).await;
            let mut verify = if opaque {
                // Only the processed body can identify the branch at height 1.
                let marshal = harness.marshal.mailbox.clone();
                let digests = [genesis.digest(), one.digest(), two.digest(), three.digest()];
                let blocks = Blocks::new(
                    three.height(),
                    NZUsize!(1),
                    |_| None,
                    move |height| {
                        let body = marshal.subscribe(digests[height.get() as usize]);
                        async move { body.await.ok() }
                    },
                );
                let request = (context.child("verify"), four.context());
                let ancestry = Ancestry {
                    parent: digested(three.clone()),
                    blocks,
                };
                let mut mailbox = harness.mailbox.clone();
                let block = digested(four.clone());
                Box::pin(async move { mailbox.verify(request, block, ancestry).await })
                    as PendingRequest
            } else {
                let history = History::anchored([
                    genesis.digest(),
                    one.digest(),
                    two.digest(),
                    three.digest(),
                ]);
                harness.verification(context.child("verify"), four, three, history)
            };

            // Let replay process block 1 before the winner is known.
            if in_progress {
                assert!(poll!(&mut verify).is_pending());
                while harness.process_calls.at(one.height()) == 0 {
                    reschedule().await;
                }
                await_marshal_replies(&harness.mailbox, &harness.marshal.mailbox).await;
                assert!(poll!(&mut verify).is_pending());
            }

            // Apply the winner and let the verification run without another finalization.
            harness.report(winner);
            harness.processed(&context, winner.height()).await;
            if !in_progress {
                let _ = poll!(&mut verify);
            }
            processing_fence(&harness.mailbox).await;
            assert_eq!(harness.process_calls.at(two.height()), 0);
            if matches {
                assert!(poll!(&mut verify).is_pending());
                assert!(
                    harness
                        .marshal
                        .mailbox
                        .verified(two.context().round, digested(two.clone()))
                        .await
                );
                assert!(verify.await);
                assert_eq!(harness.process_calls.at(one.height()), 1);
            } else {
                assert_eq!(
                    verify.now_or_never(),
                    Some(false),
                    "a proven conflict must not wait for block 2"
                );
            }
            harness.stop().await;
        });
    }

    /// A queued job can lose its cached parent before acquisition, even across a budget yield.
    #[rstest::rstest]
    #[case::parent(3, false, false)]
    #[case::predecessor(2, false, false)]
    #[case::predecessor_in_progress(2, true, false)]
    #[case::cooperative_yield(2, false, true)]
    fn queued_replay_checks_its_cached_parent(
        #[case] cached: usize,
        #[case] late: bool,
        #[case] budget_yield: bool,
        #[values(false, true)] rival: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // The parent names block 2. Neither history nor Marshal can supply its body.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 4);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (mut mailbox, _guards, mut driver) =
                application_processing(&context, "queued-parent", app, test_databases()).await;
            let verifier = driver.processor.verifier();
            let cache = |block: &TestBlock| {
                verifier.process(
                    context.child("cache"),
                    digested(block.clone()),
                    fixtures::pending_blocks(block.height().previous().unwrap()),
                )
            };
            let (last, prefix) = chain[..cached].split_last().unwrap();
            for block in prefix {
                cache(block).await.unwrap();
            }

            // Register the final execution now and let it publish on either side of admission.
            let mut publish = Some(cache(last));
            if !late {
                publish.take().unwrap().await.unwrap();
            }

            // Admit the request without polling its first acquisition.
            let mut jobs = Verifications::new(
                driver.marshal.clone(),
                verifier,
                (),
                Sequential,
                context.child("jobs"),
            );
            let parent = digested(chain[2].clone());
            let ancestry = Ancestry {
                blocks: driver.marshal.blocks_with_parent(
                    parent.height(),
                    parent.digest(),
                    History::suffix([parent.digest()]),
                ),
                parent,
            };
            let mut request = std::pin::pin!(mailbox.verify(
                (context.child("request"), chain[3].context()),
                digested(chain[3].clone()),
                ancestry,
            ));
            assert!(poll!(&mut request).is_pending());
            let Some(Message::Verify(verify)) = driver.mailbox.recv().await else {
                panic!("expected a verification");
            };
            jobs.verify(verify);
            if let Some(publish) = publish {
                publish.await.unwrap();
            }

            // The first poll can yield before either select branch runs.
            if budget_yield {
                with_last_budget_unit(async {
                    task::consume_budget().await;
                    jobs.complete_ready();

                    // Let Tokio wake the queued job before this runtime exits.
                    task::yield_now().await;
                });
                assert!(poll!(&mut request).is_pending());
            }

            // Sealing a rival discards the cached branch before the job can use it.
            let winner = if rival {
                TestBlock::child(&genesis, 9)
            } else {
                chain[0].clone()
            };
            let applied = driver
                .processor
                .finalize(
                    &context,
                    |tip| driver.marshal.finalized_blocks(tip),
                    &digested(winner),
                    true,
                )
                .await
                .unwrap();
            assert!(applied.barrier.unwrap().durable().await);
            jobs.complete_ready();
            if rival {
                assert_eq!(poll!(request), Poll::Ready(false), "the cached parent lost");
            } else {
                assert!(jobs.drive(request).await);
            }
        });
    }

    /// The admission anchor and later seals can disprove either held block.
    #[rstest::rstest]
    #[case::parent(1, Some(1), true)]
    #[case::candidate(2, Some(2), true)]
    #[case::overtaken_candidate(1, Some(2), true)]
    #[case::matching_parent(1, None, false)]
    #[case::already_overtaken(3, Some(1), false)]
    fn queued_replay_remembers_the_admission_anchor(
        #[case] admit_at: u8,
        #[case] fork: Option<u8>,
        #[case] reject: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // The selected blocks have heights 1 and 2. Marshal has no canonical copy of 2.
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let block = TestBlock::child(&parent, 2);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, mut driver) =
                application_processing(&context, "admission-anchor", app, test_databases()).await;
            let verifier = driver.processor.verifier();

            // Queue the request at the selected cut, but let height 3 seal before it runs.
            let mut winner = genesis;
            let mut queued = None;
            for height in 1..=3 {
                let byte = if fork.is_some_and(|first| height >= first) {
                    height + 8
                } else {
                    height
                };
                winner = TestBlock::child(&winner, byte);
                let applied = driver
                    .processor
                    .finalize(
                        &context,
                        |tip| driver.marshal.finalized_blocks(tip),
                        &digested(winner.clone()),
                        true,
                    )
                    .await
                    .unwrap();
                assert!(applied.barrier.unwrap().durable().await);
                if height == admit_at {
                    let prepared = verifier.prepare(
                        &context,
                        Some(digested(block.clone())),
                        fixtures::ancestry(digested(parent.clone())),
                    );
                    queued = Some(verifier.acquire(
                        context.child("queued"),
                        driver.marshal.clone(),
                        prepared,
                    ));
                }
            }

            // A missing canonical body cannot erase a contradiction or establish one.
            let result = queued.unwrap().now_or_never();
            if reject {
                assert!(
                    matches!(
                        result,
                        Some(Err(
                            crate::stateful::actor::processor::PrepareBatchesError::Invalid
                        ))
                    ),
                    "missed a conflict while the request was queued"
                );
            } else {
                assert!(result.is_none());
            }
        });
    }

    /// A losing branch remains invalid after the candidate is overtaken.
    #[rstest::rstest]
    fn overtaken_replay_remembers_its_cached_prefix(#[values(false, true)] rival: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Only block 1 has a cached execution. Block 2 cannot be served.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let [one, two, three, four, _] = &chain[..] else {
                unreachable!()
            };
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, mut driver) =
                application_processing(&context, "queued-prefix", app, test_databases()).await;
            let verifier = driver.processor.verifier();
            verifier
                .process(
                    context.child("cache"),
                    digested(one.clone()),
                    fixtures::pending_blocks(genesis.height()),
                )
                .await
                .unwrap();

            // Select the cached prefix and queue the read above it.
            let blocks = driver.marshal.blocks_with_parent(
                three.height(),
                three.digest(),
                History::anchored([genesis.digest(), one.digest(), two.digest(), three.digest()]),
            );
            let ancestry = Ancestry {
                parent: digested(three.clone()),
                blocks,
            };
            let prepared = verifier.prepare(&context, Some(digested(four.clone())), ancestry);
            let mut prepared = verifier
                .acquire(context.child("search"), driver.marshal.clone(), prepared)
                .await
                .unwrap();
            assert!(matches!(
                verifier.next(&context, &mut prepared),
                Ok(Next::Acquire)
            ));
            let queued = verifier.acquire(context.child("read"), driver.marshal.clone(), prepared);

            // Advance past block 4 without giving Marshal a canonical copy.
            let mut parent = genesis;
            for (index, block) in chain.into_iter().enumerate() {
                parent = if rival {
                    TestBlock::child(&parent, 8 + index as u8)
                } else {
                    block
                };
                let applied = driver
                    .processor
                    .finalize(
                        &context,
                        |tip| driver.marshal.finalized_blocks(tip),
                        &digested(parent.clone()),
                        true,
                    )
                    .await
                    .unwrap();
                assert!(applied.barrier.unwrap().durable().await);
            }

            // A matching prefix alone cannot prove that the candidate won.
            let result = queued.now_or_never();
            if rival {
                assert!(
                    matches!(
                        result,
                        Some(Err(
                            crate::stateful::actor::processor::PrepareBatchesError::Invalid
                        ))
                    ),
                    "the known conflict must decide the request without a canonical body"
                );
            } else {
                assert!(result.is_none());
            }
        });
    }

    /// A watched ancestor can still be executing when its parent loses.
    #[rstest::rstest]
    fn replay_checks_the_parent_of_an_active_ancestor(#[values(false, true)] rival: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Another caller starts executing block 2 on the cached state of block 1.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let [one, two, three, four, five] = &chain[..] else {
                unreachable!()
            };
            let other = TestBlock::child(&genesis, 8);
            let (gate, started, release) = application_gate();
            let app = ReplayGatedApp::new(two.height(), [gate]);
            let harness = HeldRead::with_app(&context, "flight-parent", app, &[one, &other]).await;
            let history = History::anchored([genesis.digest()]);
            assert!(
                harness
                    .verification(context.child("first"), one, &genesis, history)
                    .await
            );
            let history = History::anchored([genesis.digest(), one.digest()]);
            let mut processing = harness.verification(context.child("second"), two, one, history);
            assert!(poll!(&mut processing).is_pending());
            started.await.unwrap();

            // To discover block 1, this reader needs the unavailable body of block 2.
            let history = History::suffix([two.digest(), three.digest(), four.digest()]);
            let mut request = harness.verification(context.child("read"), five, four, history);
            assert!(poll!(&mut request).is_pending());
            await_marshal_replies(&harness.mailbox, &harness.marshal.mailbox).await;
            assert!(poll!(&mut request).is_pending());

            // A competing seal decides the reader without finishing the shared work.
            harness.report(if rival { &other } else { one });
            harness.processed(&context, one.height()).await;
            processing_fence(&harness.mailbox).await;
            assert!(poll!(&mut processing).is_pending());
            assert_eq!(request.now_or_never(), rival.then_some(false));
            release.send(()).unwrap();
            assert_eq!(processing.await, !rival);
            harness.stop().await;
        });
    }

    /// A canceled execution can reveal the parent of a body the reader still lacks.
    #[rstest::rstest]
    fn replay_remembers_the_parent_after_cancellation_and_a_matching_seal(
        #[values(4, 5)] held: usize,
        #[values(false, true)] rival: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // The held parent names block 3 directly or through the supplied suffix.
            //
            //     0 -> 1 -> 2 -> 3 -> 4 -> 5 -> 6
            //           \        ^
            //            2'      missing
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 6);
            let [one, two, three, ..] = &chain[..] else {
                unreachable!()
            };
            let other = TestBlock::child(one, 8);
            let (gate, started, mut release) = application_gate();
            let app = ReplayGatedApp::new(three.height(), [gate]);
            let harness =
                HeldRead::with_app(&context, "flight-retry", app, &[one, two, &other]).await;
            let history = History::anchored([genesis.digest()]);
            assert!(
                harness
                    .verification(context.child("one"), one, &genesis, history)
                    .await
            );
            let history = History::anchored([genesis.digest(), one.digest()]);
            assert!(
                harness
                    .verification(context.child("two"), two, one, history)
                    .await
            );

            // Only the other request has block 3. Stop it before it can publish state.
            let history = History::suffix(
                chain[2..held]
                    .iter()
                    .map(TestBlock::digest)
                    .collect::<Vec<_>>(),
            );
            let mut read = harness.verification(
                context.child("read"),
                &chain[held],
                &chain[held - 1],
                history,
            );
            assert!(poll!(&mut read).is_pending());
            await_marshal_replies(&harness.mailbox, &harness.marshal.mailbox).await;
            let mut processing = harness.verification(
                context.child("three"),
                three,
                two,
                History::suffix([two.digest()]),
            );
            assert!(poll!(&mut processing).is_pending());
            started.await.unwrap();
            drop(processing);
            release.closed().await;

            // Block 1 leaves both branches possible. Let the read restart before deciding 2.
            harness.report(one);
            harness.processed(&context, one.height()).await;
            await_marshal_replies(&harness.mailbox, &harness.marshal.mailbox).await;
            assert!(poll!(&mut read).is_pending());
            harness.report(if rival { &other } else { two });
            harness.processed(&context, two.height()).await;
            processing_fence(&harness.mailbox).await;
            assert_eq!(read.now_or_never(), rival.then_some(false));
            harness.stop().await;
        });
    }

    /// A watched link can lose while its reader is ready but has not run again.
    #[rstest::rstest]
    #[case::evicted_rival(true, 1, Some(1), None)]
    #[case::retained_matching(true, 1, None, None)]
    #[case::overtaken_rival(false, 2, Some(1), None)]
    #[case::overtaken_matching(false, 2, None, None)]
    #[case::overtaken_parent(false, 6, Some(4), None)]
    #[case::overtaken_without_conflict(false, 6, None, None)]
    #[case::queued_rival(false, 2, Some(1), Some(1))]
    #[case::queued_matching(false, 2, None, Some(1))]
    #[case::queued_eviction(true, 1, Some(1), Some(2))]
    #[case::queued_survivor(true, 1, None, Some(2))]
    #[case::queued_cancelled(false, 1, Some(1), Some(2))]
    #[case::queued_cancelled_compatible(false, 1, None, Some(2))]
    fn replay_preserves_a_watched_link_across_seals(
        #[case] cached: bool,
        #[case] through: u8,
        #[case] fork: Option<u8>,
        #[case] queued: Option<u8>,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 6);
            let [one, two, three, four, five, _] = &chain[..] else {
                unreachable!()
            };
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, mut driver) =
                application_processing(&context, "watch-seal", app, test_databases()).await;
            let verifier = driver.processor.verifier();

            // A cached sibling makes the search inspect the selected commitment
            // before the first range poll. A sibling alone cannot rule it out.
            if queued.is_some() {
                verifier
                    .process(
                        context.child("sibling"),
                        digested(TestBlock::child(&genesis, 9)),
                        fixtures::pending_blocks(Height::zero()),
                    )
                    .await
                    .unwrap();
            }

            // A suffix needs block 2 to discover block 1. The sparse source
            // knows one commitment and can never deliver its body.
            let blocks = if cached && queued.is_none() {
                driver.marshal.blocks_with_parent(
                    four.height(),
                    four.digest(),
                    History::suffix([two.digest(), three.digest(), four.digest()]),
                )
            } else {
                let index = queued.unwrap_or(1);
                let selected = chain[usize::from(index - 1)].digest();
                Blocks::new(
                    four.height(),
                    NZUsize!(1),
                    move |height| (height.get() == u64::from(index)).then_some(selected),
                    |_| async { None },
                )
            };
            let ancestry = Ancestry {
                parent: digested(four.clone()),
                blocks,
            };
            let prepared = verifier.prepare(&context, Some(digested(five.clone())), ancestry);
            let prepared = verifier
                .acquire(context.child("search"), driver.marshal.clone(), prepared)
                .await
                .unwrap();
            let mut read = futures::stream::FuturesUnordered::from_iter([verifier.acquire(
                context.child("read"),
                driver.marshal.clone(),
                prepared,
            )]);
            if queued.is_none() {
                assert!(poll!(read.next()).is_pending());
            }

            // Processing may finish or lose its last caller before the reader runs.
            // Both orders establish which parent block 2 builds on.
            if cached || queued == Some(2) {
                for block in [one, two] {
                    let processing = verifier.process(
                        context.child("cache"),
                        digested(block.clone()),
                        fixtures::pending_blocks(block.height().previous().unwrap()),
                    );
                    if !cached && block.height() == two.height() {
                        drop(processing);
                    } else {
                        processing.await.unwrap();
                    }
                }
            }

            // Seal the intervening heights without polling the reader.
            let mut winner = genesis;
            for height in 1..=through {
                winner = if fork.is_some_and(|fork| height >= fork) {
                    TestBlock::child(&winner, 8 + height)
                } else {
                    chain[usize::from(height) - 1].clone()
                };
                let applied = driver
                    .processor
                    .finalize(
                        &context,
                        |tip| driver.marshal.finalized_blocks(tip),
                        &digested(winner.clone()),
                        true,
                    )
                    .await
                    .unwrap();
                assert!(applied.barrier.unwrap().durable().await);
            }

            // With no canonical body, a matching parent alone cannot settle
            // an overtaken candidate. A conflicting parent still rules it out.
            let outcome = poll!(read.next());
            if fork.is_some() {
                assert!(
                    matches!(
                        outcome,
                        Poll::Ready(Some(Err(
                            crate::stateful::actor::processor::PrepareBatchesError::Invalid
                        )))
                    ),
                    "lost the watched conflict"
                );
            } else if through > 5 {
                assert!(outcome.is_pending());
            } else {
                assert!(matches!(outcome, Poll::Ready(Some(Ok(_)))));
            }
        });
    }

    /// Sealing an earlier block need not discard work on a later, still live state.
    #[rstest::rstest]
    fn replay_keeps_a_processed_prefix_without_metadata(#[values(false, true)] rival: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Process two ancestors and withhold the third. The source cannot name
            // any of them without acquiring a body.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let winner = if rival {
                TestBlock::child(&genesis, 8)
            } else {
                chain[0].clone()
            };
            let app = ReplayGatedApp::new(Height::zero(), []);
            let harness = HeldRead::with_app(
                &context,
                "opaque-prefix",
                app,
                &[&winner, &chain[0], &chain[1]],
            )
            .await;
            let reads = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&reads);
            let digests: Vec<_> = chain.iter().map(|b| b.digest()).collect();
            let marshal = harness.marshal.mailbox.clone();
            let blocks = Blocks::new(
                chain[3].height(),
                NZUsize!(1),
                |_| None,
                move |height| {
                    count.fetch_add(1, Ordering::Relaxed);
                    let receiver = marshal.subscribe(digests[height.get() as usize - 1]);
                    async move { receiver.await.ok() }
                },
            );
            let mut mailbox = harness.mailbox.clone();
            let mut verify = Box::pin(mailbox.verify(
                (context.child("verify"), chain[4].context()),
                digested(chain[4].clone()),
                Ancestry {
                    parent: digested(chain[3].clone()),
                    blocks,
                },
            ));
            assert!(poll!(&mut verify).is_pending());
            while reads.load(Ordering::Relaxed) < 3 {
                reschedule().await;
            }

            // The cached block 2 either survives or is discarded. Neither result
            // needs a second delivery of a processed ancestor.
            harness.report(&winner);
            harness.processed(&context, winner.height()).await;
            processing_fence(&harness.mailbox).await;
            assert_eq!(reads.load(Ordering::Relaxed), 3);
            if rival {
                assert_eq!(verify.now_or_never(), Some(false));
            } else {
                assert!(poll!(&mut verify).is_pending());
                assert!(
                    harness
                        .marshal
                        .mailbox
                        .verified(chain[2].context().round, digested(chain[2].clone()))
                        .await
                );
                assert!(verify.await);
            }
            harness.stop().await;
        });
    }

    /// A range can reveal the held block's predecessor after the initial search.
    #[rstest::rstest]
    #[case::digest(true, false)]
    #[case::body(false, false)]
    #[case::above_gap(true, true)]
    fn replay_checks_the_predecessor_revealed_after_search(
        #[case] metadata: bool,
        #[case] gap: bool,
        #[values(false, true)] rival: bool,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, driver) =
                application_processing(&context, "late-parent", app, test_databases()).await;
            let verifier = driver.processor.verifier();

            // A cached sibling makes the sparse search sample height two above a gap at one.
            let base = if gap {
                let one = TestBlock::child(&genesis, 5);
                let two = TestBlock::child(&one, 6);
                for block in [one, two] {
                    let tip = block.height().previous().unwrap();
                    verifier
                        .process(
                            context.child("cache"),
                            digested(block),
                            fixtures::pending_blocks(tip),
                        )
                        .await
                        .unwrap();
                }
                TestBlock::child(&genesis, 1)
            } else {
                genesis
            };

            // Search without any metadata for the selected branch.
            let expected = TestBlock::child(&base, 2);
            let parent = TestBlock::child(&expected, 3);
            let block = digested(TestBlock::child(&parent, 4));
            let selected = if rival {
                TestBlock::child(&base, 9)
            } else {
                expected
            };
            let digest = selected.digest();
            let position = selected.height();
            let visible = Arc::new(AtomicBool::new(false));
            let requested = Arc::new(AtomicBool::new(false));
            let reveal = visible.clone();
            let seen = requested.clone();
            let blocks = Blocks::new(
                parent.height(),
                NZUsize!(1),
                move |height| {
                    (height == position && visible.swap(false, Ordering::Relaxed)).then_some(digest)
                },
                move |height| {
                    assert_eq!(height, Height::new(1));
                    assert!(!seen.swap(true, Ordering::Relaxed));
                    let body = (!metadata).then(|| digested(selected.clone()));
                    async move { body }
                },
            );
            let ancestry = Ancestry {
                parent: digested(parent),
                blocks,
            };
            let prepared = verifier.prepare(&context, Some(block), ancestry);
            let mut prepared = verifier
                .acquire(context.child("search"), driver.marshal.clone(), prepared)
                .await
                .unwrap();
            assert!(matches!(
                verifier.next(&context, &mut prepared),
                Ok(Next::Acquire)
            ));

            // A contradictory digest rules out the read. A contradictory body must
            // never reach processing, even when it extends the applied state.
            reveal.store(metadata, Ordering::Relaxed);
            let next = verifier
                .acquire(context.child("read"), driver.marshal, prepared)
                .now_or_never()
                .map(|result| result.and_then(|mut ready| verifier.next(&context, &mut ready)));
            assert!(!reveal.load(Ordering::Relaxed));
            assert_eq!(requested.load(Ordering::Relaxed), !metadata || !rival);
            match next {
                Some(Err(crate::stateful::actor::processor::PrepareBatchesError::Invalid)) => {
                    assert!(rival)
                }
                Some(Ok(Next::Process(block, _))) => {
                    assert_eq!(block.digest(), digest);
                    assert!(
                        !metadata && !rival,
                        "replay scheduled the wrong predecessor"
                    );
                }
                None => assert!(metadata && !rival),
                _ => panic!("unexpected replay step"),
            }
        });
    }

    /// A held block names one parent, even across a gap in resident metadata.
    #[rstest::rstest]
    fn replay_checks_the_selected_parent_before_retrying(#[values(false, true)] rival: bool) {
        deterministic::Runner::default().start(|context| async move {
            // Only height 3 has metadata. The cache contains the entire valid prefix.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, driver) =
                application_processing(&context, "mismatched-cache", app, test_databases()).await;
            let verifier = driver.processor.verifier();
            for block in &chain[..3] {
                verifier
                    .process(
                        context.child("cache"),
                        digested(block.clone()),
                        fixtures::pending_blocks(block.height().previous().unwrap()),
                    )
                    .await
                    .unwrap();
            }
            let selected = if rival {
                TestBlock::child(&chain[1], 9).digest()
            } else {
                chain[2].digest()
            };
            let parent = digested(chain[3].clone());
            let block = digested(chain[4].clone());
            let blocks = Blocks::new(
                parent.height(),
                NZUsize!(1),
                move |height| (height == Height::new(3)).then_some(selected),
                |_| async { panic!("the held parent and cached state settle this request") },
            );

            // An inconsistent digest must fail before reselecting the same cached state.
            let mut prepared = verifier.prepare(&context, Some(block), Ancestry { parent, blocks });
            for _ in 0..3 {
                match verifier
                    .acquire(context.child("replay"), driver.marshal.clone(), prepared)
                    .await
                {
                    Err(crate::stateful::actor::processor::PrepareBatchesError::Invalid)
                        if rival =>
                    {
                        return;
                    }
                    Ok(next) => prepared = next,
                    _ => panic!("unexpected replay outcome"),
                }
                match verifier.next(&context, &mut prepared).unwrap() {
                    Next::Process(block, _) if !rival && block.height() == Height::new(4) => return,
                    Next::Acquire => (),
                    _ => panic!("unexpected replay step"),
                }
            }
            panic!("replayed the same contradictory suffix");
        });
    }

    /// Sparse metadata can identify a cached prefix below a missing digest.
    #[test]
    fn replay_progresses_past_a_sparse_cache_hit() {
        deterministic::Runner::default().start(|context| async move {
            // Cache block 1 and leave the digests between it and block 4 unknown.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let app = ReplayGatedApp::new(Height::zero(), []);
            let (_mailbox, _guards, driver) =
                application_processing(&context, "sparse-cache", app, test_databases()).await;
            let verifier = driver.processor.verifier();
            verifier
                .process(
                    context.child("cache"),
                    digested(chain[0].clone()),
                    fixtures::pending_blocks(genesis.height()),
                )
                .await
                .unwrap();
            let parent = digested(chain[3].clone());
            let block = digested(chain[4].clone());
            let digest = chain[0].digest();
            let tip = parent.digest();
            let blocks = Blocks::new(
                parent.height(),
                NZUsize!(1),
                move |height| match height.get() {
                    1 => Some(digest),
                    4 => Some(tip),
                    _ => None,
                },
                move |height| {
                    let body = digested(chain[height.get() as usize - 1].clone());
                    async move { Some(body) }
                },
            );

            // Both the search and the body read can complete immediately.
            let mut prepared = verifier.prepare(&context, Some(block), Ancestry { parent, blocks });
            for _ in 0..3 {
                prepared = verifier
                    .acquire(context.child("replay"), driver.marshal.clone(), prepared)
                    .await
                    .unwrap();
                match verifier.next(&context, &mut prepared).unwrap() {
                    Next::Process(block, _) => {
                        assert_eq!(block.height(), Height::new(2));
                        return;
                    }
                    Next::Acquire => (),
                    Next::Complete => panic!("the candidate needs its missing ancestors"),
                }
            }
            panic!("replay restarted the same search without reading block 2");
        });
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

    /// A cached intermediate state can replace a body needed by either discovery or a range.
    #[rstest::rstest]
    #[case::discover(2, true)]
    #[case::cold_suffix(2, false)]
    #[case::walk_in_progress(3, false)]
    #[case::range(0, true)]
    fn replay_wakes_for_a_cached_intermediate_ancestor(#[case] start: usize, #[case] cached: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Marshal has only block 3. Optionally start with block 1 cached.
            let genesis = TestBlock::new(0, 0);
            let chain = successors(&genesis, 5);
            let [one, two, three, four, five] = &chain[..] else {
                unreachable!()
            };
            let app = ReplayGatedApp::new(Height::zero(), []);
            let harness = HeldRead::with_app(&context, "cache-intermediate", app, &[three]).await;
            if cached {
                assert!(
                    harness
                        .verification(
                            context.child("first"),
                            one,
                            &genesis,
                            History::anchored([genesis.digest()])
                        )
                        .await
                );
            }

            // The range needs block 2 or its state. A suffix may reveal that
            // dependency only after the walk has read block 3.
            let digests = [
                genesis.digest(),
                one.digest(),
                two.digest(),
                three.digest(),
                four.digest(),
            ];
            let history = if start == 0 {
                History::anchored(digests)
            } else {
                History::suffix(&digests[start..])
            };
            let mut request = harness.verification(context.child("waiting"), five, four, history);
            assert!(poll!(&mut request).is_pending());
            await_marshal_replies(&harness.mailbox, &harness.marshal.mailbox).await;
            assert!(poll!(&mut request).is_pending());

            // Only the processor sees block 2. Resume above it and execute each block once.
            assert!(
                harness
                    .verification(
                        context.child("supply"),
                        two,
                        one,
                        History::suffix([one.digest()])
                    )
                    .await
            );
            assert!(request.await);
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
}
