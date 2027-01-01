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
    simplex::marshal::{
        ancestry::BlockProvider,
        core::{Mailbox as MarshalMailbox, Variant},
    },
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
/// the actor stops or storage interrupts the operation. Panics unless
/// [`Durability::needs_barrier`] holds.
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
    MarshalMailbox<A::Verifier, V, N>: BlockProvider<Block = A::Block>,
    T: Strategy,
{
    assert!(
        durability.needs_barrier(),
        "barrier requires uncovered applied state and no active barrier",
    );

    let height = durability.applied();
    let Some(Ok(barrier)) =
        until_stopped(context, verifications.drive(processor.start_sync())).await
    else {
        return false;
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
    MarshalMailbox<A::Verifier, V, N>: BlockProvider<Block = A::Block>,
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
                Step::Message(Message::Propose(request, ancestry)) => {
                    // The proposal recovers its parent and builds as a request of its own. The
                    // loop does not wait for it.
                    verifications.acquire(Request::Recover(request), ancestry);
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
                                &self.marshal,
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
                    let Some(Ok(())) = until_stopped(self.context.as_present(), pruned).await else {
                        return;
                    };

                    // Publish the pruned view to release old snapshots. If a barrier is due, it
                    // publishes the view when it starts.
                    if !durability.needs_barrier() {
                        let published = verifications.drive(self.processor.publish_snapshot());
                        let Some(Ok(())) = until_stopped(self.context.as_present(), published).await else {
                            return;
                        };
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
            processor::{Processor, Pruning},
        },
        db::{DatabaseSet, Publisher, Reader, Single, SnapshotsOf, Subscriber},
        tests::{
            fixtures,
            mocks::{
                AppCall, DbCall, FlushControl, GatedStrategy, TestApp, TestBlock, TestDatabases,
                TestDb, TestMerkleized, TestScheme, TestUnmerkleized, TestVariant, anchor,
                digested, test_databases,
            },
        },
    };
    use commonware_actor::mailbox as actor_mailbox;
    use commonware_consensus::{
        Application as _, Automaton as _, Block as _, CertifiableAutomaton as _,
        CertifiableBlock as _, Handoff, Heightable as _, Reporter as _, Reporters,
        simplex::{
            marshal::{
                Update,
                ancestry::{self, Ancestry, BoxedAncestry},
                core::{Mailbox as MarshalMailbox, Processed},
                standard::Deferred,
            },
            mocks::scheme as scheme_mocks,
            types::Activity,
        },
        types::{FixedEpocher, Height},
    };
    use commonware_cryptography::{Digested, Digestible as _, ed25519};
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
    use futures::{FutureExt as _, Stream, StreamExt as _, poll};
    use rand_core::CryptoRng;
    use std::{
        collections::{BTreeMap, VecDeque},
        num::NonZeroUsize,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Poll, Waker},
        time::Duration,
    };
    use tracing::Span;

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
            _ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Handoff<Proposed<Self, deterministic::Context>>, ExecutionError> {
            self.hold_proposal().await;
            Ok(Handoff::Wait)
        }

        async fn propose(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
            self.hold_proposal().await;
            Ok(None)
        }

        async fn process(
            &mut self,
            context: (deterministic::Context, Self::Context),
            mut ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            finality: Finality,
        ) -> Result<Option<TestMerkleized>, ExecutionError> {
            if ancestry.next().await.is_none() {
                return Ok(None);
            }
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
        ) -> Result<Self::Captured, ExecutionError> {
            Ok(())
        }

        async fn finalized(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            _captured: Self::Captured,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) -> Result<(), ExecutionError> {
            Ok(())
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
            _ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
            panic!("read-gated application proposal is not used")
        }

        async fn process(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            mut ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _finality: Finality,
        ) -> Result<Option<TestMerkleized>, ExecutionError> {
            let Some(block) = ancestry.next().await else {
                return Ok(None);
            };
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
        ) -> Result<Self::Captured, ExecutionError> {
            Ok(())
        }

        async fn finalized(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            _captured: Self::Captured,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) -> Result<(), ExecutionError> {
            Ok(())
        }
    }

    /// Gates taken, in order, by `process` calls for blocks at each height.
    type ProcessGates = Arc<Mutex<BTreeMap<Height, VecDeque<ApplicationGate>>>>;

    #[derive(Clone)]
    struct ReplayGatedApp {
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
            ancestry: impl Ancestry<Self::Block>,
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
            ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
            let gate = self.proposal_gate.lock().take();
            if let Some(mut gate) = gate {
                *self.build_context.lock() = Some((context.0, Span::current()));
                let _ = gate.started.send(());
                let _ = (&mut gate.release).await;
            }
            let mut ancestry = Box::pin(ancestry);
            let Some(parent) = ancestry.next().await else {
                return Ok(None);
            };
            Ok(Some(Proposed {
                block: TestBlock::child(parent.inner(), 9),
                merkleized: TestMerkleized,
            }))
        }

        async fn process(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            mut ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            finality: Finality,
        ) -> Result<Option<TestMerkleized>, ExecutionError> {
            let Some(block) = ancestry.next().await else {
                return Ok(None);
            };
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
            Ok((self.unexecutable != Some(block.height())).then_some(TestMerkleized))
        }

        async fn capture(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: &Self::Block,
            _batches: &TestMerkleized,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) -> Result<Self::Captured, ExecutionError> {
            self.capture_calls.fetch_add(1, Ordering::SeqCst);
            Ok(block.height())
        }

        async fn finalized(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            height: Self::Captured,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) -> Result<(), ExecutionError> {
            self.applied_finalizations.lock().push(height);
            let gate = self.finalized_gate.lock().take();
            if let Some(mut gate) = gate {
                let _ = gate.started.send(());
                let _ = (&mut gate.release).await;
            }
            Ok(())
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
        drop(mailbox.subscribe_databases().await.unwrap());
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
        processor.publish_snapshot().await.unwrap();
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
                            ancestry::from_iter([digested(first_block), digested(first_genesis)]),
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
                            ancestry::from_iter([digested(second_block), digested(genesis)]),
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
                ancestry::from_iter([digested(block), digested(genesis)]),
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
            let mut verify = Box::pin(mailbox.verify(
                (context.child("caller"), block_context),
                ancestry::from_iter([digested(block), digested(genesis)]),
            ));
            assert!(poll!(&mut verify).is_pending());
            started.await.expect("application task should start");

            // The application's release gate closes once the actor drops the abandoned
            // verification's processing.
            drop(verify);
            release.closed().await;

            // A verification whose blocks never arrive is still acquiring them once the actor has
            // answered a later database subscription. Its caller's cancellation drops that
            // acquisition along with the ancestry it holds.
            let subscriber = mailbox.clone();
            let pending = TestBlock::new(2, 2);
            let (unavailable, gate, mut released) = GatedAncestry::new([]);
            let mut acquiring = Box::pin(
                mailbox.verify((context.child("acquiring"), pending.context()), unavailable),
            );
            assert!(poll!(&mut acquiring).is_pending());
            processing_fence(&subscriber).await;
            assert!(!gate.lock().wakers.is_empty());
            assert!(poll!(&mut released).is_pending());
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
            let mut incomplete = Box::pin(mailbox.verify(
                (context.child("empty"), block1.context()),
                ancestry::from_iter([]),
            ));
            assert!(poll!(&mut incomplete).is_pending());
            processing_fence(&subscriber).await;
            drop(incomplete);

            let mut first = Box::pin(mailbox.verify(
                (context.child("first"), block1.context()),
                ancestry::from_iter([digested(block1.clone()), digested(genesis)]),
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
            let mut incomplete = Box::pin(mailbox.verify(
                (context.child("missing_parent"), block2.context()),
                ancestry::from_iter([digested(block2.clone())]),
            ));
            assert!(poll!(&mut incomplete).is_pending());
            processing_fence(&subscriber).await;
            drop(incomplete);

            let mut second = Box::pin(mailbox.verify(
                (context.child("second"), block2.context()),
                ancestry::from_iter([digested(block2), digested(block1)]),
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
                ancestry::from_iter([digested(block), digested(genesis)]),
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
                        ancestry::from_iter([digested(child.clone()), digested(parent.clone())]),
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
                            ancestry::from_iter([
                                digested(parent.clone()),
                                digested(genesis.clone())
                            ]),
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
                ancestry::from_iter([digested(child), digested(parent.clone())]),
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
                ancestry::from_iter([digested(parent.clone()), digested(genesis)]),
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
                ancestry::from_iter([digested(parent.clone()), digested(genesis)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            started.await.expect("parent replay must start");

            // Verifying the child fetches the parent's ancestor from marshal and then waits for
            // the proposal's replay of their parent.
            let mut verifier = mailbox.clone();
            let mut verify = Box::pin(verifier.verify(
                (context.child("verify_child"), child.context()),
                ancestry::from_iter([digested(child), digested(parent.clone())]),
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
        let ancestry = ancestry::from_iter(blocks);
        let mut mailbox = mailbox.clone();
        Box::pin(async move {
            match request {
                Managed::Verify => mailbox.verify((runtime, block.context()), ancestry).await,
                Managed::Prepare => match mailbox
                    .prepare((runtime, build_context), ancestry, ())
                    .await
                {
                    Handoff::Vote(built) => built.parent() == block.digest(),
                    _ => false,
                },
                Managed::Propose => mailbox
                    .propose((runtime, build_context), ancestry, ())
                    .await
                    .is_some_and(|built| built.parent() == block.digest()),
            }
        })
    }

    /// Sends the verification of `block` and a handoff build on it, the verification first if
    /// `verify_first`. The second request is sent once `started` reports that the first has
    /// reached the application, and both are returned once the second has fetched its blocks from
    /// marshal and joined the first's execution.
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
        let mut verify: PendingRequest = Box::pin(async move {
            verifier
                .verify(verify_context, ancestry::from_iter(verify_blocks))
                .await
        });
        let mut proposer = mailbox.clone();
        let prepare_context = (
            context.child("prepare"),
            TestBlock::child(block, 0xff).context(),
        );
        let mut prepare: PendingPrepare = Box::pin(async move {
            proposer
                .prepare(prepare_context, ancestry::from_iter(blocks), ())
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

        // The second request joins the first's execution once marshal has answered its ancestry
        // request.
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
            let mut first = Box::pin(first_verifier.verify(
                (context.child("first"), block.context()),
                ancestry::from_iter(blocks.clone()),
            ));
            assert!(poll!(&mut first).is_pending());
            started
                .await
                .expect("first verification must process the block");
            let mut second_verifier = mailbox.clone();
            let mut second = Box::pin(second_verifier.verify(
                (context.child("second"), block.context()),
                ancestry::from_iter(blocks),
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
                async move { verifier.verify(request, ancestry::from_iter(blocks)).await }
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
                ancestry::from_iter([digested(block.clone()), digested(genesis)]),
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
                ancestry::from_iter([digested(child.clone()), digested(block.clone())]),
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

            // Recovery fetches the immediate parent from marshal. The gate proves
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
                ancestry::from_iter([digested(block), digested(genesis)]),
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
                        ancestry::from_iter([digested(first.clone()), digested(genesis)]),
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
                ancestry::from_iter([digested(block), digested(parent)]),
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
                        ancestry::from_iter([digested(built.clone()), digested(parent)]),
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
                        ancestry::from_iter([digested(child.clone()), digested(parent.clone())]),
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
                        ancestry::from_iter([digested(conflicting), digested(genesis)]),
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
                ancestry::from_iter([digested(block), digested(verify_genesis)]),
            ));
            let subscriber = mailbox.clone();
            assert!(poll!(&mut verify).is_pending());
            verify_started.await.expect("verification should start");

            let proposal_context = TestBlock::child(&genesis, 2).context();
            let mut proposal = Box::pin(mailbox.propose(
                (context.child("propose"), proposal_context),
                ancestry::from_iter([digested(genesis)]),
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
            let app = TestApp::default().with_hook(AppCall::Process, move || {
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
                ancestry::from_iter([digested(first), digested(genesis.clone())]),
            ));
            assert!(poll!(&mut verify).is_pending());
            entered.await.unwrap();

            // The next candidate is rejected. Only its caller receives a verdict.
            let second = TestBlock::child(&genesis, 2);
            let valid = mailbox
                .verify(
                    (context.child("second"), second.context()),
                    ancestry::from_iter([digested(second), digested(genesis)]),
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
    fn interrupted_finalized_read(
        #[case] error: fn() -> RuntimeError,
        #[values(AppCall::Process, AppCall::Capture, AppCall::Finalized)] call: AppCall,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // A real read error can arrive in the same poll that signals shutdown.
            let stop = context.child("stop");
            let app = TestApp::default().with_hook(call, move || {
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

            // Only the last hook sees applied state. No failed call may acknowledge it.
            let result = std::panic::AssertUnwindSafe(processing.run())
                .catch_unwind()
                .await;
            assert_eq!(
                control.applied.load(Ordering::Relaxed),
                usize::from(call == AppCall::Finalized)
            );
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
            let call = if build {
                AppCall::Propose
            } else {
                AppCall::Process
            };
            let app = TestApp::default().with_hook(call, fail);
            let (mut mailbox, _guards, processing) =
                application_processing(&context, "execution-failure", app, test_databases()).await;

            // Keep the request alive until the actor observes the failure.
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let request = (context.child("request"), block.context());
            if build {
                let mut proposal = Box::pin(mailbox.propose(
                    request,
                    ancestry::from_iter([digested(genesis)]),
                    (),
                ));
                assert!(poll!(&mut proposal).is_pending());
                processing.run().await;
            } else {
                let mut verification = Box::pin(mailbox.verify(
                    request,
                    ancestry::from_iter([digested(block), digested(genesis)]),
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
                ancestry::from_iter([digested(genesis.clone())]),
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
                        ancestry::from_iter([digested(block), digested(genesis)]),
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
                .map(|_| mailbox.enqueue_verification(Span::none(), ancestry::from_iter([])))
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
                ancestry::from_iter([digested(genesis.clone())]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            proposal_started.await.expect("proposal should start");

            let block = TestBlock::child(&genesis, 2);
            let consensus_context = block.context();
            let mut verify = Box::pin(mailbox.verify(
                (context.child("verify"), consensus_context),
                ancestry::from_iter([digested(block), digested(genesis)]),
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
                ancestry::from_iter([digested(genesis)]),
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
            let app = TestApp::default().with_hook(AppCall::Propose, {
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
                    .propose(proposal_context, ancestry::from_iter([parent]), ())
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
            let app = TestApp::default().with_hook(AppCall::Propose, move || {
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
                ancestry::from_iter([digested(genesis)]),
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
                .with_hook(AppCall::Propose, move || {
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
                ancestry::from_iter([digested(one)]),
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
            let app = TestApp::default().with_hook(AppCall::Propose, move || {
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
            let mut verifier = mailbox.clone();
            let (unavailable, gate, _) = GatedAncestry::new([digested(two.clone())]);
            let mut waiting =
                Box::pin(verifier.verify((context.child("verify"), two.context()), unavailable));
            assert!(poll!(&mut waiting).is_pending());

            // Let the build settle before interrupting either storage call.
            let mut proposal = Box::pin(mailbox.propose(
                (context.child("propose"), two.context()),
                ancestry::from_iter([digested(one)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            select! {
                _ = entered => {},
                _ = &mut actor => panic!("build must start before the actor exits"),
            }
            assert_eq!(application_tasks(&context), (1, 0));
            assert!(!gate.lock().wakers.is_empty());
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
                        ancestry::from_iter([digested(built.clone()), digested(genesis)]),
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
                        ancestry::from_iter([digested(child.clone()), digested(built)]),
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
                        ancestry::from_iter([digested(built.clone()), digested(parent)]),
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
                        ancestry::from_iter([
                            digested(child.clone()),
                            digested(built.clone()),
                            digested(genesis),
                        ]),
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

            // The parent's own parent is neither cached nor held by marshal, so the proposal
            // waits on marshal for it, even after marshal has answered later requests, while
            // database subscriptions received after the proposal resolve.
            let genesis = TestBlock::new(0, 0);
            let outgoing = TestBlock::child(&genesis, 1);
            let parent = TestBlock::child(&outgoing, 2);
            let mut proposer = mailbox.clone();
            let mut proposal = Box::pin(proposer.propose(
                (
                    context.child("propose"),
                    TestBlock::child(&parent, 3).context(),
                ),
                ancestry::from_iter([digested(parent)]),
                (),
            ));
            assert!(poll!(&mut proposal).is_pending());
            await_marshal_replies(&mailbox, &marshal.mailbox).await;
            assert!(poll!(&mut proposal).is_pending());

            // Ending the ancestor subscription declines the proposal.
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
                ancestry::from_iter([digested(outgoing.clone()), digested(genesis.clone())]),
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
            let mut handoff = deferred
                .prepare(TestBlock::child(&parent, 3).context())
                .await;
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
            let optimistic = deferred.verify(parent.context(), parent.digest()).await;
            assert_eq!(optimistic.await, Ok(true));
            let certify = deferred
                .certify(parent.context().round, parent.digest())
                .await;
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
                ancestry::from_iter([digested(genesis.clone())]),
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
            drop(first_marker.await.unwrap());
            assert!(poll!(&mut second_marker).is_pending());
            apply_release
                .send(())
                .expect("second finalization should remain active");
            drop(second_marker.await.unwrap());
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
                ancestry::from_iter([digested(winner.clone()), digested(genesis)]),
            ));
            assert!(poll!(&mut verify_winner).is_pending());
            winner_started
                .await
                .expect("winner verification should start");
            let mut child_verifier = mailbox.clone();
            let mut verify_child = Box::pin(child_verifier.verify(
                (context.child("verify_child"), child.context()),
                ancestry::from_iter([digested(child), digested(winner.clone())]),
            ));
            assert!(poll!(&mut verify_child).is_pending());
            let mut losing_verifier = mailbox.clone();
            let mut verify_losing = Box::pin(losing_verifier.verify(
                (context.child("verify_losing"), losing_child.context()),
                ancestry::from_iter([digested(losing_child), digested(losing)]),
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
                ancestry::from_iter([digested(parent.clone()), digested(parent_genesis)]),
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
                ancestry::from_iter([digested(child), digested(parent.clone())]),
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
                ancestry::from_iter([digested(losing_parent.clone()), digested(fork_genesis)]),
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
                ancestry::from_iter([digested(losing_child), digested(losing_parent)]),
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
                ancestry::from_iter([digested(losing_parent.clone()), digested(genesis.clone())]),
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
                ancestry::from_iter([digested(losing_child.clone()), digested(losing_parent)]),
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
                ancestry::from_iter([digested(losing_grandchild), digested(losing_child.clone())]),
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
                ancestry::from_iter([digested(child), digested(finalized.clone())]),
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
                            ancestry::from_iter([digested(block), digested(genesis)]),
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
                ancestry::from_iter([digested(first_child), digested(parent.clone())]),
            ));
            let mut second_verifier = mailbox.clone();
            let mut second = Box::pin(second_verifier.verify(
                (context.child("second_verify"), consensus_context),
                ancestry::from_iter([digested(second_child), digested(parent.clone())]),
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
                vec![digested(child.clone()), digested(second.clone())],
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
                ancestry::from_iter([digested(first.clone()), digested(genesis)]),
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
                ancestry::from_iter([digested(block3), digested(block2)]),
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
                ancestry::from_iter([digested(child), digested(tip.clone())]),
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
                ancestry::from_iter([digested(block3), digested(block2)]),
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
                ancestry::from_iter([digested(block3), digested(block2)]),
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
    #[rstest::rstest]
    #[case::ready(false)]
    #[case::aborted(true)]
    fn prune_publishes_fresh_snapshots(#[case] aborted: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Marshal holds up to two unacknowledged blocks, so the retention window is three.
            let (mut mailbox, control, subscriber, _marshal, actor) = spawn_processing_with_gates(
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
            if aborted {
                TestDb::fail_next(DbCall::Prune, RuntimeError::Aborted);
            }
            let _ = release.send(Ok(()));
            waiter2.await.expect("block 2 must be acknowledged");

            // The last block is still outside the completed barrier.
            if aborted {
                actor.await.unwrap();
                assert!(waiter3.await.is_err());
                assert!(control.pruned.lock().is_empty());
                assert_eq!(publications(&context), 3);
                return;
            }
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
    #[rstest::rstest]
    #[case::durable(false)]
    #[case::interrupted(true)]
    fn snapshots_serve_before_their_flushes_complete(#[case] interrupted: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut mailbox, control, subscriber, _marshal, actor) = spawn_processing_with_gates(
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

            // Completing the first sync acknowledges only block 1.
            if interrupted {
                TestDb::fail_next(DbCall::Finalize, RuntimeError::Closed);
            }
            let release = control.next_flush().await;
            let _ = release.send(Ok(()));
            waiter1.await.expect("block 1 must be acknowledged");

            // Block 2 needs its own sync before serving can see the new snapshots.
            if interrupted {
                actor.await.unwrap();
                assert!(waiter2.await.is_err());
                assert!(next.await.is_none());
                assert_eq!(publications(&context), 2);
                return;
            }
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
                ancestry::from_iter([third, digested(second)]),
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
                ancestry::from_iter([digested(genesis.clone())]),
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
                ancestry::from_iter([digested(genesis)]),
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

    /// A verification whose block or parent never arrives keeps acquiring across a finalization
    /// without delaying it.
    #[rstest::rstest]
    #[case::block(false)]
    #[case::parent(true)]
    fn unavailable_ancestry_does_not_block_finalization(#[case] block_available: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut mailbox, control, _subscriber, marshal, actor) =
                spawn_processing(&context, "unavailable-ancestry", None).await;
            let parent = TestBlock::child(&TestBlock::new(0, 0), 1);
            let child = TestBlock::child(&parent, 2);

            // The ancestry never yields the block, or yields it but never its parent.
            let (unavailable, gate, mut released) = GatedAncestry::new([]);
            let ancestry = if block_available {
                BoxedAncestry::new(ancestry::with_prefix(
                    [digested(child.clone())],
                    unavailable,
                ))
            } else {
                BoxedAncestry::new(unavailable)
            };
            let mut verifier = mailbox.clone();
            let mut verification =
                Box::pin(verifier.verify((context.child("verify"), child.context()), ancestry));
            assert!(poll!(&mut verification).is_pending());
            processing_fence(&mailbox).await;
            assert!(!gate.lock().wakers.is_empty());
            assert_eq!(
                Arc::strong_count(&gate),
                2,
                "only the test and one cursor must hold the gate"
            );

            // Finalization completes while the acquisition keeps running untouched.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent), acknowledgement));
            control.next_flush().await.send(Ok(())).unwrap();
            receipt.await.expect("available finalization must complete");
            assert!(poll!(&mut verification).is_pending());
            assert!(
                poll!(&mut released).is_pending(),
                "acquisition must survive finalization"
            );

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

            // Start a verification whose ancestry never yields its block.
            let (unavailable, gate, mut released) = GatedAncestry::new([]);
            let block = TestBlock::child(&TestBlock::new(0, 0), 1);
            let mut verifier = mailbox.clone();
            let mut verify =
                Box::pin(verifier.verify((context.child("verify"), block.context()), unavailable));
            assert!(poll!(&mut verify).is_pending());
            processing_fence(&mailbox).await;
            assert!(!gate.lock().wakers.is_empty());

            // Observe the redelivery before checking that acquisition was left running.
            let (ack, waiter) = Exact::handle();
            mailbox.report(Update::Block(digested(TestBlock::new(0, 0)), ack));
            waiter.await.expect("redelivered tip must be acknowledged");
            processing_fence(&mailbox).await;
            assert!(
                poll!(&mut released).is_pending(),
                "acquisition must survive tip redelivery",
            );
            assert!(poll!(&mut verify).is_pending());
            actor.abort();
        });
    }

    /// Blocks become available when the gate opens. Dropping the first
    /// cursor signals that an acquisition ended.
    #[derive(Default)]
    struct AncestryGate {
        open: bool,
        wakers: Vec<Waker>,
        dropped: Option<oneshot::Sender<()>>,
    }

    impl AncestryGate {
        /// Makes the blocks available and wakes every acquisition waiting for them.
        fn open(gate: &Mutex<Self>) {
            let wakers = {
                let mut gate = gate.lock();
                gate.open = true;
                std::mem::take(&mut gate.wakers)
            };
            for waker in wakers {
                waker.wake();
            }
        }
    }

    /// A cursor that can withhold its blocks and signal its first drop.
    #[derive(Clone)]
    struct GatedAncestry {
        blocks: VecDeque<Digested<TestBlock>>,
        gate: Arc<Mutex<AncestryGate>>,
    }

    impl GatedAncestry {
        /// Returns the ancestry, its gate, and the signal that an acquisition of it was dropped.
        fn new(
            blocks: impl IntoIterator<Item = Digested<TestBlock>>,
        ) -> (Self, Arc<Mutex<AncestryGate>>, oneshot::Receiver<()>) {
            let (dropped, dropped_receiver) = oneshot::channel();
            let gate = Arc::new(Mutex::new(AncestryGate {
                dropped: Some(dropped),
                ..AncestryGate::default()
            }));
            let ancestry = Self {
                blocks: blocks.into_iter().collect(),
                gate: gate.clone(),
            };
            (ancestry, gate, dropped_receiver)
        }
    }

    impl Drop for GatedAncestry {
        fn drop(&mut self) {
            if let Some(dropped) = self.gate.lock().dropped.take() {
                let _ = dropped.send(());
            }
        }
    }

    impl Stream for GatedAncestry {
        type Item = Digested<TestBlock>;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let this = self.get_mut();
            let mut gate = this.gate.lock();
            if !gate.open {
                gate.wakers.push(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(this.blocks.pop_front())
        }
    }

    impl Ancestry<TestBlock> for GatedAncestry {
        fn peek(&self) -> Option<&Digested<TestBlock>> {
            self.gate.lock().open.then(|| self.blocks.front()).flatten()
        }
    }

    /// A request admitted before an earlier caller's cancellation keeps their shared processing.
    #[test]
    fn admitted_verification_keeps_processing_alive() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let block = TestBlock::child(&genesis, 1);
            let height = block.height();
            let (process_gate, process_started, process_release) = application_gate();
            let (repeat_gate, mut repeat_started, _repeat_release) = application_gate();
            let app = ReplayGatedApp::new(height, [process_gate, repeat_gate]);
            let process_calls = app.process_calls.clone();
            let (mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "admitted-verification", &genesis, app)
                    .await;

            let mut first_mailbox = mailbox.clone();
            let mut first = Box::pin(first_mailbox.verify(
                (context.child("first"), block.context()),
                ancestry::from_iter([digested(block.clone()), digested(genesis.clone())]),
            ));
            assert!(poll!(&mut first).is_pending());
            process_started.await.expect("first processing must start");

            let (ancestry, ancestry_gate, _dropped) =
                GatedAncestry::new([digested(block.clone()), digested(genesis)]);
            let mut second_mailbox = mailbox.clone();
            let mut second = Box::pin(
                second_mailbox.verify((context.child("second"), block.context()), ancestry),
            );
            assert!(poll!(&mut second).is_pending());
            processing_fence(&mailbox).await;
            assert!(
                !ancestry_gate.lock().wakers.is_empty(),
                "second acquisition must have registered its wakeup",
            );

            // Both wakeups enter the actor's ready queue in this order before it can poll.
            // Acquisition admits the second step, then cancellation removes the first holder.
            AncestryGate::open(&ancestry_gate);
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

    /// While one caller waits for a body, another proves the step. The next
    /// finalization either retains that result or rules it out.
    #[rstest::rstest]
    #[case::verify(Managed::Verify, false)]
    #[case::replay_for_verification(Managed::Verify, true)]
    #[case::replay_for_proposal(Managed::Propose, true)]
    fn finalization_decides_a_step_proved_by_another_caller(
        #[case] kind: Managed,
        #[case] replay: bool,
        #[values(true, false)] retained: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let one = TestBlock::child(&genesis, 1);
            let two = TestBlock::child(&one, 2);
            let three = TestBlock::child(&two, 3);
            let four = TestBlock::child(&three, 4);
            let app = ReplayGatedApp::new(one.height(), []);
            let calls = app.process_calls.clone();
            let (mut mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "retained-verdict", &genesis, app).await;

            // The direct verification lacks block 2 in its ancestry. The replay
            // requests need the same block from marshal, which holds only genesis.
            //
            //     0 -> 1 -> 2 -> 3 -> 4
            //      \        ^    ^
            //       1'  missing  held
            //
            // Finalize 1 to retain the path, or 1' to discard it.
            let verify = |block: &TestBlock, parent: &TestBlock| {
                send_managed(
                    &context,
                    &mailbox,
                    Managed::Verify,
                    vec![digested(block.clone()), digested(parent.clone())],
                )
            };
            assert!(verify(&one, &genesis).await);
            let blocks = if replay && matches!(kind, Managed::Verify) {
                vec![digested(four), digested(three.clone())]
            } else {
                vec![digested(three.clone())]
            };
            let mut request = send_managed(&context, &mailbox, kind, blocks);
            assert!(poll!(&mut request).is_pending());
            await_marshal_replies(&mailbox, &marshal).await;

            // Only independent verifications receive the missing body.
            assert!(verify(&two, &one).await);
            assert!(verify(&three, &two).await);
            let winner = if retained {
                one
            } else {
                TestBlock::child(&genesis, 7)
            };
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            receipt.await.unwrap();

            // Leave block 2 unavailable and send no further finalizations.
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
            let mut child = verify(vec![digested(three)]);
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
            let mut request = send_managed(&context, &mailbox, Managed::Verify, blocks);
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

    /// Another caller can finish verification while the applied parent is still in its hook.
    #[test]
    fn finalization_rechecks_a_verdict_cached_during_the_hook() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let parent = TestBlock::child(&genesis, 1);
            let block = TestBlock::child(&parent, 2);
            let (gate, started, release) = application_gate();
            let (hook, entered, finish) = application_gate();
            let app = ReplayGatedApp {
                finalized_gate: Arc::new(Mutex::new(Some(hook))),
                ..ReplayGatedApp::new(block.height(), [gate])
            };
            let calls = app.process_calls.clone();
            let (mut mailbox, _, guards, actor) =
                spawn_replay_gated_processing(&context, "hook-verdict", &genesis, app).await;

            // The first caller cannot fetch the parent. The second starts processing.
            let verify = |blocks| send_managed(&context, &mailbox, Managed::Verify, blocks);
            assert!(verify(vec![digested(parent.clone()), digested(genesis)]).await);
            let mut first = verify(vec![digested(block.clone())]);
            assert!(poll!(&mut first).is_pending());
            processing_fence(&mailbox).await;
            let mut second = verify(vec![digested(block.clone()), digested(parent.clone())]);
            assert!(poll!(&mut second).is_pending());
            started.await.unwrap();

            // Complete the child after the parent seals and before finalization returns.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(parent), acknowledgement));
            entered.await.unwrap();
            release.send(()).unwrap();
            assert!(second.await);
            finish.send(()).unwrap();
            receipt.await.unwrap();
            processing_fence(&mailbox).await;
            assert_eq!(poll!(&mut first), Poll::Ready(true));
            assert_eq!(calls.at(block.height()), 1);
            actor.abort();
            drop(guards);
        });
    }

    /// A delayed request keeps its block through a fetch and between replay steps.
    /// A fresh cursor need not supply it again.
    #[rstest::rstest]
    #[case::waiting_for_parent(1, false, false)]
    #[case::waiting_for_grandparent(3, false, false)]
    #[case::before_requested_step(2, true, false)]
    #[case::before_intermediate_step(3, true, false)]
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

            // The first block is the proposal parent or the block to verify.
            let parent = &chain[height - 1];
            let block = if canonical {
                chain[height].clone()
            } else {
                TestBlock::child(parent, 7)
            };
            let input = std::iter::once(digested(block.clone()))
                .chain((!propose && height > 1).then(|| digested(parent.clone())));
            let (ancestry, gate, _) = GatedAncestry::new(input);
            AncestryGate::open(&gate);
            let mut request = std::pin::pin!(async {
                let runtime = context.child("request");
                if propose {
                    let child = TestBlock::child(&block, 9);
                    mailbox
                        .propose((runtime, child.context()), ancestry, ())
                        .await
                        .is_some()
                } else {
                    mailbox.verify((runtime, block.context()), ancestry).await
                }
            });
            assert!(poll!(&mut request).is_pending());
            match receiver.recv().await {
                Some(Message::Verify(verify)) => verifications.verify(verify),
                Some(Message::Propose(proposal, ancestry)) => {
                    verifications.acquire(Request::Recover(proposal), ancestry);
                }
                _ => panic!("request must be speculative"),
            }
            if start_replay {
                verifications.complete_next().await;
            } else {
                verifications.complete_ready();
            }
            gate.lock().open = false;

            // All three finalizations can finish before the request next runs.
            // If it started processing block one, that finalization joins its work.
            for block in &chain[1..] {
                let applied = processor
                    .finalize(&context, &marshal.mailbox, &digested(block.clone()), true)
                    .await
                    .unwrap();
                assert!(applied.barrier.unwrap().durable().await);
            }

            // A verification can use history. A build needs a current parent.
            verifications.complete_ready();
            assert!(
                gate.lock().wakers.is_empty(),
                "the request must fetch its first block only once"
            );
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
    fn finalization_answers_verification_waiting_on_parent(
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

            // Only the first acquisition can fetch the block. Its parent never arrives.
            let (ancestry, gate, _) = GatedAncestry::new([digested(block.clone())]);
            AncestryGate::open(&gate);
            let mut verifier = mailbox.clone();
            let mut verification =
                Box::pin(verifier.verify((context.child("verify"), block.context()), ancestry));
            assert!(poll!(&mut verification).is_pending());
            processing_fence(&mailbox).await;
            gate.lock().open = false;

            // Stop at the first height that decides this request.
            let chain = if same_parent {
                vec![parent, finalized]
            } else {
                vec![TestBlock::child(&genesis, 4)]
            };
            for finalized in chain {
                let (acknowledgement, receipt) = Exact::handle();
                let _ = mailbox.report(Update::Block(digested(finalized), acknowledgement));
                receipt.await.expect("finalized block must be acknowledged");
            }
            processing_fence(&mailbox).await;
            assert_eq!(poll!(&mut verification), Poll::Ready(canonical));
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
                ancestry::from_iter([digested(block.clone()), digested(parent)]),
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

    /// A verification whose block arrives only after the block finalized answers from the
    /// canonical chain without processing it, while a held competing execution does not delay
    /// the finalization.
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

            // The gate holds the losing request's execution while the winner's verification waits
            // for its block.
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
            let (unavailable, gate, _) =
                GatedAncestry::new([digested(winner.clone()), digested(genesis)]);
            let mut verifier = mailbox.clone();
            let mut verification =
                Box::pin(verifier.verify((context.child("winner"), winner.context()), unavailable));
            assert!(poll!(&mut verification).is_pending());

            // The winner finalizes while the losing execution is held and its verification still
            // waits for the block.
            let (acknowledgement, receipt) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(winner), acknowledgement));
            receipt.await.expect("winner must be acknowledged");

            // The block then arrives, and the acquisition finds the winner applied and verifies
            // it without processing it as a candidate. The losing execution goes stale.
            AncestryGate::open(&gate);
            assert!(verification.await);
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
            let (mut mailbox, marshal, guards, actor) =
                spawn_replay_gated_processing(&context, "stale-round-next-step", &genesis, app)
                    .await;

            // The finalized block is cached through its verification, and marshal serves the
            // other blocks to the handoff's recovery walk.
            let mut verifier = mailbox.clone();
            assert!(
                verifier
                    .verify(
                        (context.child("verify_finalized"), finalized.context()),
                        ancestry::from_iter([
                            digested(finalized.clone()),
                            digested(genesis.clone())
                        ]),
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
                vec![digested(stale.clone()), digested(retained.clone())],
            );
            assert!(poll!(&mut prepare).is_pending());
            started
                .await
                .expect("recovery must process the retained block");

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
}
