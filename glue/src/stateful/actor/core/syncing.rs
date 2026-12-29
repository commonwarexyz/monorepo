use crate::stateful::{
    Application,
    actor::{
        SyncTargets,
        core::{
            mailbox::{Message, ProposalRequest},
            processing::Processing,
            until_stopped,
            verifications::VerificationRequest,
        },
        metrics::Metrics as StatefulMetrics,
        processor::{Applied, Processor, Pruning},
        syncer::{self, Artifact, SyncPlan},
    },
    db::{Anchor, Publisher, ReadersOf, SnapshotsOf},
};
use commonware_actor::mailbox as actor_mailbox;
use commonware_consensus::{
    CertifiableBlock, Epochable, Heightable, Viewable,
    simplex::marshal::{
        ancestry::BlockProvider,
        core::{Mailbox as MarshalMailbox, Variant},
    },
};
use commonware_cryptography::{Digested, Digestible};
use commonware_macros::{boxed, select, select_loop};
use commonware_parallel::Strategy;
use commonware_runtime::{ContextCell, Spawner, telemetry::metrics::GaugeExt};
use commonware_storage::Context;
use commonware_utils::{
    Acknowledgement as _, Array,
    acknowledgement::Exact,
    channel::{fallible::OneshotExt, oneshot},
};
use std::{collections::VecDeque, mem, ops::ControlFlow};
use tracing::{Instrument as _, debug, info_span};

/// A retained finalization classified against the converged sync anchor.
///
/// Covered and reflected blocks are already in the synced state and are acknowledged without
/// running application hooks.
enum FinalizedHandoff<B> {
    /// A block below the anchor.
    Covered(B, Exact),
    /// The block at the anchor.
    Reflected(B, Exact),
    /// A block above the anchor, or a duplicate report of one. Each block is applied once, and
    /// every receipt is acknowledged after the handoff barrier completes.
    Apply(B, Exact),
}

/// A finalized block retained with its marshal acknowledgement while state sync is active.
///
/// The acknowledgement remains paired with the block until either the full window's newest target
/// is recorded or the block is durably handed off after state sync completes.
pub(super) struct PendingFinalization<B> {
    block: B,
    acknowledgement: Exact,
}

/// Serves application requests while coordinating state sync and its handoff.
pub(super) struct Syncing<E, A, V, T, N>
where
    E: Context,
    A: Application<E>,
    V: Variant,
    N: Array,
{
    /// Runtime context.
    pub(super) context: ContextCell<E>,
    /// Actor ingress.
    pub(super) mailbox: actor_mailbox::Receiver<Message<E, A>>,
    /// Inner application.
    pub(super) application: A,
    /// Provider cloned into each proposal after state sync.
    pub(super) provider: A::Provider,
    /// Marshal actor mailbox.
    pub(super) marshal: MarshalMailbox<A::Verifier, V, N>,
    /// Startup plan carrying the durable sync decision and selected floor.
    pub(super) plan: SyncPlan<E, A::Verifier, V>,
    /// Syncer actor mailbox.
    pub(super) syncer: syncer::Mailbox<E, A>,

    /// Verification requests deferred until state sync completes.
    pub(super) deferred_verifications: Vec<VerificationRequest<E, A>>,

    /// Database subscribers awaiting the handoff.
    pub(super) database_subscribers: Vec<oneshot::Sender<ReadersOf<A::Databases, E>>>,

    /// Publishes the latest snapshots.
    pub(super) snapshot_publisher: Publisher<SnapshotsOf<A::Databases, E>>,
    /// Strategy for computing the digests of blocks built by the application.
    pub(super) strategy: T,

    /// Receives the converged [`Artifact`] from the syncer.
    pub(super) completion: oneshot::Receiver<Artifact<E, A>>,

    /// Unacknowledged finalizations retained until the window retargets or sync completes.
    pub(super) pending_finalizations: VecDeque<PendingFinalization<Digested<A::Block>>>,

    /// Periodic pruning state, if enabled.
    pub(super) pruning: Option<Pruning<SyncTargets<A, E>>>,
    /// Metrics shared across syncing and processing.
    pub(super) metrics: StatefulMetrics,
}

impl<E, A, V, T, N> Syncing<E, A, V, T, N>
where
    E: Spawner + Context,
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
    N: Array,
    MarshalMailbox<A::Verifier, V, N>: BlockProvider<Block = A::Block>,
    T: Strategy,
{
    pub async fn run(mut self) {
        let mut converged = None;
        select_loop! {
            self.context,
            on_start => {
                self.deferred_verifications
                    .retain(|request| !request.verification.is_cancelled());
                self.database_subscribers
                    .retain(|subscriber| !subscriber.is_closed());
            },
            on_stopped => {
                debug!("syncing loop received shutdown signal");
            },
            Ok(artifact) = &mut self.completion else {
                debug!("state sync stopped before handing off its databases");
                break;
            } => {
                converged = Some(artifact);
                break;
            },
            Some(message) = self.mailbox.recv() else {
                debug!("mailbox closed, shutting down processor");
                break;
            } => match message {
                Message::Propose(ProposalRequest {
                    span,
                    context,
                    proposal,
                    ..
                }, _) => {
                    span.in_scope(|| {
                        debug!(epoch = %context.epoch(), view = %context.view(), "proposal rejected: state sync in progress");
                        proposal.decline();
                    });
                }
                Message::Verify(request) => {
                    let process = info_span!(parent: &request.verification.span, "stateful.actor.verify.defer");
                    self.deferred_verifications
                        .retain(|deferred| !deferred.verification.is_cancelled());
                    self.deferred_verifications.push(request);
                    process.in_scope(|| {
                        debug!(
                            deferred_verifications = self.deferred_verifications.len(),
                            "verification deferred: state sync in progress"
                        );
                    });
                }
                Message::Finalized {
                    span,
                    block,
                    acknowledgement,
                } => {
                    let process = info_span!(parent: &span, "stateful.actor.syncing_finalized");
                    let outcome;
                    (self, outcome) = self
                        .finalized(block, acknowledgement)
                        .instrument(process)
                        .await;
                    if let ControlFlow::Break(artifact) = outcome {
                        converged = artifact;
                        break;
                    }
                }
                Message::SubscribeDatabases { response } => {
                    self.database_subscribers
                        .retain(|subscriber| !subscriber.is_closed());
                    if !response.is_closed() {
                        self.database_subscribers.push(response);
                    }
                }
            },
        }

        // Hand off after the loop, so its stop signal is not held for the node's lifetime.
        if let Some(artifact) = converged {
            let handoffs = classify(artifact.anchor, mem::take(&mut self.pending_finalizations));
            self.transition(artifact, handoffs).await;
        }
    }

    /// Retain the block until the syncer records a full window or hands off its state.
    /// Stop on interruption. A live floor may already have queued a replacement
    /// for a receipt in the full window.
    async fn finalized(
        mut self,
        block: Digested<A::Block>,
        acknowledgement: Exact,
    ) -> (Self, ControlFlow<Option<Artifact<E, A>>>) {
        self.pending_finalizations.push_back(PendingFinalization {
            block,
            acknowledgement,
        });

        let max_pending_acks = self.marshal.max_pending_acks();
        if self.pending_finalizations.len() < max_pending_acks {
            return (self, ControlFlow::Continue(()));
        }
        assert_eq!(
            self.pending_finalizations.len(),
            max_pending_acks,
            "retained finalizations must fit the acknowledgement window",
        );
        let newest = self
            .pending_finalizations
            .back()
            .expect("full acknowledgement window must contain a block")
            .block
            .clone();

        let outcome = select! {
            _ = self.context.stopped() => None,
            outcome = self.syncer.retarget(
                Anchor::from_block(&newest),
                A::sync_targets(newest.inner()),
            ) => outcome,
        };

        match outcome {
            None => (self, ControlFlow::Break(None)),
            Some(syncer::UpdateOutcome::SyncCompleted) => {
                let artifact = (&mut self.completion)
                    .await
                    .expect("syncer must send the artifact before reporting SyncCompleted");
                (self, ControlFlow::Break(Some(artifact)))
            }
            Some(syncer::UpdateOutcome::Observed) => {
                for pending in self.pending_finalizations.drain(..) {
                    pending.acknowledgement.acknowledge();
                }
                (self, ControlFlow::Continue(()))
            }
        }
    }

    /// Hands the converged state to [`Processing`].
    ///
    /// Returns without recording completion if shutdown interrupts the handoff barrier.
    #[boxed]
    async fn transition(
        mut self,
        artifact: Artifact<E, A>,
        handoffs: impl IntoIterator<Item = FinalizedHandoff<Digested<A::Block>>>,
    ) {
        // Convergence ends retargeting. Let the syncer release its marshal mailbox.
        drop(self.syncer);
        let mut completed_height = artifact.anchor.height;

        let mut processor = Processor::new(
            self.application,
            artifact.databases,
            artifact.anchor,
            self.metrics.clone(),
            self.pruning,
            self.snapshot_publisher,
        );

        // Serving must not wait for the next finalization, so the synced state
        // alone publishes first.
        let context = self.context.as_present();
        let Some(Ok(())) = until_stopped(context, processor.publish_snapshot()).await else {
            return;
        };

        let mut pending_acknowledgements = Vec::new();

        for handoff in handoffs {
            match handoff {
                FinalizedHandoff::Covered(_, acknowledgement)
                | FinalizedHandoff::Reflected(_, acknowledgement) => {
                    acknowledgement.acknowledge();
                }
                FinalizedHandoff::Apply(block, acknowledgement) => {
                    if !processor.redelivered(&block) {
                        let Some(Ok(Applied { barrier, prune })) = until_stopped(
                            context,
                            processor.finalize(context, &self.marshal, &block, false),
                        )
                        .await
                        else {
                            return;
                        };

                        // Handoff covers at most one acknowledgement window. The first
                        // prune needs at least one more block than that.
                        assert!(
                            barrier.is_none() && prune.is_none(),
                            "handoff must defer barriers and pruning"
                        );
                        completed_height = block.height();
                    }
                    pending_acknowledgements.push(acknowledgement);
                }
            }
        }

        // Acknowledge applied handoffs only after one barrier makes the whole applied suffix
        // durable.
        if !pending_acknowledgements.is_empty() {
            let Some(Ok(barrier)) = until_stopped(context, processor.start_sync()).await else {
                return;
            };
            let Some(true) = until_stopped(context, barrier.durable()).await else {
                return;
            };
            for acknowledgement in pending_acknowledgements {
                acknowledgement.acknowledge();
            }
            debug!(
                height = completed_height.get(),
                "persisted finalized database batches during sync handoff"
            );
        }

        // Completion is an irreversible startup floor. Persist it only after every handoff through
        // `completed_height` is durable and before exposing the databases.
        let Some(Ok(_)) = until_stopped(context, self.plan.set_completed(completed_height)).await
        else {
            return;
        };
        let _ = self.metrics.sync_done.try_set(1);

        for subscriber in self.database_subscribers.drain(..) {
            subscriber.send_lossy(processor.readers());
        }

        Processing {
            context: self.context,
            mailbox: self.mailbox,
            provider: self.provider,
            strategy: self.strategy,
            marshal: self.marshal,
            processor,
            deferred_verifications: self.deferred_verifications,
        }
        .run()
        .await
    }
}

/// Classifies retained finalizations against the converged sync anchor, in height order.
///
/// A live floor change can redeliver a suffix, so a block above the anchor may appear more than
/// once. Every copy is classified as [`FinalizedHandoff::Apply`].
///
/// Panics if the block at the anchor height has a different digest, a duplicate differs from its
/// original, or a block above the anchor skips a height.
fn classify<B>(
    anchor: Anchor<<B as Digestible>::Digest>,
    mut finalized: VecDeque<PendingFinalization<Digested<B>>>,
) -> VecDeque<FinalizedHandoff<Digested<B>>>
where
    B: CertifiableBlock,
    B::Context: Epochable + Viewable,
{
    finalized
        .make_contiguous()
        .sort_unstable_by_key(|pending| pending.block.height());
    let mut previous = anchor;
    let mut handoffs = VecDeque::with_capacity(finalized.len());

    for PendingFinalization {
        block,
        acknowledgement,
    } in finalized
    {
        if block.height() < anchor.height {
            handoffs.push_back(FinalizedHandoff::Covered(block, acknowledgement));
            continue;
        }
        if block.height() == anchor.height {
            assert_eq!(
                block.digest(),
                anchor.digest,
                "finalized block at sync anchor height must match sync anchor digest",
            );
            handoffs.push_back(FinalizedHandoff::Reflected(block, acknowledgement));
            continue;
        }

        if block.height() == previous.height {
            assert_eq!(
                block.digest(),
                previous.digest,
                "duplicate finalized block must match its original digest"
            );
        } else {
            assert_eq!(
                block.height(),
                previous.height.next(),
                "finalized block skips unapplied heights",
            );
            previous = Anchor::from_block(&block);
        }
        handoffs.push_back(FinalizedHandoff::Apply(block, acknowledgement));
    }
    handoffs
}

#[cfg(test)]
mod tests {
    use super::{
        super::Mailbox as StatefulMailbox, FinalizedHandoff, Message, PendingFinalization, Syncing,
        classify,
    };
    use crate::stateful::{
        ExecutionError, PruneConfig,
        actor::{
            metrics::Metrics as StatefulMetrics,
            processor::Pruning,
            syncer::{self, Artifact, SyncPlan},
        },
        db::{Anchor, Publisher, Single},
        tests::{
            fixtures::{self, MarshalFixture},
            mocks::{
                AppCall, DbCall, FlushControl, TestApp, TestBlock, TestDb, TestScheme, TestVariant,
                anchor, digested,
            },
        },
    };
    use commonware_actor::{Feedback, mailbox as actor_mailbox};
    use commonware_consensus::{
        Application as _, CertifiableBlock as _, Heightable, Reporter as _,
        simplex::{
            marshal::{
                self, Update, ancestry,
                core::{Mailbox as MarshalMailbox, Processed},
            },
            mocks::scheme as scheme_mocks,
            types::Activity,
        },
        types::Height,
    };
    use commonware_cryptography::{
        Digested, Digestible as _, ed25519,
        sha256::{Digest as Sha256Digest, Sha256},
    };
    use commonware_macros::select;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        ContextCell, Error as RuntimeError, Handle, Runner as _, Spawner as _, Supervisor as _,
        deterministic,
        mocks::{DelayedSyncContext, PendingSyncs, next_pending_sync},
    };
    use commonware_utils::{Acknowledgement, NZUsize, acknowledgement::Exact, channel::oneshot};
    use futures::poll;
    use std::{
        collections::VecDeque,
        num::NonZeroUsize,
        ops::ControlFlow,
        sync::{atomic::Ordering, mpsc::TryRecvError},
        time::Duration,
    };

    /// Build the state the coordinator would return for this anchor.
    fn artifact<E: commonware_storage::Context>(
        anchor: Anchor<Sha256Digest>,
        mut database: TestDb,
    ) -> Artifact<E, TestApp> {
        database.applied = anchor.height.get();
        Artifact {
            databases: Single::from(database),
            anchor,
        }
    }

    fn pending(block: TestBlock) -> PendingFinalization<Digested<TestBlock>> {
        let (acknowledgement, _waiter) = Exact::handle();
        PendingFinalization {
            block: digested(block),
            acknowledgement,
        }
    }

    struct TestHarness<E>
    where
        E: commonware_storage::Context,
    {
        syncing: Syncing<E, TestApp, TestVariant, Sequential, ed25519::PublicKey>,
    }

    impl TestHarness<deterministic::Context> {
        async fn new(context: deterministic::Context) -> Self {
            let marshal = harness_marshal(context.child("marshal"), NZUsize!(1)).await;
            Self::new_on(context.child("harness"), marshal).await
        }

        /// Build the harness mid-sync: no artifact yet, the provided marshal mailbox, and a
        /// live syncer receiver for a coordinator mock to service.
        async fn new_syncing(
            context: deterministic::Context,
            marshal: MarshalMailbox<TestScheme, TestVariant>,
        ) -> (
            Self,
            StatefulMailbox<deterministic::Context, TestApp>,
            actor_mailbox::Receiver<syncer::mailbox::Message<deterministic::Context, TestApp>>,
            oneshot::Sender<Artifact<deterministic::Context, TestApp>>,
        ) {
            Self::new_syncing_on(context.child("harness"), marshal).await
        }

        async fn advance_full_ack_window(
            mut self,
            context: &deterministic::Context,
            syncer_receiver: &mut actor_mailbox::Receiver<
                syncer::mailbox::Message<deterministic::Context, TestApp>,
            >,
        ) -> Self {
            let mut waiters = Vec::new();
            for (height, digest) in [(8, 10), (9, 11)] {
                let (acknowledgement, mut waiter) = Exact::handle();
                let mut process = Box::pin(
                    self.syncing
                        .finalized(digested(TestBlock::new(height, digest)), acknowledgement),
                );
                let std::task::Poll::Ready((syncing, outcome)) = poll!(process.as_mut()) else {
                    panic!("a partial acknowledgement window must not retarget");
                };
                assert!(outcome.is_continue());
                assert!(poll!(&mut waiter).is_pending());
                assert!(syncer_receiver.try_recv().is_err());
                self.syncing = syncing;
                waiters.push(waiter);
            }

            let (acknowledgement, mut newest_waiter) = Exact::handle();
            let process = context.child("full_window").spawn(move |_| {
                self.syncing
                    .finalized(digested(TestBlock::new(10, 12)), acknowledgement)
            });
            let Some(syncer::mailbox::Message::Retarget { update, response }) =
                syncer_receiver.recv().await
            else {
                panic!("a full acknowledgement window must retarget");
            };
            for waiter in &mut waiters {
                assert!(poll!(waiter).is_pending());
            }
            assert!(poll!(&mut newest_waiter).is_pending());
            assert!(response.send(syncer::UpdateOutcome::Observed).is_ok());
            for waiter in &mut waiters {
                assert!(poll!(waiter).is_pending());
            }
            assert!(poll!(&mut newest_waiter).is_pending());
            update.record(|recorded, targets| {
                assert_eq!(recorded, anchor(10, 12));
                assert_eq!(targets, 10);
            });

            let (syncing, outcome) = process.await.expect("full acknowledgement window failed");
            assert!(outcome.is_continue());
            for waiter in waiters {
                assert!(waiter.await.is_ok());
            }
            assert!(newest_waiter.await.is_ok());
            assert!(syncing.pending_finalizations.is_empty());
            Self { syncing }
        }
    }

    impl<E> TestHarness<E>
    where
        E: commonware_storage::Context,
    {
        async fn new_syncing_on(
            context: E,
            marshal: MarshalMailbox<TestScheme, TestVariant>,
        ) -> (
            Self,
            StatefulMailbox<E, TestApp>,
            actor_mailbox::Receiver<syncer::mailbox::Message<E, TestApp>>,
            oneshot::Sender<Artifact<E, TestApp>>,
        ) {
            let (mailbox_sender, mailbox) =
                actor_mailbox::new(context.child("mailbox"), NZUsize!(1));
            let (syncer_sender, syncer_receiver) =
                actor_mailbox::new(context.child("syncer"), NZUsize!(1));
            let (sender, completion) = oneshot::channel();

            let publication_context = context.child("publication");
            let harness = Self {
                syncing: Syncing {
                    context: ContextCell::new(context.child("syncing")),
                    mailbox,
                    application: TestApp::default(),
                    provider: (),
                    marshal,
                    plan: SyncPlan::init(context.child("plan"), "syncing-test", ())
                        .await
                        .unwrap(),
                    syncer: syncer::Mailbox::new(syncer_sender),
                    deferred_verifications: Vec::new(),
                    database_subscribers: Vec::new(),
                    snapshot_publisher: Publisher::new(&publication_context).0,
                    completion,
                    pending_finalizations: VecDeque::new(),
                    pruning: None,
                    metrics: StatefulMetrics::new(&context),
                    strategy: Sequential,
                },
            };
            (
                harness,
                StatefulMailbox::new(mailbox_sender),
                syncer_receiver,
                sender,
            )
        }

        async fn new_on(context: E, marshal: MarshalMailbox<TestScheme, TestVariant>) -> Self {
            let (harness, _mailbox, _syncer_receiver, _completion) =
                Self::new_syncing_on(context, marshal).await;
            harness
        }
    }

    /// Start a stopped marshal fixture for the harness and return its mailbox.
    async fn harness_marshal(
        mut context: deterministic::Context,
        window: NonZeroUsize,
    ) -> MarshalMailbox<TestScheme, TestVariant> {
        let scheme = scheme_mocks::fixture(&mut context, b"syncing-harness", 1).schemes[0].clone();
        fixtures::marshal_fixture(context, "syncing-harness", scheme, None, window, false)
            .await
            .mailbox
    }

    #[test]
    fn handoff_classification_orders_mixed_terminal_sequence() {
        assert!(classify::<TestBlock>(anchor(u64::MAX - 2, 9), VecDeque::new()).is_empty());

        let mut finalized = VecDeque::new();
        for (height, digest) in [
            (u64::MAX - 3, 8),
            (u64::MAX - 2, 9),
            (u64::MAX - 1, 10),
            (u64::MAX, 11),
            (u64::MAX - 1, 10),
            (u64::MAX, 11),
        ] {
            finalized.push_back(pending(TestBlock::new(height, digest)));
        }
        let mut handoffs = classify(anchor(u64::MAX - 2, 9), finalized);
        assert!(matches!(
            handoffs.pop_front(),
            Some(FinalizedHandoff::Covered(block, _))
                if block.height() == Height::new(u64::MAX - 3)
        ));
        assert!(matches!(
            handoffs.pop_front(),
            Some(FinalizedHandoff::Reflected(block, _))
                if block.height() == Height::new(u64::MAX - 2)
        ));
        for height in [u64::MAX - 1, u64::MAX - 1, u64::MAX, u64::MAX] {
            assert!(matches!(
                handoffs.pop_front(),
                Some(FinalizedHandoff::Apply(block, _))
                    if block.height() == Height::new(height)
            ));
        }
        assert!(handoffs.is_empty());
    }

    #[test]
    #[should_panic(expected = "sync anchor digest")]
    fn anchor_height_block_with_conflicting_digest_panics() {
        let _ = classify(
            anchor(7, 9),
            VecDeque::from([pending(TestBlock::new(7, 10))]),
        );
    }

    #[test]
    #[should_panic(expected = "duplicate finalized block must match its original digest")]
    fn duplicate_handoff_with_conflicting_digest_panics() {
        let _ = classify(
            anchor(7, 9),
            VecDeque::from([
                pending(TestBlock::new(8, 10)),
                pending(TestBlock::new(8, 11)),
            ]),
        );
    }

    #[test]
    #[should_panic(expected = "finalized block skips unapplied heights")]
    fn non_anchor_non_next_block_panics() {
        let _ = classify(
            anchor(7, 9),
            VecDeque::from([pending(TestBlock::new(9, 10))]),
        );
    }

    #[test]
    fn handoff_classification_retains_block_covered_by_artifact() {
        let handoffs = classify(
            anchor(7, 9),
            VecDeque::from([pending(TestBlock::new(6, 8))]),
        );
        assert!(matches!(
            handoffs.front(),
            Some(FinalizedHandoff::Covered(block, _)) if block.height() == Height::new(6)
        ));
    }

    #[test]
    fn transition_skips_hooks_for_reflected_handoffs() {
        deterministic::Runner::default().start(|context| async move {
            let (application, hooks) = TestApp::observe_finalization();
            let mut harness = TestHarness::new(context).await;
            let artifact = artifact(anchor(7, 9), TestDb::default());
            harness.syncing.application = application;

            let (covered_acknowledgement, covered_waiter) = Exact::handle();
            let (reflected_acknowledgement, reflected_waiter) = Exact::handle();
            harness
                .syncing
                .transition(
                    artifact,
                    [
                        FinalizedHandoff::Covered(
                            digested(TestBlock::new(6, 8)),
                            covered_acknowledgement,
                        ),
                        FinalizedHandoff::Reflected(
                            digested(TestBlock::new(7, 9)),
                            reflected_acknowledgement,
                        ),
                    ],
                )
                .await;

            assert!(covered_waiter.await.is_ok());
            assert!(reflected_waiter.await.is_ok());
            assert_eq!(hooks.load(Ordering::SeqCst), 0);
        });
    }

    #[test]
    fn transition_coalesces_handoff_durability_before_completion() {
        deterministic::Runner::default().start(|context| async move {
            // Gate the sync-complete metadata write and the handoff flush independently.
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let marshal = harness_marshal(context.child("marshal"), NZUsize!(3)).await;
            let mut harness = TestHarness::new_on(delayed, marshal).await;
            harness.syncing.pruning = Some(Pruning::new(
                PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 0,
                    retained_qmdb_blocks: 0,
                },
                harness.syncing.marshal.max_pending_acks(),
                0,
            ));
            let control = FlushControl::default();
            let artifact = artifact(anchor(7, 9), TestDb::gated(control.clone()));
            let (application, hooks) = TestApp::observe_finalization();
            harness.syncing.application = application;

            let publication_context = context.child("publication");
            let (publisher, subscriber) = Publisher::new(&publication_context);
            harness.syncing.snapshot_publisher = publisher;

            // Completion metadata must not be written until the handoff batch is durable.
            pending.arm();
            let gate = next_pending_sync(&pending);
            let (reflected_acknowledgement, mut reflected_waiter) = Exact::handle();
            let (first_acknowledgement, mut first_waiter) = Exact::handle();
            let (second_acknowledgement, mut second_waiter) = Exact::handle();
            let first = TestBlock::child(&TestBlock::new(7, 9), 10);
            let second = TestBlock::child(&first, 11);
            let sync_done = harness.syncing.metrics.sync_done.clone();
            let (anchor_capture, release_anchor) = TestDb::gate_next_snapshot();
            let transition = context.child("transition").spawn(move |_| {
                harness.syncing.transition(
                    artifact,
                    [
                        FinalizedHandoff::Reflected(
                            digested(TestBlock::new(7, 9)),
                            reflected_acknowledgement,
                        ),
                        FinalizedHandoff::Apply(digested(first), first_acknowledgement),
                        FinalizedHandoff::Apply(digested(second), second_acknowledgement),
                    ],
                )
            });

            // The synced anchor publishes before any handoff block applies.
            anchor_capture.await.unwrap();
            assert_eq!(subscriber.latest(), None);
            let (applying, resume) = TestDb::gate_next_apply();
            release_anchor.send(()).unwrap();
            applying.await.unwrap();
            assert_eq!(subscriber.latest(), Some((7, None)));

            // Both applied blocks are published before their flush completes.
            resume.send(()).unwrap();
            let first_flush = control.next_flush().await;
            assert_eq!(subscriber.latest(), Some((9, None)));
            assert!(poll!(&mut reflected_waiter).is_ready());
            assert!(
                poll!(&mut first_waiter).is_pending() && poll!(&mut second_waiter).is_pending(),
            );
            assert_eq!(
                pending.calls(),
                0,
                "completion metadata must not be written before the handoff is durable",
            );
            first_flush
                .send(Ok(()))
                .expect("handoff must be waiting on its database flush");
            select! {
                _ = control.next_flush() => {
                    panic!("one database flush must cover the complete handoff prefix");
                },
                result = &mut second_waiter => {
                    result.expect("the durable handoff must acknowledge its last block");
                },
            }
            assert!(poll!(&mut first_waiter).is_ready());
            assert!(poll!(&mut second_waiter).is_ready());
            assert!(
                control.flushes.lock().is_empty(),
                "one database flush must cover the complete handoff prefix",
            );

            gate.blocked
                .await
                .expect("transition must persist sync completion after the database flush");
            assert_eq!(
                sync_done.get(),
                0,
                "completion must not be reported before it is recorded",
            );
            gate.release
                .send(Ok(()))
                .expect("transition must be waiting on the metadata flush");

            transition.await.expect("transition failed");
            assert_eq!(sync_done.get(), 1);
            assert!(reflected_waiter.await.is_ok());
            assert!(first_waiter.await.is_ok());
            assert!(second_waiter.await.is_ok());
            assert!(control.pruned.lock().is_empty());
            assert_eq!(
                hooks.load(Ordering::SeqCst),
                4,
                "both applied handoff blocks must run capture and finalized",
            );

            // Reopen the metadata partition to check the completed height.
            let reopened = SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("plan"),
                "syncing-test",
                (),
            )
            .await
            .unwrap();
            assert_eq!(reopened.completed(), Some(Height::new(9)));
        });
    }

    enum HandoffStop {
        Read(AppCall),
        Database(DbCall),
        Flush,
    }

    #[rstest::rstest]
    #[case::read(HandoffStop::Read(AppCall::Process))]
    #[case::capture(HandoffStop::Read(AppCall::Capture))]
    #[case::finalized(HandoffStop::Read(AppCall::Finalized))]
    #[case::snapshot(HandoffStop::Database(DbCall::Snapshot))]
    #[case::apply(HandoffStop::Database(DbCall::Apply))]
    #[case::finalize(HandoffStop::Database(DbCall::Finalize))]
    #[case::flush(HandoffStop::Flush)]
    fn interrupted_handoff_cancels_ack_and_keeps_sync_incomplete(#[case] stop: HandoffStop) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Interrupt one step from snapshot capture through the durability wait.
            let mut harness = TestHarness::new(context.child("harness")).await;
            let database = match stop {
                HandoffStop::Read(call) => {
                    harness.syncing.application =
                        TestApp::default().with_hook(call, || Err(ExecutionError::Closed));
                    TestDb::default()
                }
                HandoffStop::Database(call) => {
                    TestDb::fail_next(call, RuntimeError::Closed);
                    TestDb::default()
                }
                HandoffStop::Flush => TestDb::with_sync(Handle::ready(Err(RuntimeError::Aborted))),
            };
            let artifact = artifact(anchor(7, 9), database);

            // Hand off the first block above the sync anchor.
            let (acknowledgement, waiter) = Exact::handle();
            let sync_done = harness.syncing.metrics.sync_done.clone();
            let syncing = harness.syncing;
            let transition = context.child("transition").spawn(move |_| {
                syncing.transition(
                    artifact,
                    Some(FinalizedHandoff::Apply(
                        digested(TestBlock::child(&TestBlock::new(7, 9), 10)),
                        acknowledgement,
                    )),
                )
            });
            transition
                .await
                .expect("an interrupted handoff must stop quietly");

            // Marshal must redeliver the block and restart must resume the sync.
            assert!(
                waiter.await.is_err(),
                "an aborted handoff must cancel marshal's acknowledgement",
            );
            assert_eq!(
                sync_done.get(),
                0,
                "an aborted handoff must not report completion",
            );
            let reopened = SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("plan"),
                "syncing-test",
                (),
            )
            .await
            .unwrap();
            assert_eq!(reopened.completed(), None);
        });
    }

    /// Stopping while the handoff flush is pending ends the handoff. Marshal's acknowledgement is
    /// cancelled and completion is not recorded.
    #[rstest::rstest]
    fn stopping_during_handoff_flush_cancels_ack(#[values(false, true)] failed: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let harness = TestHarness::new(context.child("harness")).await;
            let control = FlushControl::default();
            let artifact = artifact(anchor(7, 9), TestDb::gated(control.clone()));

            let (acknowledgement, waiter) = Exact::handle();
            let sync_done = harness.syncing.metrics.sync_done.clone();
            let syncing = harness.syncing;
            let transition = context.child("transition").spawn(move |_| {
                syncing.transition(
                    artifact,
                    Some(FinalizedHandoff::Apply(
                        digested(TestBlock::child(&TestBlock::new(7, 9), 10)),
                        acknowledgement,
                    )),
                )
            });

            // Stop before the handoff can observe the result of its flush.
            let held = control.next_flush().await;
            let mut stop = std::pin::pin!(context.child("stopper").stop(0, None));
            assert!(poll!(&mut stop).is_pending());
            if failed {
                held.send(Err(RuntimeError::WriteFailed)).unwrap();
            }

            // Cancellation leaves the handoff unacknowledged and resumable.
            transition.await.expect("the handoff must end on stop");
            assert!(
                waiter.await.is_err(),
                "a stopped handoff must cancel marshal's acknowledgement",
            );
            assert_eq!(
                sync_done.get(),
                0,
                "a stopped handoff must not report completion",
            );
            stop.await.expect("runtime should stop");

            // A recorded completion would skip peer sync on restart.
            let reopened = SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("plan"),
                "syncing-test",
                (),
            )
            .await
            .unwrap();
            assert_eq!(reopened.completed(), None);
        });
    }

    /// A live floor during state sync redelivers receipts. The handoff applies each block once
    /// and releases every receipt only after its flush.
    #[rstest::rstest]
    #[case::success(true)]
    #[case::failure(false)]
    fn live_floor_reports_handoff_once_after_durability(#[case] succeeds: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let mut signing = context.child("signing");
            let fixture =
                scheme_mocks::fixture(&mut signing, b"_COMMONWARE_GLUE_SYNCING_LIVE_FLOOR", 1);
            let (sender, mut reports) = actor_mailbox::new(context.child("reports"), NZUsize!(8));
            let reporter = StatefulMailbox::<_, TestApp>::new(sender);
            let marshal = fixtures::marshal_fixture_with_reporter(
                context.child("marshal"),
                "syncing-live-floor",
                fixture.schemes[0].clone(),
                NZUsize!(4),
                reporter.clone(),
            )
            .await;

            // Blocks 1 through 3 extend genesis, and block 2 becomes the live floor.
            let mut ingress = marshal.mailbox.clone();
            let genesis = TestBlock::new(0, 0);
            let first = TestBlock::child(&genesis, 1);
            let second = TestBlock::child(&first, 2);
            let third = TestBlock::child(&second, 3);
            let first_finalization = fixtures::finalization(&fixture, 1, first.digest());
            let floor_finalization = fixtures::finalization(&fixture, 2, second.digest());

            // Acknowledge genesis and block 1 so marshal's processed height is 1.
            let Some(Message::Finalized {
                block,
                acknowledgement,
                ..
            }) = reports.recv().await
            else {
                panic!("marshal must report genesis");
            };
            assert_eq!(block.height(), Height::zero());
            acknowledgement.acknowledge();
            assert!(
                ingress
                    .verified(first.context().round, digested(first.clone()))
                    .await
            );
            ingress.report(Activity::Finalization(first_finalization.clone()));
            let Some(Message::Finalized {
                block,
                acknowledgement,
                ..
            }) = reports.recv().await
            else {
                panic!("marshal must report the recoverable anchor");
            };
            assert_eq!(block.height(), Height::new(1));
            acknowledgement.acknowledge();
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(1)))
            );

            // Start syncing from block 1.
            let (mut harness, _mailbox, mut coordinator, completion) =
                TestHarness::new_syncing(context.child("harness"), marshal.mailbox.clone()).await;
            harness.syncing.plan = harness
                .syncing
                .plan
                .set_floor(first_finalization)
                .await
                .unwrap();
            assert!(harness.syncing.plan.floor().is_some());

            // The interrupted sync has a recoverable artifact at 1, but has not recorded Complete.
            // Its coordinator can finish before a later target update is recorded.
            let control = FlushControl::default();
            let artifact = artifact(anchor(1, 1), TestDb::gated(control.clone()));

            // Report blocks 2 and 3. Stateful retains both receipts because the window is not full.
            for block in [&second, &third] {
                assert!(
                    ingress
                        .verified(block.context().round, digested(block.clone()))
                        .await
                );
                ingress.report(Activity::Finalization(fixtures::finalization(
                    &fixture,
                    block.height().get(),
                    block.digest(),
                )));
                let Some(Message::Finalized {
                    block: reported,
                    acknowledgement,
                    ..
                }) = reports.recv().await
                else {
                    panic!("marshal must report the original suffix");
                };
                assert_eq!(reported.height(), block.height());
                let (syncing, outcome) = harness.syncing.finalized(reported, acknowledgement).await;
                assert!(outcome.is_continue());
                harness.syncing = syncing;
            }

            // Installing block 2 keeps processed height 1 and redelivers blocks 2 and 3 with
            // fresh receipts.
            marshal.mailbox.set_floor(floor_finalization);
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(1)))
            );
            let Some(Message::Finalized {
                block,
                acknowledgement,
                ..
            }) = reports.recv().await
            else {
                panic!("floor installation must report its anchor again");
            };
            assert_eq!(block.height(), Height::new(2));
            let (syncing, outcome) = harness.syncing.finalized(block, acknowledgement).await;
            assert!(outcome.is_continue());
            harness.syncing = syncing;
            assert!(coordinator.try_recv().is_err());

            // The redelivered block 3 is the fourth retained receipt. It fills the window, and the
            // coordinator answers the retarget with the completed artifact.
            harness.syncing.mailbox = reports;
            let actor = context
                .child("full_window")
                .spawn(move |_| harness.syncing.run());
            let Some(syncer::mailbox::Message::Retarget { update, response }) =
                coordinator.recv().await
            else {
                panic!("four actual receipts must fill the acknowledgement window");
            };
            assert!(completion.send(artifact).is_ok());
            assert!(response.send(syncer::UpdateOutcome::SyncCompleted).is_ok());
            drop(update);

            // The handoff applies blocks 2 and 3 once and holds all four receipts behind one
            // flush.
            let release = control.next_flush().await;
            assert_eq!(control.applied.load(Ordering::Relaxed), 2);
            assert!(control.flushes.lock().is_empty());
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(1)))
            );
            if !succeeds {
                // A failed flush stops the handoff. After restart, marshal is still at block 1
                // and state sync is still in progress.
                drop(release);
                actor.await.expect("failed durability stops handoff");
                marshal.abort().await;
                let restarted = fixtures::marshal_fixture_with_reporter(
                    context.child("restart"),
                    "syncing-live-floor",
                    fixture.schemes[0].clone(),
                    NZUsize!(4),
                    fixtures::FixtureReporter::new(false),
                )
                .await;
                assert_eq!(
                    restarted.floor.processed(),
                    Some(Processed::Block(Height::new(1)))
                );
                let plan = SyncPlan::<_, TestScheme, TestVariant>::init(
                    context.child("plan"),
                    "syncing-test",
                    (),
                )
                .await
                .unwrap();
                assert!(plan.floor().is_some());
                assert_eq!(plan.completed(), None);
                restarted.abort().await;
                return;
            }

            // A database reply after the flush proves the actor entered processing.
            release.send(Ok(())).unwrap();
            let reader = reporter.subscribe_databases().await.unwrap();
            assert!(matches!(
                coordinator.try_recv(),
                Err(TryRecvError::Disconnected)
            ));
            assert_eq!(reader.read().await.unwrap().applied, 3);
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(3)))
            );
            assert_eq!(control.applied.load(Ordering::Relaxed), 2);
            assert!(control.flushes.lock().is_empty());
            actor.abort();
            let _ = actor.await;
            marshal.abort().await;
        });
    }

    #[test]
    fn retarget_returning_artifact_hands_off_pending_block() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncing-harness", 1);
            let block = TestBlock::new(8, 10);
            let finalization = fixtures::finalization(&fixture, 8, Sha256::fill(10));
            let MarshalFixture {
                mailbox: marshal,
                guards: _guards,
                ..
            } = fixtures::marshal_fixture(
                context.child("marshal"),
                "syncing-harness",
                fixture.schemes[0].clone(),
                Some((&block, finalization)),
                NZUsize!(1),
                true,
            )
            .await;
            let (harness, _mailbox, mut syncer_receiver, completion) =
                TestHarness::new_syncing(context.child("harness"), marshal).await;

            let (acknowledgement, mut waiter) = Exact::handle();
            let process = context
                .child("finalized")
                .spawn(move |_| harness.syncing.finalized(digested(block), acknowledgement));
            let Some(syncer::mailbox::Message::Retarget { update, response }) =
                syncer_receiver.recv().await
            else {
                panic!("finalized block must update the sync target");
            };
            assert!(poll!(&mut waiter).is_pending());
            assert!(
                completion
                    .send(artifact(anchor(7, 9), TestDb::default()))
                    .is_ok()
            );
            assert!(
                response.send(syncer::UpdateOutcome::SyncCompleted).is_ok(),
                "target update must still await its response",
            );
            drop(update);

            let (syncing, ControlFlow::Break(Some(artifact))) =
                process.await.expect("target update failed")
            else {
                panic!("returned artifact must hand off the block");
            };
            let mut handoffs = classify(artifact.anchor, syncing.pending_finalizations);
            assert_eq!(artifact.anchor, anchor(7, 9));
            assert_eq!(handoffs.len(), 1);
            let Some(FinalizedHandoff::Apply(block, acknowledgement)) = handoffs.pop_front() else {
                panic!("block above the artifact must be applied during handoff");
            };
            assert_eq!(block.height(), Height::new(8));
            assert!(poll!(&mut waiter).is_pending());
            acknowledgement.acknowledge();
            assert!(waiter.await.is_ok());
        });
    }

    #[test]
    fn partial_ack_window_keeps_actor_responsive_until_sync_completes() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncing-harness", 1);
            let newest = TestBlock::new(10, 12);
            let initial_finalization = fixtures::finalization(&fixture, 10, Sha256::fill(12));
            let MarshalFixture {
                mailbox: marshal,
                guards: _guards,
                ..
            } = fixtures::marshal_fixture(
                context.child("marshal"),
                "syncing-harness",
                fixture.schemes[0].clone(),
                Some((&newest, initial_finalization)),
                NZUsize!(3),
                true,
            )
            .await;
            let (harness, mut mailbox, mut syncer_receiver, completion) =
                TestHarness::new_syncing(context.child("harness"), marshal).await;
            let actor = context
                .child("syncing_actor")
                .spawn(move |_| harness.syncing.run());
            let mut waiters = Vec::new();
            let mut parent = TestBlock::new(7, 9);
            for (height, digest) in [(8, 10), (9, 11)] {
                let block = TestBlock::child(&parent, digest);
                let (acknowledgement, mut waiter) = Exact::handle();
                assert!(matches!(
                    mailbox.report(Update::Block(digested(block.clone()), acknowledgement)),
                    Feedback::Ok
                ));
                parent = block;
                let proposal = TestBlock::new(height + 10, digest + 10);
                assert!(
                    mailbox
                        .propose(
                            (context.child("queue_fence"), proposal.context()),
                            ancestry::from_iter([]),
                            (),
                        )
                        .await
                        .is_none()
                );
                assert!(
                    poll!(&mut waiter).is_pending(),
                    "a partial window must retain its acknowledgements",
                );
                waiters.push(waiter);
            }
            assert!(syncer_receiver.try_recv().is_err());

            assert!(
                completion
                    .send(artifact(anchor(7, 9), TestDb::default()))
                    .is_ok(),
                "syncing actor should still await the artifact",
            );
            drop(mailbox);
            actor.await.expect("syncing actor failed");
            for waiter in waiters {
                assert!(waiter.await.is_ok());
            }

            let reopened = SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("plan"),
                "syncing-test",
                (),
            )
            .await
            .unwrap();
            assert_eq!(reopened.completed(), Some(Height::new(9)));
        });
    }

    #[rstest::rstest]
    #[case::durable(Ok(()))]
    #[case::closed(Err(RuntimeError::Closed))]
    #[case::aborted(Err(RuntimeError::Aborted))]
    #[should_panic(expected = "injected completion failure")]
    #[case::failed(Err(std::io::Error::other("injected completion failure").into()))]
    fn partial_window_acknowledges_before_completion_metadata(
        #[case] result: Result<(), RuntimeError>,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncing-harness", 1);
            let initial = fixtures::finalization(&fixture, 7, Sha256::fill(9));
            let newest = TestBlock::new(9, 11);
            let newest_finalization = fixtures::finalization(&fixture, 9, Sha256::fill(11));
            let MarshalFixture {
                mailbox: marshal,
                guards: _guards,
                ..
            } = fixtures::marshal_fixture(
                context.child("marshal"),
                "syncing-harness",
                fixture.schemes[0].clone(),
                Some((&newest, newest_finalization)),
                NZUsize!(3),
                true,
            )
            .await;
            let pending = PendingSyncs::default();
            pending.unblock();
            let syncing_context = DelayedSyncContext {
                inner: context.child("delayed"),
                pending: pending.clone(),
            };
            let queue_context = DelayedSyncContext {
                inner: context.child("queue_context"),
                pending: pending.clone(),
            };
            let (mut harness, mut mailbox, _syncer_receiver, completion) =
                TestHarness::new_syncing_on(syncing_context, marshal).await;
            harness.syncing.plan = harness
                .syncing
                .plan
                .set_floor(initial.clone())
                .await
                .unwrap();
            let sync_done = harness.syncing.metrics.sync_done.clone();
            let subscriber = mailbox.clone();
            let mut readers = Box::pin(subscriber.subscribe_databases());
            let actor = context
                .child("syncing_actor")
                .spawn(move |_| harness.syncing.run());

            let mut waiters = Vec::new();
            let mut parent = TestBlock::new(7, 9);
            for (height, digest) in [(8, 10), (9, 11)] {
                let block = TestBlock::child(&parent, digest);
                let (acknowledgement, mut waiter) = Exact::handle();
                assert!(matches!(
                    mailbox.report(Update::Block(digested(block.clone()), acknowledgement)),
                    Feedback::Ok
                ));
                assert!(poll!(&mut readers).is_pending());
                parent = block;
                let proposal = TestBlock::new(height + 10, digest + 10);
                assert!(
                    mailbox
                        .propose(
                            (queue_context.child("queue_fence"), proposal.context()),
                            ancestry::from_iter([]),
                            (),
                        )
                        .await
                        .is_none()
                );
                assert!(poll!(&mut waiter).is_pending());
                waiters.push(waiter);
            }

            pending.arm();
            let completion_gate = next_pending_sync(&pending);
            assert!(
                completion
                    .send(artifact(anchor(7, 9), TestDb::default()))
                    .is_ok()
            );
            completion_gate
                .blocked
                .await
                .expect("partial handoff must reach completion metadata");
            for waiter in &mut waiters {
                assert!(
                    poll!(waiter).is_ready(),
                    "durable handoff should acknowledge before completion metadata",
                );
            }
            let completed = result.is_ok();
            completion_gate
                .release
                .send(result)
                .expect("completion must be waiting on the metadata flush");

            // Only a successful metadata sync may enter processing. An interrupted actor
            // must stop even while the caller still holds its mailbox.
            assert_eq!(readers.await.is_ok(), completed);
            drop(subscriber);
            if completed {
                drop(mailbox);
            }
            actor.await.expect("syncing actor failed");
            assert_eq!(sync_done.get(), if completed { 1 } else { 0 });

            // Choose the restart that discards the unconfirmed completion write.
            context
                .storage()
                .set_config(deterministic::FaultConfig::in_call_order());
            let reopened = SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("plan"),
                "syncing-test",
                (),
            )
            .await
            .unwrap();
            if completed {
                assert_eq!(reopened.completed(), Some(Height::new(9)));
            } else {
                assert_eq!(reopened.floor(), Some(&initial));
            }
        });
    }

    #[test]
    fn retarget_waits_for_ack_window_and_releases_batch_after_observation() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncing-harness", 1);
            let newest = TestBlock::new(10, 12);
            let newest_finalization = fixtures::finalization(&fixture, 10, Sha256::fill(12));
            let MarshalFixture {
                mailbox: marshal,
                guards: _guards,
                ..
            } = fixtures::marshal_fixture(
                context.child("marshal"),
                "syncing-harness",
                fixture.schemes[0].clone(),
                Some((&newest, newest_finalization)),
                NZUsize!(3),
                true,
            )
            .await;
            let (harness, mailbox, mut syncer_receiver, completion) =
                TestHarness::new_syncing(context.child("harness"), marshal).await;
            let harness = harness
                .advance_full_ack_window(&context, &mut syncer_receiver)
                .await;
            let actor = context
                .child("syncing_actor")
                .spawn(move |_| harness.syncing.run());
            assert!(
                completion
                    .send(artifact(anchor(10, 12), TestDb::default()))
                    .is_ok()
            );
            drop(mailbox);
            actor.await.expect("syncing actor failed");

            let reopened = SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("plan"),
                "syncing-test",
                (),
            )
            .await
            .unwrap();
            assert_eq!(reopened.completed(), Some(Height::new(10)));
        });
    }

    #[test]
    fn shutdown_after_live_retarget_keeps_initial_floor() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncing-harness", 1);
            let initial = fixtures::finalization(&fixture, 7, Sha256::fill(9));
            let newest = TestBlock::new(10, 12);
            let newest_finalization = fixtures::finalization(&fixture, 10, Sha256::fill(12));
            let MarshalFixture {
                mailbox: marshal,
                guards: _guards,
                ..
            } = fixtures::marshal_fixture(
                context.child("marshal"),
                "syncing-harness",
                fixture.schemes[0].clone(),
                Some((&newest, newest_finalization)),
                NZUsize!(3),
                true,
            )
            .await;
            let (mut harness, _mailbox, mut syncer_receiver, _completion) =
                TestHarness::new_syncing(context.child("harness"), marshal).await;
            harness.syncing.plan = harness
                .syncing
                .plan
                .set_floor(initial.clone())
                .await
                .unwrap();
            let harness = harness
                .advance_full_ack_window(&context, &mut syncer_receiver)
                .await;
            assert_eq!(harness.syncing.plan.floor(), Some(&initial));

            // Drop all volatile retarget state after marshal has acknowledged the window.
            drop(harness);

            let plan = syncer::SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("plan"),
                "syncing-test",
                (),
            )
            .await
            .unwrap();
            assert!(
                plan.should_sync(false),
                "an interrupted sync must restart peer state sync",
            );
            let floor = plan
                .floor()
                .cloned()
                .expect("the initial state sync floor must survive restart");
            assert_eq!(floor, initial);
            assert!(matches!(
                plan.marshal_start(()),
                marshal::Start::Floor(ref selected) if selected == &floor
            ));
        });
    }

    /// A floor can retire a receipt and queue a fresh one for the same block.
    /// A lost retarget reply must not admit that copy into a full window.
    #[rstest::rstest]
    fn interrupted_retarget_does_not_extend_the_window(
        #[values(false, true)] completion_first: bool,
    ) {
        deterministic::Runner::default().start(|mut context| async move {
            // Start with a persisted floor and one slot for a pending delivery.
            let fixture = scheme_mocks::fixture(&mut context, b"retarget", 1);
            let selected = fixtures::finalization(&fixture, 1, Sha256::fill(1));
            let marshal = harness_marshal(context.child("marshal"), NZUsize!(1)).await;
            let (mut harness, mut mailbox, syncer, completion) =
                TestHarness::new_syncing(context.child("state"), marshal).await;
            harness.syncing.plan = harness
                .syncing
                .plan
                .set_floor(selected.clone())
                .await
                .unwrap();
            let one = TestBlock::child(&TestBlock::new(0, 0), 1);
            let two = digested(TestBlock::child(&one, 2));

            // Hold the retarget while the floor replaces the first receipt.
            let (first, mut retired) = Exact::handle();
            assert!(mailbox.report(Update::Block(two.clone(), first)).accepted());
            let mut actor = Box::pin(harness.syncing.run());
            assert!(poll!(&mut actor).is_pending());
            assert!(poll!(&mut retired).is_pending());
            drop(retired);
            let (second, replacement) = Exact::handle();
            assert!(mailbox.report(Update::Block(two, second)).accepted());

            // A stopped syncer can close the pending reply before its artifact sender.
            let mut completion = Some(completion);
            if completion_first {
                drop(completion.take());
            }
            drop(syncer);
            let progress = poll!(&mut actor);
            drop(completion);
            if progress.is_pending() {
                actor.await;
            }
            assert!(replacement.await.is_err());

            // Neither delivery can complete the persisted plan.
            let plan = SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("reopen"),
                "syncing-test",
                (),
            )
            .await
            .unwrap();
            assert_eq!(plan.floor(), Some(&selected));
        });
    }

    #[test]
    fn target_observation_shutdown_keeps_floor_and_cancels_ack() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncing-harness", 1);
            let initial = fixtures::finalization(&fixture, 7, Sha256::fill(9));
            let block = TestBlock::new(8, 10);
            let finalization = fixtures::finalization(&fixture, 8, Sha256::fill(10));
            let MarshalFixture {
                mailbox: marshal,
                guards: _guards,
                ..
            } = fixtures::marshal_fixture(
                context.child("marshal"),
                "syncing-harness",
                fixture.schemes[0].clone(),
                Some((&block, finalization.clone())),
                NZUsize!(1),
                true,
            )
            .await;
            let (mut harness, _mailbox, mut syncer_receiver, _completion) =
                TestHarness::new_syncing(context.child("harness"), marshal).await;
            harness.syncing.plan = harness
                .syncing
                .plan
                .set_floor(initial.clone())
                .await
                .unwrap();

            let (acknowledgement, mut waiter) = Exact::handle();
            let process = context
                .child("finalized")
                .spawn(move |_| harness.syncing.finalized(digested(block), acknowledgement));
            let Some(syncer::mailbox::Message::Retarget { update, response }) =
                syncer_receiver.recv().await
            else {
                panic!("retarget should reach target observation");
            };
            let pending_update = (update, response);
            assert!(
                poll!(&mut waiter).is_pending(),
                "target observation must precede acknowledgement",
            );

            let stopper = context.child("stopper");
            let stop = context.child("stop").spawn(|_| async move {
                stopper.stop(0, None).await.expect("runtime should stop");
            });

            let (syncing, outcome) = process.await.expect("retarget task should stop cleanly");
            assert!(matches!(outcome, ControlFlow::Break(None)));
            assert_eq!(
                syncing.plan.floor(),
                Some(&initial),
                "target observation must not update durable state-sync metadata",
            );
            drop(syncing);
            drop(pending_update);
            assert!(
                waiter.await.is_err(),
                "shutdown must cancel the retained acknowledgement",
            );
            stop.await.expect("stop task should finish");
        });
    }
}
