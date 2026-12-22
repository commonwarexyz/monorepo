use super::{
    Artifact,
    mailbox::{Mailbox, Message, UpdateOutcome},
    resolve,
};
use crate::stateful::{
    Application,
    db::{Anchor, DatabaseSet, StateSyncSet, SyncEngineConfig},
};
use commonware_actor::mailbox::{self as actor_mailbox, Receiver};
use commonware_consensus::simplex::{
    marshal::core::{Floor, Mailbox as MarshalMailbox, Variant},
    types::Finalization,
};
use commonware_cryptography::certificate::Roster;
use commonware_macros::{select, select_loop};
use commonware_runtime::{ContextCell, Handle, Metrics, Spawner, spawn_cell};
use commonware_utils::{
    Array, NZUsize,
    channel::{fallible::OneshotExt, oneshot, ring},
    futures::OptionFuture,
};
use tracing::debug;

/// Configuration for [`Syncer`].
///
/// `N` is the peer type of the marshal mailbox in [`Config::marshal`].
pub struct Config<E, A, R, V, N = <<A as Application<E>>::Verifier as Roster>::Name>
where
    A: Application<E>,
    V: Variant,
    N: Array,
{
    /// Runtime context.
    pub context: E,

    /// Database configuration for the managed set.
    pub db_config: <A::Databases as DatabaseSet<E>>::Config,

    /// Per-database sync engine parameters.
    pub sync_config: SyncEngineConfig,

    /// Per-database resolvers used to fetch state from peers.
    pub resolvers: R,

    /// Selected state sync floor.
    pub finalization: Finalization<A::Verifier, V::Commitment>,

    /// Marshal mailbox and the durable floor returned with it during initialization.
    pub marshal: (MarshalMailbox<A::Verifier, V, N>, Floor),

    /// Delivers the converged [`Artifact`] to [`Stateful`](crate::stateful::Stateful).
    pub completion: oneshot::Sender<Artifact<E, A>>,
}

/// Runs state sync from the block returned by [`resolve`], accepts target updates, and publishes
/// the converged [`Artifact`] to [`Stateful`](crate::stateful::Stateful).
pub struct Syncer<E, A, R, V, N = <<A as Application<E>>::Verifier as Roster>::Name>
where
    A: Application<E>,
    V: Variant,
    N: Array,
{
    /// Runtime context.
    context: ContextCell<E>,
    /// The mailbox.
    mailbox: Receiver<Message<E, A>>,

    /// Database configuration for the managed set.
    db_config: <A::Databases as DatabaseSet<E>>::Config,
    /// Per-database sync engine parameters.
    sync_config: SyncEngineConfig,
    /// Per-database resolvers used to fetch state from peers.
    resolvers: R,
    /// Requested state sync floor used to select the starting block.
    finalization: Finalization<A::Verifier, V::Commitment>,
    /// Marshal mailbox and the durable floor returned during initialization.
    marshal: (MarshalMailbox<A::Verifier, V, N>, Floor),
    completion: oneshot::Sender<Artifact<E, A>>,
}

impl<E, A, R, V, N> Syncer<E, A, R, V, N>
where
    E: Spawner + Metrics,
    A: Application<E>,
    A::Databases: StateSyncSet<E, R>,
    R: Send + 'static,
    V: Variant<ApplicationBlock = A::Block>,
    N: Array,
{
    pub fn new(config: Config<E, A, R, V, N>) -> (Self, Mailbox<E, A>) {
        let (sender, receiver) = actor_mailbox::new(config.context.child("mailbox"), NZUsize!(1));
        let mailbox = Mailbox::new(sender);
        (
            Self {
                context: ContextCell::new(config.context),
                mailbox: receiver,
                db_config: config.db_config,
                sync_config: config.sync_config,
                resolvers: config.resolvers,
                finalization: config.finalization,
                marshal: config.marshal,
                completion: config.completion,
            },
            mailbox,
        )
    }

    pub fn start(mut self, databases: E) -> Handle<()> {
        spawn_cell!(self.context, self.run(databases))
    }

    async fn run(mut self, databases: E) {
        // A floor installation can end with its storage worker even while
        // the runtime stays live. Leave the plan in progress on either stop.
        let (marshal, floor) = &self.marshal;
        let block = select! {
            _ = self.context.stopped() => {
                debug!("syncer stopped before resolving its floor block");
                return;
            },
            block = resolve(marshal, *floor, &self.finalization) => {
                let Some(block) = block else { return };
                block
            },
        };

        let (tip_updates_tx, tip_updates_rx) = ring::channel(NZUsize!(1));
        let sync = A::Databases::sync(
            databases,
            self.db_config,
            self.resolvers,
            Anchor::from_block(&block),
            A::sync_targets(block.inner()),
            tip_updates_rx,
            self.sync_config,
        );

        // A completed task has sent the artifact. Dropping the ring receiver releases
        // any unobserved update, so the caller can retry and learn that sync finished.
        let mut task = OptionFuture::from(Some(Box::pin(async move {
            // Fetched operations are proof-verified. Bad peer data triggers a retry
            // through resolver feedback, so an engine error here is fatal.
            let (databases, anchor) = sync
                .await
                .unwrap_or_else(|err| panic!("state sync task failed: {err:?}"));
            self.completion.send_lossy(Artifact { databases, anchor });
        })));

        select_loop! {
            self.context,
            on_stopped => {
                debug!("syncer received stop signal, shutting down");
            },
            _ = &mut task => {
                task = None.into();
            },
            Some(message) = self.mailbox.recv() else {
                debug!("mailbox closed, shutting down syncer");
                break;
            } => match message {
                Message::Retarget { update, response } => {
                    if task.is_none() {
                        response.send_lossy(UpdateOutcome::SyncCompleted);
                        continue;
                    }

                    // The coordinator can stop accepting targets before returning its result.
                    if !tip_updates_tx.send_lossy(update) {
                        select! {
                            _ = &mut shutdown => break,
                            _ = &mut task => task = None.into(),
                        }
                        response.send_lossy(UpdateOutcome::SyncCompleted);
                        continue;
                    }
                    response.send_lossy(UpdateOutcome::Observed);
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, Syncer, resolve};
    use crate::stateful::{
        Application, Config as StatefulConfig, ExecutionError, Finality, Input, Proposed, Stateful,
        actor::syncer::{SyncPlan, UpdateOutcome, open},
        db::{
            Anchor, Barrier, Closed, DatabaseSet, Publisher, StateSyncSet, SyncEngineConfig,
            TipUpdate,
        },
        tests::{
            fixtures::{self, MarshalFixture},
            mocks::{
                TestBlock, TestMerkleized, TestScheme, TestUnmerkleized, TestVariant, anchor,
                digested,
            },
        },
    };
    use commonware_consensus::{
        Heightable as _, Reporter as _,
        simplex::{
            marshal::{
                ancestry::Ancestry,
                core::{Cutoff, Processed},
            },
            mocks::scheme as scheme_mocks,
            types::{Activity, Context as SimplexContext},
        },
        types::{Epoch, Height, Round, View},
    };
    use commonware_cryptography::{
        Digest, Digestible as _, ed25519,
        sha256::{Digest as Sha256Digest, Sha256},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Clock as _, Handle, Metrics as _, Runner as _, Spawner as _, Supervisor as _,
        deterministic,
        mocks::{DelayedReadContext, DelayedSyncContext, Gates, PendingSyncs},
        reschedule,
        telemetry::metrics::has_metric_value,
    };
    use commonware_utils::{
        NZU64, NZUsize,
        channel::{oneshot, ring},
    };
    use std::{convert::Infallible, time::Duration};

    /// Database set whose sync holds the tip-update ring receiver without draining it, then
    /// completes once the actor has parked a forwarded update in the ring buffer.
    struct WedgeSet {
        target: u64,
        context: deterministic::Context,
    }

    impl DatabaseSet<deterministic::Context> for WedgeSet {
        type Unmerkleized = TestUnmerkleized;
        type Merkleized = TestMerkleized;
        type Readers = ();
        type Snapshots = u64;
        type Config = u64;
        type SyncTargets = u64;

        async fn init(
            context: deterministic::Context,
            config: Self::Config,
            expected: Option<Self::SyncTargets>,
        ) -> Self {
            assert_eq!(
                expected,
                Some(config),
                "startup must pass the configured target"
            );
            Self {
                target: config,
                context,
            }
        }

        fn initial_sync_targets() -> Self::SyncTargets {
            0
        }

        async fn new_batches(_readers: &Self::Readers) -> Result<Self::Unmerkleized, Closed> {
            unreachable!("WedgeSet only serves the syncer harness")
        }

        fn fork_batches(_parent: &Self::Merkleized) -> Self::Unmerkleized {
            unreachable!("WedgeSet only serves the syncer harness")
        }

        fn matches_sync_targets(_batches: &Self::Merkleized, _targets: &Self::SyncTargets) -> bool {
            unreachable!("WedgeSet only serves the syncer harness")
        }

        fn readers(&self) -> Self::Readers {}

        async fn apply(self, _batches: Self::Merkleized) -> Self {
            unreachable!("WedgeSet only serves the syncer harness")
        }

        async fn finalize(self) -> (Self, Self::Snapshots, Barrier) {
            unreachable!("WedgeSet only serves the syncer harness")
        }

        async fn snapshot(self) -> (Self, Self::Snapshots) {
            let target = self.target;
            (self, target)
        }

        async fn prune(self, _targets: &Self::SyncTargets) -> Self {
            unreachable!("WedgeSet only serves the syncer harness")
        }

        async fn committed_targets(&self) -> Self::SyncTargets {
            self.target
        }
    }

    impl StateSyncSet<deterministic::Context, ()> for WedgeSet {
        type Error = Infallible;

        async fn sync<D: Digest>(
            context: deterministic::Context,
            _config: Self::Config,
            _resolvers: (),
            anchor: Anchor<D>,
            targets: Self::SyncTargets,
            tip_updates: ring::Receiver<TipUpdate<D, Self::SyncTargets>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<(Self, Anchor<D>), Self::Error> {
            // Hold the ring receiver without draining it. The deterministic clock advances
            // only at quiescence, so the sleep fires only once every other task has parked,
            // which includes the actor forwarding a tip update into the ring buffer.
            // Completing then drops the receiver with the update still queued.
            context.sleep(Duration::from_secs(1)).await;
            drop(tip_updates);
            Ok((
                Self {
                    target: targets,
                    context,
                },
                anchor,
            ))
        }
    }

    #[derive(Clone)]
    struct WedgeApp;

    impl Application<deterministic::Context> for WedgeApp {
        type Verifier = TestScheme;
        type Context = SimplexContext<Sha256Digest, ed25519::PublicKey>;
        type Block = TestBlock;
        type Databases = WedgeSet;
        type Captured = ();
        type Provider = ();
        type Input = ();

        fn sync_targets(block: &Self::Block) -> u64 {
            use commonware_consensus::Heightable as _;
            block.height().get()
        }

        async fn genesis(&mut self) -> Self::Block {
            unreachable!("WedgeApp only serves the syncer harness")
        }

        async fn propose(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
            unreachable!("WedgeApp only serves the syncer harness")
        }

        async fn process(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _ancestry: impl Ancestry<Self::Block>,
            _batches: TestUnmerkleized,
            _finality: Finality,
        ) -> Result<Option<TestMerkleized>, ExecutionError> {
            unreachable!("WedgeApp only serves the syncer harness")
        }

        async fn capture(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            _batches: &TestMerkleized,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) {
            unreachable!("WedgeApp only serves the syncer harness")
        }

        async fn finalized(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _block: &Self::Block,
            _captured: Self::Captured,
            _readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) {
            unreachable!("WedgeApp only serves the syncer harness")
        }
    }

    /// State sync starts from the block marshal already processed when that block is above the
    /// selected finalization, even though the block has no finalization of its own.
    #[test]
    fn resolve_covers_durable_marshal_progress() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Seed block one without a finalization of its own and the finalization of its
            // successor, so marshal delivers block one under the higher finalization.
            let fixture = scheme_mocks::fixture(&mut context, b"syncer-floor", 1);
            let selected = fixtures::finalization(&fixture, 0, Sha256::fill(0));
            let processed_block = TestBlock::new(1, 1);
            let successor = TestBlock::child(&processed_block, 2);
            let covering = fixtures::finalization(&fixture, 2, successor.digest());
            let MarshalFixture {
                mailbox: marshal,
                floor,
                guards: _guards,
            } = fixtures::marshal_fixture_with_covered_block(
                context.child("marshal"),
                "syncer-floor",
                fixture.schemes[0].clone(),
                &processed_block,
                (&successor, covering),
                NZUsize!(1),
            )
            .await;

            // Wait until marshal has processed block one. The block still has no finalization of
            // its own.
            while marshal.get_processed().await.map(Processed::height) != Some(Height::new(1)) {
                context.sleep(Duration::from_millis(1)).await;
            }
            assert!(marshal.get_finalization(Height::new(1)).await.is_none());

            // The selected finalization is below the processed height, so state sync starts from
            // block one.
            let resolved = resolve(&marshal, floor, &selected)
                .await
                .expect("marshal must confirm the floor");
            assert_eq!(
                Anchor::from_block(&resolved),
                Anchor::from_block(&digested(processed_block.clone()))
            );
        });
    }

    /// A selected floor can be pruned before marshal learns its round. State sync
    /// must follow the processed block when marshal proves the selection stale.
    #[test]
    fn resolve_follows_processed_block_after_pruning_selected_floor() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let prefix = "syncer-pruned-selection";
            let fixture = scheme_mocks::fixture(&mut context, prefix.as_bytes(), 1);
            let mut blocks = vec![TestBlock::new(0, 0)];
            for height in 1..=6 {
                blocks.push(TestBlock::child(blocks.last().unwrap(), height));
            }
            let selected = fixtures::finalization(&fixture, 1, blocks[1].digest());
            let tip = fixtures::finalization(&fixture, 6, blocks[6].digest());

            // Store block 1 only in the finalized archive. Process through 4 under
            // the certificate at 6, leaving 5 and 6 unacknowledged.
            let reporter = fixtures::FixtureReporter::new(false);
            let first = fixtures::prunable_marshal_fixture_with_reporter(
                context.child("first"),
                prefix,
                fixture.schemes[0].clone(),
                Some(&blocks[1]),
                None,
                NZUsize!(7),
                reporter.clone(),
            )
            .await;
            let mut marshal = first.mailbox.clone();
            for block in &blocks[2..] {
                let round = Round::new(Epoch::zero(), View::new(block.height().get()));
                assert!(marshal.verified(round, digested(block.clone())).await);
            }
            marshal.report(Activity::Finalization(tip));
            for height in 0..=4 {
                while reporter.pending_ack_heights().is_empty() {
                    reschedule().await;
                }
                assert_eq!(reporter.acknowledge_next(), Some(Height::new(height)));
            }
            let processed = Some(Processed::Block(Height::new(4)));
            while marshal.get_processed().await != processed {
                reschedule().await;
            }
            marshal.prune(Height::new(4));
            assert_eq!(marshal.get_processed().await, processed);
            assert!(marshal.get_block(Height::new(1)).await.is_none());
            first.abort().await;
            drop(marshal);

            // The startup snapshot predates the decision to discard the selection.
            let resumed = fixtures::prunable_marshal_fixture(
                context.child("resumed"),
                prefix,
                fixture.schemes[0].clone(),
                None,
                Some(selected.clone()),
                NZUsize!(1),
                false,
            )
            .await;
            assert_eq!(resumed.floor.processed(), processed);
            assert!(!resumed.floor.cutoff().covers(selected.round()));
            let block = commonware_macros::select! {
                block = resolve(&resumed.mailbox, resumed.floor, &selected) => {
                    block.expect("marshal must confirm the processed block")
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("state sync must resume without the pruned block")
                },
            };
            assert_eq!(block.digest(), blocks[4].digest());
            resumed.abort().await;
        });
    }

    /// Drives `lookup` while every request it sends the marshal actor waits in overflow with a
    /// queued prune at `height`.
    ///
    /// ```text
    ///   one poll    fill mailbox --> poll lookup --> prune(height)
    ///   mailbox     [full]
    ///   overflow                     [request]       drops lookups by height below the prune
    /// ```
    async fn with_queued_prune<T>(
        fixture: &MarshalFixture,
        height: Height,
        lookup: impl Future<Output = T>,
    ) -> T {
        let mut lookup = std::pin::pin!(lookup);
        std::future::poll_fn(|cx| {
            let mut requests: Vec<_> = (0..fixtures::MARSHAL_MAILBOX_SIZE.get())
                .map(|_| Box::pin(fixture.mailbox.get_processed()))
                .collect();
            for request in &mut requests {
                assert!(request.as_mut().poll(cx).is_pending());
            }
            let result = lookup.as_mut().poll(cx);
            fixture.mailbox.prune(height);
            result
        })
        .await
    }

    /// Resuming state sync after a floor install resolves to the retained floor block only when
    /// it is the selected finalization. Neither a queued prune that marshal ignores nor a buffered
    /// block of another commitment changes that.
    #[rstest::rstest]
    #[case::selected_successor_within_section(3, 3, Some(3), false, false)]
    #[case::selected_successor_at_section_boundary(4, 4, Some(4), false, false)]
    #[case::selected_predecessor(4, 3, Some(3), false, false)]
    #[case::selected_older(4, 2, Some(3), false, false)]
    #[case::interrupted(3, 3, None, false, false)]
    #[case::ignored_prune(3, 3, Some(3), true, false)]
    #[case::buffered_other_commitment(3, 3, Some(3), false, true)]
    fn resolve_selects_only_matching_retained_successor(
        #[case] height: u64,
        #[case] selected_height: u64,
        #[case] expected_height: Option<u64>,
        #[case] ignored_prune: bool,
        #[case] other_commitment: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let mut signing = context.child("signing");
            let fixture =
                scheme_mocks::fixture(&mut signing, b"_COMMONWARE_GLUE_RETAINED_FLOOR_ANCHOR", 1);
            let mut blocks = vec![TestBlock::new(0, 0)];
            for height in 1..=height {
                blocks.push(TestBlock::child(
                    blocks.last().unwrap(),
                    height.try_into().unwrap(),
                ));
            }

            // Acknowledge blocks 1 through F-1 in prunable archives.
            let first = fixtures::prunable_marshal_fixture(
                context.child("first"),
                "retained-floor-anchor",
                fixture.schemes[0].clone(),
                None,
                None,
                NZUsize!(1),
                true,
            )
            .await;
            let mut marshal = first.mailbox.clone();
            for block in &blocks[1..blocks.len() - 1] {
                let finalization =
                    fixtures::finalization(&fixture, block.height().get(), block.digest());
                assert!(
                    marshal
                        .verified(finalization.round(), digested(block.clone()))
                        .await
                );
                marshal.report(Activity::Finalization(finalization));
                assert_eq!(
                    marshal.get_processed().await,
                    Some(Processed::Block(block.height()))
                );
            }
            first.abort().await;
            drop(marshal);

            // Restart with F as the floor. Marshal records F-1 as processed and prunes below it.
            let block = blocks.last().unwrap();
            let installed = fixtures::finalization(&fixture, height, block.digest());
            let predecessor = Height::new(height - 1);
            let second = fixtures::prunable_marshal_fixture(
                context.child("second"),
                "retained-floor-anchor",
                fixture.schemes[0].clone(),
                Some(block),
                Some(installed.clone()),
                NZUsize!(1),
                false,
            )
            .await;
            assert_eq!(
                second.mailbox.get_processed().await,
                Some(Processed::Block(predecessor))
            );
            second.abort().await;

            // A selection at F is read back from persisted metadata, as a resumed sync reads it.
            let selected_block = &blocks[selected_height as usize];
            let selected =
                fixtures::finalization(&fixture, selected_height, selected_block.digest());
            let selected = if selected_height == height {
                let partition = format!("retained-floor-plan-{height}");
                let plan = SyncPlan::<_, TestScheme, TestVariant>::init(
                    context.child("select"),
                    &partition,
                    (),
                )
                .await
                .set_floor(selected)
                .await;
                drop(plan);

                let plan = SyncPlan::<_, TestScheme, TestVariant>::init(
                    context.child("plan"),
                    &partition,
                    (),
                )
                .await;
                assert!(plan.floor().is_some());
                plan.floor().expect("persisted selected floor").clone()
            } else {
                selected
            };

            // Restart again and confirm F-1, its finalization, and F are all retained. The buffer
            // can answer for F's digest with a block of another commitment at the same height.
            let other = TestBlock::child(&blocks[height as usize - 1], u8::MAX);
            assert_ne!(other.digest(), block.digest());
            let third = fixtures::buffered_marshal_fixture(
                context.child("third"),
                "retained-floor-anchor",
                fixture.schemes[0].clone(),
                installed.clone(),
                other_commitment.then_some(&other),
            )
            .await;
            assert_eq!(third.floor.processed(), Some(Processed::Block(predecessor)));
            assert_eq!(third.floor.cutoff(), Cutoff::Round(installed.round()));
            if ignored_prune {
                // Resolve before startup finishes, while only the actor answers
                // lookups. The queued prune is above F-1, so the actor ignores it.
                let result = with_queued_prune(
                    &third,
                    Height::new(height + 1),
                    resolve(&third.mailbox, third.floor, &selected),
                )
                .await;

                // Marshal is still running and still holds F.
                assert_eq!(
                    third.mailbox.get_processed().await,
                    Some(Processed::Block(predecessor))
                );
                assert!(third.mailbox.get_block(block.height()).await.is_some());

                // Falling back to F-1 would start sync below the selected floor.
                let resolved = result.expect("a queued prune must not interrupt resolution");
                assert_eq!(
                    Anchor::from_block(&resolved),
                    Anchor::from_block(&digested(block.clone())),
                );
                third.abort().await;
                return;
            }
            assert!(third.mailbox.get_block(predecessor).await.is_some());
            assert!(third.mailbox.get_finalization(predecessor).await.is_some());
            assert!(third.mailbox.get_block(block.height()).await.is_some());

            // The lookup by digest finds the other block even though the archive holds F.
            if other_commitment {
                let found = third.mailbox.get_block(&block.digest()).await;
                assert_eq!(found.map(|found| found.digest()), Some(other.digest()));
            }

            // Lose contact before marshal confirms the anchor. A missing reply cannot
            // establish that the selected floor was already processed.
            let mailbox = third.mailbox.clone();
            let mut lookup = Box::pin(resolve(&mailbox, third.floor, &selected));
            let Some(expected_height) = expected_height else {
                assert!(futures::poll!(&mut lookup).is_pending());
                assert_eq!(
                    mailbox.get_processed().await,
                    Some(Processed::Block(predecessor))
                );
                third.abort().await;
                assert!(
                    lookup.await.is_none(),
                    "a missing reply must interrupt resolution"
                );
                return;
            };

            // Only a selection of F resolves to F. Older selections resolve to F-1.
            let resolved = lookup.await.expect("marshal must confirm the floor");
            assert_eq!(
                Anchor::from_block(&resolved),
                Anchor::from_block(&digested(blocks[expected_height as usize].clone())),
            );
            third.abort().await;
        });
    }

    /// A live floor installed after marshal's startup snapshot can prune the snapshot's anchor or
    /// move the processed height past the selected block. Resolution follows the live position, even
    /// when a prune is queued during its lookups.
    #[rstest::rstest]
    #[case::pruned_snapshot_anchor(2, 4, 5, 2, 4, false)]
    #[case::prune_during_lookup(2, 4, 5, 2, 4, true)]
    #[case::selected_below_live_floor(4, 6, 7, 5, 6, false)]
    fn resolve_follows_live_floor_after_startup(
        #[case] acknowledged: u64,
        #[case] stored: u64,
        #[case] live_floor: u64,
        #[case] selected_height: u64,
        #[case] expected_height: u64,
        #[case] queued_prune: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let mut signing = context.child("signing");
            let fixture =
                scheme_mocks::fixture(&mut signing, b"_COMMONWARE_GLUE_LIVE_FLOOR_RESOLVE", 1);
            let mut blocks = vec![TestBlock::new(0, 0)];
            for height in 1..=live_floor {
                blocks.push(TestBlock::child(
                    blocks.last().unwrap(),
                    height.try_into().unwrap(),
                ));
            }
            let finalized = |height: u64| {
                fixtures::finalization(&fixture, height, blocks[height as usize].digest())
            };

            // Acknowledge blocks through the snapshot height.
            let first = fixtures::prunable_marshal_fixture(
                context.child("first"),
                "live-floor-resolve",
                fixture.schemes[0].clone(),
                None,
                None,
                NZUsize!(1),
                true,
            )
            .await;
            let mut marshal = first.mailbox.clone();
            for height in 1..=acknowledged {
                let finalization = finalized(height);
                let block = blocks[height as usize].clone();
                assert!(
                    marshal
                        .verified(finalization.round(), digested(block))
                        .await
                );
                marshal.report(Activity::Finalization(finalization));
                assert_eq!(
                    marshal.get_processed().await,
                    Some(Processed::Block(Height::new(height)))
                );
            }
            first.abort().await;
            drop(marshal);

            // Store later blocks without acknowledging them.
            let second = fixtures::prunable_marshal_fixture(
                context.child("second"),
                "live-floor-resolve",
                fixture.schemes[0].clone(),
                None,
                None,
                NZUsize!(1),
                false,
            )
            .await;
            let mut marshal = second.mailbox.clone();
            for height in acknowledged + 1..=stored {
                let finalization = finalized(height);
                let block = blocks[height as usize].clone();
                assert!(
                    marshal
                        .verified(finalization.round(), digested(block))
                        .await
                );
                marshal.report(Activity::Finalization(finalization));
                while marshal.get_block(Height::new(height)).await.is_none() {
                    context.sleep(Duration::from_millis(1)).await;
                }
            }
            second.abort().await;
            drop(marshal);

            // Restart, then install a live floor before resolving from the startup snapshot.
            let third = fixtures::prunable_marshal_fixture(
                context.child("third"),
                "live-floor-resolve",
                fixture.schemes[0].clone(),
                None,
                None,
                NZUsize!(1),
                false,
            )
            .await;
            assert_eq!(
                third.floor.processed(),
                Some(Processed::Block(Height::new(acknowledged)))
            );
            let marshal = third.mailbox.clone();
            let floor = finalized(live_floor);
            let block = blocks[live_floor as usize].clone();
            assert!(marshal.verified(floor.round(), digested(block)).await);
            marshal.set_floor(floor);
            let live = Some(Processed::Block(Height::new(live_floor - 1)));
            while marshal.get_processed().await != live {
                context.sleep(Duration::from_millis(1)).await;
            }

            // The snapshot's successor is gone, so only the live anchor can answer. A queued prune
            // at the live position leaves marshal running.
            let selected = finalized(selected_height);
            let lookup = resolve(&marshal, third.floor, &selected);
            let resolved = if queued_prune {
                assert!(third.floor.cutoff().covers(selected.round()));
                let successor = Height::new(acknowledged + 1);
                assert!(marshal.get_block(successor).await.is_none());
                let resolved = with_queued_prune(&third, Height::new(live_floor - 1), lookup).await;
                assert_eq!(marshal.get_processed().await, live);
                resolved
            } else {
                lookup.await
            }
            .expect("marshal must confirm the floor");
            assert_eq!(
                Anchor::from_block(&resolved),
                Anchor::from_block(&digested(blocks[expected_height as usize].clone())),
            );
            third.abort().await;
        });
    }

    #[test]
    fn startup_uses_floor_anchor_when_processed_predecessor_is_missing() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncer-floor-install", 1);
            let floor = TestBlock::new(2, 2);
            let finalization = fixtures::finalization(&fixture, 2, Sha256::fill(2));
            let MarshalFixture {
                mailbox: marshal,
                guards: _guards,
                ..
            } = fixtures::marshal_fixture_with_floor(
                context.child("marshal"),
                "syncer-floor-install",
                fixture.schemes[0].clone(),
                &floor,
                finalization,
                NZUsize!(1),
            )
            .await;

            while marshal.get_processed().await.map(Processed::height) != Some(Height::new(1)) {
                context.sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(
                marshal.get_processed().await,
                Some(Processed::Absent(Height::new(1)))
            );
            assert!(marshal.get_block(Height::new(1)).await.is_none());
            assert!(marshal.get_block(Height::new(2)).await.is_some());

            let plan = SyncPlan::<_, TestScheme, TestVariant>::init(
                context.child("plan"),
                "syncer-floor-install",
                (),
            )
            .await;
            let startup = open::<deterministic::Context, WedgeApp, TestVariant, _>(
                context.child("databases"),
                &marshal,
                2,
                plan.completed(),
            )
            .await
            .expect("marshal should answer with the floor anchor");

            assert_eq!(startup.anchor.height, Height::new(2));
            assert_eq!(startup.databases.committed_targets().await, 2);
        });
    }

    /// Starts Stateful in the mode selected by the persisted plan.
    fn start_syncing(
        context: &deterministic::Context,
        marshal: &MarshalFixture,
        plan: SyncPlan<deterministic::Context, TestScheme, TestVariant>,
    ) -> (
        Handle<()>,
        crate::stateful::Mailbox<deterministic::Context, WedgeApp>,
        crate::stateful::db::Subscriber<u64>,
    ) {
        let publication_context = context.child("publication");
        let (snapshot_publisher, snapshot_subscriber) = Publisher::new(&publication_context);
        let (stateful, mailbox) = Stateful::new(
            context.child("stateful"),
            StatefulConfig {
                application: WedgeApp,
                db_config: 0,
                provider: (),
                marshal: (marshal.mailbox.clone(), marshal.floor),
                mailbox_size: NZUsize!(1),
                plan,
                resolvers: (),
                snapshot_publisher,
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                prune_config: None,
                strategy: Sequential,
            },
        );
        (stateful.start(), mailbox, snapshot_subscriber)
    }

    #[test]
    fn interrupted_recovery_read_leaves_startup_unfinished() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Keep genesis unacknowledged so recovery needs a lookup by height.
            let prefix = "interrupted-recovery";
            let fixture = scheme_mocks::fixture(&mut context, prefix.as_bytes(), 1);
            let reads = Gates::default();
            let marshal = fixtures::marshal_fixture_with_reporter(
                DelayedReadContext {
                    inner: context.child("marshal"),
                    pending: reads.clone(),
                },
                prefix,
                fixture.schemes[0].clone(),
                NZUsize!(1),
                fixtures::FixtureReporter::new(false),
            )
            .await;
            assert!(marshal.mailbox.get_anchor().await.is_none());
            let plan =
                SyncPlan::<_, TestScheme, TestVariant>::init(context.child("plan"), prefix, ())
                    .await;

            // Interrupt the block read while both actors are running.
            let read = reads.arm();
            let (actor, _mailbox, _subscriber) = start_syncing(&context, &marshal, plan);
            read.blocked.await.unwrap();
            drop(read.release);
            actor.await.expect("recovery should stop quietly");

            // The publisher clears its last snapshot on drop, so check the count.
            assert!(has_metric_value(&context.encode(), "publications_total", 0));
            let plan =
                SyncPlan::<_, TestScheme, TestVariant>::init(context.child("plan"), prefix, ())
                    .await;
            assert!(plan.completed().is_none());
            marshal.abort().await;
        });
    }

    #[test]
    #[should_panic(expected = "marshal must return completed state sync block")]
    fn recovery_requires_the_recorded_completion_block() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // A marshal with only genesis cannot back a completion record at height one.
            let prefix = "missing-completion-block";
            let fixture = scheme_mocks::fixture(&mut context, prefix.as_bytes(), 1);
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                prefix,
                fixture.schemes[0].clone(),
                None,
                NZUsize!(1),
                true,
            )
            .await;

            // A confirmed miss would leave the databases without a recovery target.
            let _ = open::<deterministic::Context, WedgeApp, TestVariant, _>(
                context.child("databases"),
                &marshal.mailbox,
                1,
                Some(Height::new(1)),
            )
            .await;
        });
    }

    /// A floor whose flush is interrupted must leave the plan available for retry.
    #[test]
    fn interrupted_floor_keeps_state_sync_in_progress() {
        let prefix = "interrupted-floor";
        let runner = deterministic::Runner::timed(Duration::from_secs(10));
        let ((selected, stopped), checkpoint) =
            runner.start_and_recover(|mut context| async move {
                // Start both actors from a persisted floor with no local block.
                let fixture = scheme_mocks::fixture(&mut context, prefix.as_bytes(), 1);
                let block = TestBlock::child(&TestBlock::child(&TestBlock::new(0, 0), 1), 2);
                let selected = fixtures::finalization(&fixture, 2, block.digest());
                let plan =
                    SyncPlan::<_, TestScheme, TestVariant>::init(context.child("plan"), prefix, ())
                        .await
                        .set_floor(selected.clone())
                        .await;
                let writes = PendingSyncs::default();
                let storage = DelayedSyncContext {
                    inner: context.child("marshal"),
                    pending: writes.clone(),
                };
                let marshal = fixtures::pending_floor_fixture(
                    context.child("actor"),
                    storage,
                    prefix,
                    fixture.schemes[0].clone(),
                    plan.floor().cloned().unwrap(),
                )
                .await;
                assert_eq!(marshal.mailbox.get_processed().await, None);
                let (mut actor, _mailbox, _subscriber) = start_syncing(&context, &marshal, plan);

                // At quiescence the syncer is waiting for the block. Supply it and
                // close just the four index and value completions of the floor flush.
                context.sleep(Duration::from_millis(100)).await;
                let completed = writes.completions();
                let mut supplied = Box::pin(
                    marshal
                        .mailbox
                        .verified(selected.proposal.round, digested(block)),
                );
                assert!(futures::poll!(&mut supplied).is_pending());
                while writes.starts() < 4 {
                    reschedule().await;
                }
                assert_eq!(writes.lock().len(), 4);
                writes.lock().clear();
                assert!(!supplied.await);
                assert_eq!(writes.completions(), completed);

                // Allow enough virtual time for an incorrectly started sync to finish.
                let stopped = commonware_macros::select! {
                    result = &mut actor => result.is_ok(),
                    _ = context.sleep(Duration::from_secs(2)) => false,
                };
                (selected, stopped)
            });

        // Recovery must still request the missing block from peers.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let plan =
                SyncPlan::<_, TestScheme, TestVariant>::init(context.child("plan"), prefix, ())
                    .await;
            assert_eq!(plan.floor(), Some(&selected));
            assert!(stopped, "Stateful must stop with its floor unresolved");
        });
    }

    /// A floor selected before a stop resumes state sync on a restart without a request, even
    /// when marshal installed it before Stateful started.
    #[test]
    fn restart_resumes_floor_installed_before_stateful() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let prefix = "syncer-selected-floor";
            let fixture = scheme_mocks::fixture(&mut context, prefix.as_bytes(), 1);
            let block = TestBlock::new(2, 2);
            let selected = fixtures::finalization(&fixture, 2, block.digest());

            // Select the floor, let marshal durably install it, and stop before Stateful starts.
            let plan =
                SyncPlan::<_, TestScheme, TestVariant>::init(context.child("plan"), prefix, ())
                    .await
                    .set_floor(selected)
                    .await;
            let marshal = fixtures::prunable_marshal_fixture(
                context.child("marshal"),
                prefix,
                fixture.schemes[0].clone(),
                Some(&block),
                plan.floor().cloned(),
                NZUsize!(1),
                false,
            )
            .await;
            while marshal.mailbox.get_processed().await != Some(Processed::Absent(Height::new(1))) {
                reschedule().await;
            }
            marshal.abort().await;
            drop(plan);

            // Restart without a request. The empty database matches only the genesis target, so
            // recovering from marshal's installed floor would fail startup.
            let plan =
                SyncPlan::<_, TestScheme, TestVariant>::init(context.child("plan"), prefix, ())
                    .await;
            let marshal = fixtures::prunable_marshal_fixture(
                context.child("marshal"),
                prefix,
                fixture.schemes[0].clone(),
                None,
                plan.floor().cloned(),
                NZUsize!(1),
                false,
            )
            .await;
            let (actor, mailbox, snapshot_subscriber) = start_syncing(&context, &marshal, plan);

            // State sync resumes and converges at the installed floor. The handoff publishes its
            // snapshot and records completion before it answers database subscribers.
            mailbox.subscribe_databases().await;
            assert_eq!(snapshot_subscriber.latest(), Some(block.height().get()));
            actor.abort();
            let _ = actor.await;
            let plan =
                SyncPlan::<_, TestScheme, TestVariant>::init(context.child("plan"), prefix, ())
                    .await;
            assert_eq!(plan.completed(), Some(block.height()));
            marshal.abort().await;
        });
    }

    #[test]
    fn resolve_uses_anchor_when_processed_predecessor_is_missing() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncer-floor-resolve", 1);
            let selected = TestBlock::new(1, 1);
            let selected_finalization = fixtures::finalization(&fixture, 1, Sha256::fill(1));
            let floor_block = TestBlock::new(3, 3);
            let floor_finalization = fixtures::finalization(&fixture, 3, Sha256::fill(3));
            let MarshalFixture {
                mailbox: marshal,
                floor,
                guards: _guards,
            } = fixtures::marshal_fixture_with_floor(
                context.child("marshal"),
                "syncer-floor-resolve",
                fixture.schemes[0].clone(),
                &floor_block,
                floor_finalization,
                NZUsize!(1),
            )
            .await;

            while marshal.get_processed().await.map(Processed::height) != Some(Height::new(2)) {
                context.sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(
                marshal.get_processed().await,
                Some(Processed::Absent(Height::new(2)))
            );
            assert!(marshal.get_block(Height::new(2)).await.is_none());
            assert!(marshal.get_block(Height::new(3)).await.is_some());

            let resolver = context.child("resolve").spawn({
                let marshal = marshal.clone();
                move |_| async move { resolve(&marshal, floor, &selected_finalization).await }
            });
            context.sleep(Duration::from_millis(1)).await;
            assert!(
                marshal
                    .verified(Round::new(Epoch::zero(), View::new(1)), digested(selected))
                    .await
            );

            let resolved = resolver
                .await
                .expect("floor resolution failed")
                .expect("marshal must confirm the floor");
            assert_eq!(
                Anchor::from_block(&resolved),
                Anchor::from_block(&digested(floor_block.clone()))
            );
        });
    }

    #[test]
    fn resolve_skips_selected_block_pruned_by_newer_floor() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncer-pruned-floor", 1);
            let selected_finalization = fixtures::finalization(&fixture, 1, Sha256::fill(1));
            let first = fixtures::prunable_marshal_fixture(
                context.child("marshal"),
                "syncer-pruned-floor",
                fixture.schemes[0].clone(),
                None,
                None,
                NZUsize!(1),
                true,
            )
            .await;
            let mut marshal = first.mailbox.clone();

            for height in 1..=9 {
                let block = TestBlock::new(height, height as u8);
                let finalization =
                    fixtures::finalization(&fixture, height, Sha256::fill(height as u8));
                let height = block.height();
                assert!(
                    marshal
                        .verified(finalization.proposal.round, digested(block))
                        .await
                );
                let _ = marshal.report(Activity::Finalization(finalization));
                for _ in 0..100 {
                    if marshal.get_processed().await.map(Processed::height) == Some(height) {
                        break;
                    }
                    context.sleep(Duration::from_millis(1)).await;
                }
                assert_eq!(
                    marshal.get_processed().await,
                    Some(Processed::Block(height))
                );
            }

            let newer_floor = TestBlock::new(10, 10);
            let expected = Anchor::from_block(&digested(newer_floor.clone()));
            let newer_finalization = fixtures::finalization(&fixture, 10, Sha256::fill(10));
            assert!(
                marshal
                    .verified(newer_finalization.proposal.round, digested(newer_floor))
                    .await
            );
            marshal.set_floor(newer_finalization);
            for _ in 0..100 {
                if marshal.get_block(Height::new(1)).await.is_none() {
                    break;
                }
                context.sleep(Duration::from_millis(1)).await;
            }
            assert!(marshal.get_block(Height::new(1)).await.is_none());
            for _ in 0..100 {
                if marshal.get_processed().await.map(Processed::height) == Some(Height::new(10)) {
                    break;
                }
                context.sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(
                marshal.get_processed().await,
                Some(Processed::Block(Height::new(10)))
            );

            first.abort().await;
            drop(marshal);
            context.sleep(Duration::from_millis(1)).await;

            let MarshalFixture {
                mailbox: marshal,
                floor,
                guards: _guards,
            } = fixtures::prunable_marshal_fixture(
                context.child("marshal_restart"),
                "syncer-pruned-floor",
                fixture.schemes[0].clone(),
                None,
                Some(selected_finalization.clone()),
                NZUsize!(1),
                true,
            )
            .await;
            assert_eq!(floor.processed(), Some(Processed::Block(Height::new(10))));
            assert!(floor.cutoff() > Cutoff::Round(selected_finalization.proposal.round));
            assert!(
                marshal
                    .get_block(&selected_finalization.proposal.payload)
                    .await
                    .is_none(),
                "stale selected block must remain unavailable after restart",
            );

            let resolved = commonware_macros::select! {
                resolved = resolve(&marshal, floor, &selected_finalization) => resolved.expect("marshal must confirm the floor"),
                _ = context.sleep(Duration::from_millis(100)) => {
                    panic!("a superseded floor must not wait for its pruned block");
                },
            };
            assert_eq!(Anchor::from_block(&resolved), expected);
        });
    }

    #[test]
    fn resolve_recovers_round_after_boundary_prune() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncer-boundary-floor", 1);
            let selected_block = TestBlock::new(1, 1);
            let selected_finalization = fixtures::finalization(&fixture, 1, Sha256::fill(1));
            let first = fixtures::prunable_marshal_fixture(
                context.child("marshal_first"),
                "syncer-boundary-floor",
                fixture.schemes[0].clone(),
                None,
                None,
                NZUsize!(1),
                true,
            )
            .await;
            let mut marshal = first.mailbox.clone();
            for height in 1..=5 {
                let block = if height == 1 {
                    selected_block.clone()
                } else {
                    TestBlock::new(height, height as u8)
                };
                let finalization = if height == 1 {
                    selected_finalization.clone()
                } else {
                    fixtures::finalization(&fixture, height, Sha256::fill(height as u8))
                };
                let height = block.height();
                assert!(
                    marshal
                        .verified(finalization.proposal.round, digested(block))
                        .await
                );
                let _ = marshal.report(Activity::Finalization(finalization));
                while marshal.get_processed().await.map(Processed::height) != Some(height) {
                    context.sleep(Duration::from_millis(1)).await;
                }
            }
            first.abort().await;
            drop(marshal);
            context.sleep(Duration::from_millis(1)).await;

            let newer_block = TestBlock::new(8, 8);
            let newer_finalization = fixtures::finalization(&fixture, 8, Sha256::fill(8));
            let second = fixtures::prunable_marshal_fixture(
                context.child("marshal_second"),
                "syncer-boundary-floor",
                fixture.schemes[0].clone(),
                Some(&newer_block),
                Some(newer_finalization.clone()),
                NZUsize!(1),
                false,
            )
            .await;
            let marshal = second.mailbox.clone();
            while marshal.get_processed().await.map(Processed::height) != Some(Height::new(7)) {
                context.sleep(Duration::from_millis(1)).await;
            }
            assert!(
                marshal
                    .get_block(&selected_finalization.proposal.payload)
                    .await
                    .is_none(),
                "stale selected block must be unavailable before restart",
            );
            assert!(marshal.get_block(Height::new(8)).await.is_some());
            second.abort().await;
            drop(marshal);
            context.sleep(Duration::from_millis(1)).await;

            let MarshalFixture {
                mailbox: marshal,
                floor,
                guards: _guards,
            } = fixtures::prunable_marshal_fixture(
                context.child("marshal_third"),
                "syncer-boundary-floor",
                fixture.schemes[0].clone(),
                None,
                Some(selected_finalization.clone()),
                NZUsize!(1),
                true,
            )
            .await;
            assert_eq!(floor.processed(), Some(Processed::Absent(Height::new(7))));
            assert_eq!(
                floor.cutoff(),
                Cutoff::Round(newer_finalization.proposal.round)
            );
            assert!(
                marshal
                    .get_block(&selected_finalization.proposal.payload)
                    .await
                    .is_none(),
                "stale selected block must remain unavailable after restart",
            );

            let resolved = commonware_macros::select! {
                resolved = resolve(&marshal, floor, &selected_finalization) => resolved.expect("marshal must confirm the floor"),
                _ = context.sleep(Duration::from_millis(100)) => {
                    panic!("a superseded floor must not wait for its pruned block");
                },
            };
            assert_eq!(
                Anchor::from_block(&resolved),
                Anchor::from_block(&digested(newer_block.clone()))
            );
        });
    }

    /// A tip update stranded in the ring buffer by sync completion must resolve through the
    /// caller's retry with the completed artifact, not wedge its observation forever.
    #[test]
    fn stranded_tip_update_resolves_to_artifact() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let fixture = scheme_mocks::fixture(&mut context, b"syncer-wedge", 1);
            let block = TestBlock::new(0, 0);
            let finalization = fixtures::finalization(&fixture, 0, Sha256::fill(0));
            let MarshalFixture {
                mailbox: marshal,
                floor,
                guards: _guards,
            } = fixtures::marshal_fixture(
                context.child("marshal"),
                "syncer-wedge",
                fixture.schemes[0].clone(),
                Some((&block, finalization.clone())),
                NZUsize!(1),
                true,
            )
            .await;

            let (sender, receiver) = oneshot::channel();
            let (syncer, mailbox) = Syncer::<_, WedgeApp, (), TestVariant>::new(Config {
                context: context.child("syncer"),
                db_config: 0,
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                resolvers: (),
                finalization,
                marshal: (marshal, floor),
                completion: sender,
            });
            let actor = syncer.start(context.child("databases"));

            // The update is forwarded into the ring buffer and its observation parks before
            // the sync task completes (the task's clock only advances at quiescence). The
            // stranded observation must resolve through a retry that returns the artifact.
            let update = context
                .child("update")
                .spawn(move |_| async move { mailbox.retarget(anchor(1, 1), 1).await });
            let result = update.await.expect("update task failed");
            assert_eq!(
                result,
                Some(UpdateOutcome::SyncCompleted),
                "stranded update must report the completed sync",
            );

            let artifact = receiver.await.expect("artifact must publish");
            assert_eq!(artifact.anchor.height, Height::zero());
            actor.await.expect("syncer actor failed");

            // The handed-off database can still start work under its original context.
            artifact
                .databases
                .context
                .child("worker")
                .spawn(|_| async {})
                .await
                .expect("the database must outlive the syncer");
        });
    }
}
