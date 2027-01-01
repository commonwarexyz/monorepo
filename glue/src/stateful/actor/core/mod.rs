//! The [`Stateful`] actor and its two modes.
//!
//! - [`Syncing`] serves requests while state sync runs and hands the converged state to
//!   [`Processing`].
//! - [`Processing`] serves proposals, verifications, and finalizations against the live databases.

use crate::stateful::{
    Application,
    actor::{
        SyncTargets,
        core::{mailbox::Message, processing::Processing, syncing::Syncing},
        metrics::Metrics as StatefulMetrics,
        processor::{Processor, Pruning},
        syncer::{self, Artifact, SyncPlan},
    },
    db::{DatabaseSet, Publisher, SnapshotsOf, StateSyncSet, SyncEngineConfig},
};
use commonware_actor::mailbox::{self as actor_mailbox};
use commonware_consensus::simplex::{
    marshal::{
        ancestry::BlockProvider,
        core::{Floor, Mailbox as MarshalMailbox, Variant},
    },
    types::Finalization,
};
use commonware_cryptography::certificate::Roster;
use commonware_macros::{boxed, select};
use commonware_parallel::Strategy;
use commonware_runtime::{
    ContextCell, Error as RuntimeError, Handle, Spawner, spawn_cell, telemetry::metrics::GaugeExt,
};
use commonware_storage::Context;
use commonware_utils::{Array, channel::oneshot};
use futures::join;
use rand_core::Rng;
use std::{future::Future, num::NonZeroUsize};

mod mailbox;
pub use mailbox::Mailbox;
pub(super) use mailbox::Proposal;

mod processing;
mod syncing;
mod verifications;

/// Awaits `operation` unless `context` stops first, in which case it returns [`None`] and drops
/// the operation.
async fn until_stopped<T>(context: &impl Spawner, operation: impl Future<Output = T>) -> Option<T> {
    select! {
        _ = context.stopped() => None,
        output = operation => Some(output),
    }
}

/// Periodic pruning configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PruneConfig {
    /// Finalized blocks between database and marshal pruning attempts.
    ///
    /// Stateful selects a random phase within the interval when it starts. This controls only how
    /// often pruning runs, not how much history is retained.
    pub maintenance_interval: NonZeroUsize,

    /// Finalized blocks to retain in marshal beyond its acknowledgement window plus one.
    ///
    /// This should generally be set to a large enough number of blocks to facilitate downtime
    /// on a validator that has completed state sync. If marshal retains too few blocks, a rebooted
    /// node may fail to recover due to peers being unable to serve the blocks it needs to catch up.
    pub retained_marshal_blocks: usize,

    /// Extra blocks of QMDB history to keep for joining peers.
    ///
    /// Start with the last `max_pending_acks + 1` finalized blocks and include this many
    /// older blocks. QMDB prunes to the sync target of the oldest block in that window.
    ///
    /// ```text
    /// max_pending_acks = 2        finalized heights
    /// retained_qmdb_blocks = 0          [98 99 100] -> prune to block 98's target
    /// retained_qmdb_blocks = 2    [96 97 98 99 100] -> prune to block 96's target
    /// ```
    ///
    /// Increase this if peers are still fetching operations when this node prunes them.
    /// Keep [`Self::retained_marshal_blocks`] at least as large.
    pub retained_qmdb_blocks: usize,
}

impl PruneConfig {
    /// Checks that marshal retains at least as many blocks as QMDB.
    ///
    /// # Panics
    ///
    /// Panics if `retained_marshal_blocks` is less than `retained_qmdb_blocks`.
    pub const fn assert_valid(self) {
        assert!(
            self.retained_marshal_blocks >= self.retained_qmdb_blocks,
            "marshal must retain at least as many blocks as QMDB",
        );
    }
}

/// Configuration for constructing a [`Stateful`] application.
///
/// `N` is the peer type of the marshal mailbox in [`Config::marshal`]. It defaults to the
/// participant name of a roster and is stated as on that [mailbox](MarshalMailbox).
pub struct Config<E, A, V, R, T, N = <<A as Application<E>>::Verifier as Roster>::Name>
where
    E: Context,
    A: Application<E>,
    V: Variant,
    N: Array,
{
    /// The inner application that drives state transitions.
    pub application: A,

    /// Configuration used to construct the database set.
    pub db_config: <A::Databases as DatabaseSet<E>>::Config,

    /// Provider cloned into each proposal.
    pub provider: A::Provider,

    /// Marshal mailbox and the durable floor returned with it during initialization.
    pub marshal: (MarshalMailbox<A::Verifier, V, N>, Floor),

    /// Capacity of the actor's mailbox.
    pub mailbox_size: NonZeroUsize,

    /// Startup plan from [`SyncPlan::init`] (and [`SyncPlan::set_floor`] when a floor is
    /// selected).
    ///
    /// Marshal must start from [`SyncPlan::marshal_start`] of the same plan.
    pub plan: SyncPlan<E, A::Verifier, V>,

    /// Resolvers that fetch state sync data from peers.
    pub resolvers: R,

    /// Publishes the latest snapshots for serving peers.
    ///
    /// Create it with [`Publisher::new`] and hand the returned
    /// [`Subscriber`](crate::stateful::db::Subscriber), or for a set of several databases each of
    /// its [members](crate::stateful::db::Subscriber::members), to the
    /// [`p2p::Actor`](crate::stateful::db::p2p::Actor) that serves that database.
    pub snapshot_publisher: Publisher<SnapshotsOf<A::Databases, E>>,

    /// Sync engine tuning knobs.
    pub sync_config: SyncEngineConfig,

    /// Periodic database and marshal pruning configuration (no pruning when `None`).
    ///
    /// When set, [`Stateful`] retains the last `max_pending_acks + 1` finalized blocks (marshal's
    /// pending acknowledgement window plus one) and the configured retained block windows beyond
    /// them. Marshal must retain at least as many blocks as QMDB (see
    /// [`PruneConfig::assert_valid`]).
    pub prune_config: Option<PruneConfig>,

    /// Strategy for computing the digests of blocks built by the application.
    pub strategy: T,
}

/// Actor that maintains speculative and finalized state for an [`Application`].
///
/// Consensus and marshal reach it through its [`Mailbox`]. See the [module docs](crate::stateful)
/// for the protocol.
///
/// `N` is the peer type of the marshal mailbox it holds (see [`Config`]).
pub struct Stateful<E, A, V, R, T, N = <<A as Application<E>>::Verifier as Roster>::Name>
where
    E: Context,
    A: Application<E>,
    V: Variant,
    N: Array,
{
    /// Runtime context.
    context: ContextCell<E>,
    /// The receiver for messages.
    mailbox: actor_mailbox::Receiver<Message<E, A>>,
    /// The inner application that drives state transitions.
    application: A,
    /// Provider cloned into each proposal.
    provider: A::Provider,
    /// Marshal mailbox and the durable floor returned during initialization.
    marshal: (MarshalMailbox<A::Verifier, V, N>, Floor),
    /// Configuration used to initialize the database set at startup.
    db_config: <A::Databases as DatabaseSet<E>>::Config,
    /// Startup plan carrying the metadata handle and floor decision.
    plan: SyncPlan<E, A::Verifier, V>,
    /// Resolvers for state sync fetches.
    resolvers: R,
    /// Publishes the latest snapshots.
    snapshot_publisher: Publisher<SnapshotsOf<A::Databases, E>>,
    /// Sync engine settings.
    sync_config: SyncEngineConfig,
    /// Pruning schedule from [`Config::prune_config`], with a random phase.
    pruning: Option<Pruning<SyncTargets<A, E>>>,
    /// Strategy for computing the digests of blocks built by the application.
    strategy: T,
}

impl<E, A, V, R, T, N> Stateful<E, A, V, R, T, N>
where
    E: Rng + Spawner + Context,
    A: Application<E>,
    A::Databases: StateSyncSet<E, R>,
    V: Variant<ApplicationBlock = A::Block>,
    R: Send + 'static,
    MarshalMailbox<A::Verifier, V, N>: BlockProvider<Block = A::Block>,
    T: Strategy,
    N: Array,
{
    /// Creates a [`Stateful`] actor and its [`Mailbox`].
    ///
    /// The actor handles no messages until [`Stateful::start`] is called.
    ///
    /// # Panics
    ///
    /// Panics if [`Config::prune_config`] fails [`PruneConfig::assert_valid`].
    pub fn new(mut context: E, config: Config<E, A, V, R, T, N>) -> (Self, Mailbox<E, A>) {
        let pruning = config.prune_config.map(|prune_config| {
            Pruning::random(
                prune_config,
                config.marshal.0.max_pending_acks(),
                &mut context,
            )
        });

        let (sender, mailbox) = actor_mailbox::new(context.child("mailbox"), config.mailbox_size);
        (
            Self {
                context: ContextCell::new(context),
                mailbox,
                application: config.application,
                provider: config.provider,
                marshal: config.marshal,
                db_config: config.db_config,
                plan: config.plan,
                resolvers: config.resolvers,
                snapshot_publisher: config.snapshot_publisher,
                sync_config: config.sync_config,
                pruning,
                strategy: config.strategy,
            },
            Mailbox::new(sender),
        )
    }

    /// Spawns the actor and returns its handle.
    ///
    /// With a persisted floor, the actor declines proposals and defers verifications until state
    /// sync completes. Otherwise it recovers from marshal before handling messages. See
    /// [Startup](crate::stateful#startup).
    ///
    /// Before reopening the databases, finish outstanding reads and release all snapshots and read
    /// guards, including any held by proposal tasks that outlive the actor.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(self) {
        if let Some(finalization) = self.plan.floor().cloned() {
            self.sync(finalization).await;
        } else {
            self.recover().await;
        }
    }

    /// Runs state sync toward `finalization`, then processing.
    #[boxed]
    async fn sync(self, finalization: Finalization<A::Verifier, V::Commitment>) {
        let (marshal, floor) = self.marshal;
        let metrics = StatefulMetrics::new(self.context.as_present());
        let (sender, receiver) = oneshot::channel();

        // The databases can keep running workers after the syncer exits.
        //
        // Stateful
        // |-- syncer       ends at handoff
        // `-- databases    live through processing
        let databases = self.context.child("databases");
        let (syncer, syncer_mailbox) = syncer::Syncer::new(syncer::Config {
            context: self.context.child("syncer"),
            db_config: self.db_config,
            sync_config: self.sync_config,
            resolvers: self.resolvers,
            finalization,
            marshal: (marshal.clone(), floor),
            completion: sender,
        });
        let syncing = Syncing {
            context: self.context,
            mailbox: self.mailbox,
            application: self.application,
            provider: self.provider,
            marshal,
            plan: self.plan,
            syncer: syncer_mailbox,
            deferred_verifications: Vec::new(),
            database_subscribers: Vec::new(),
            snapshot_publisher: self.snapshot_publisher,
            completion: receiver,
            pending_finalizations: Default::default(),
            pruning: self.pruning,
            metrics,
            strategy: self.strategy,
        };

        // Floor resolution or database sync can stop without producing an artifact.
        // Only the task handle distinguishes that exit from a caught panic.
        let (result, _) = join!(syncer.start(databases), syncing.run());
        assert!(
            !matches!(result, Err(RuntimeError::Exited)),
            "state sync task must exit without panicking"
        );
    }

    /// Opens the database set from marshal, records completion, then runs processing.
    #[boxed]
    async fn recover(self) {
        let (marshal, _) = self.marshal;
        let Some(Artifact { databases, anchor }) = until_stopped(
            self.context.as_present(),
            syncer::open::<E, A, V, N>(
                self.context.child("databases"),
                &marshal,
                self.db_config,
                self.plan.completed(),
            ),
        )
        .await
        .flatten() else {
            return;
        };
        let Some(Ok(_)) = until_stopped(
            self.context.as_present(),
            self.plan.set_completed(anchor.height),
        )
        .await
        else {
            return;
        };

        let metrics = StatefulMetrics::new(self.context.as_present());
        let _ = metrics.sync_done.try_set(1);
        let mut processor = Processor::new(
            self.application,
            databases,
            anchor,
            metrics,
            self.pruning,
            self.snapshot_publisher,
        );

        // The recovered state alone must publish before the loop starts, so
        // serving begins before the next finalization.
        let Some(Ok(())) =
            until_stopped(self.context.as_present(), processor.publish_snapshot()).await
        else {
            return;
        };
        Processing {
            context: self.context,
            mailbox: self.mailbox,
            provider: self.provider,
            strategy: self.strategy,
            marshal,
            processor,
            deferred_verifications: Vec::new(),
        }
        .run()
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, Mailbox, Stateful};
    use crate::stateful::{
        actor::syncer::SyncPlan,
        db::{Closed, Publisher, StateSyncDb, SyncEngineConfig},
        tests::{
            fixtures,
            mocks::{DbCall, TestApp, TestBlock, TestDb, TestScheme, TestVariant, digested},
        },
    };
    use commonware_consensus::{
        Application as _, CertifiableBlock as _, Handoff, Reporter as _,
        simplex::{
            marshal::{Update, ancestry},
            mocks::scheme as scheme_mocks,
        },
    };
    use commonware_cryptography::{Digestible as _, sha256::Digest as Sha256Digest};
    use commonware_macros::select;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Clock, Error as RuntimeError, Handle, Metrics as _, Runner as _, Supervisor as _,
        deterministic, reschedule, telemetry::metrics::has_metric_value,
    };
    use commonware_utils::{
        Acknowledgement as _, NZU64, NZUsize,
        acknowledgement::Exact,
        channel::{mpsc, ring},
    };
    use futures::poll;
    use std::{sync::Arc, time::Duration};

    impl<S: Send> StateSyncDb<deterministic::Context, S> for TestDb {
        type SyncError = RuntimeError;

        async fn sync_db(
            _context: deterministic::Context,
            _config: Self::Config,
            _source: S,
            _target: Self::SyncTarget,
            _tip_updates: ring::Receiver<Self::SyncTarget>,
            _finish: Option<mpsc::Receiver<()>>,
            _reached_target: Option<ring::Sender<Self::SyncTarget>>,
            _sync_config: SyncEngineConfig,
        ) -> Result<Self, Self::SyncError> {
            Self::check(DbCall::Sync)?;
            Ok(Self::default())
        }
    }

    /// Starts a [`Stateful`] around `application` and returns its mailbox, the actor handle,
    /// and the guards that keep its marshal alive.
    async fn stateful_with(
        context: &deterministic::Context,
        application: TestApp,
    ) -> (
        Mailbox<deterministic::Context, TestApp>,
        Handle<()>,
        Box<dyn std::any::Any>,
    ) {
        let mut signing_context = context.child("signing");
        let fixture = scheme_mocks::fixture(&mut signing_context, b"handoff", 1);
        let marshal = fixtures::marshal_fixture(
            context.child("marshal"),
            "stateful-handoff",
            fixture.schemes[0].clone(),
            None,
            NZUsize!(8),
            true,
        )
        .await;
        let plan = SyncPlan::init(context.child("plan"), "stateful-handoff-stateful", ())
            .await
            .unwrap();
        let publication_context = context.child("publication");
        let (stateful, mailbox) = Stateful::new(
            context.child("stateful"),
            Config {
                application,
                db_config: (),
                provider: (),
                marshal: (marshal.mailbox.clone(), marshal.floor),
                mailbox_size: NZUsize!(8),
                plan,
                resolvers: (),
                snapshot_publisher: Publisher::new(&publication_context).0,
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                prune_config: None,
                strategy: Sequential,
            },
        );
        (mailbox, stateful.start(), marshal.guards)
    }

    /// An application that answers [`Handoff::Wait`] declines, even when it would build an
    /// ordinary proposal.
    #[test]
    fn mailbox_prepare_declines_on_wait() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let genesis = TestBlock::new(0, 0);
            let child = TestBlock::child(&genesis, 1);
            let (mut mailbox, handle, _guards) =
                stateful_with(&context, TestApp::default().with_proposal(child.clone())).await;
            assert_eq!(
                mailbox
                    .prepare(
                        (context.child("wait"), child.context()),
                        ancestry::from_iter([digested(genesis)]),
                        (),
                    )
                    .await
                    .map(|_| ()),
                Handoff::Wait,
                "a Wait decision declines"
            );
            handle.abort();
            let _ = handle.await;
        });
    }

    /// A built block comes back under the application's decision.
    #[test]
    fn mailbox_prepare_attaches_decision() {
        for decision in [Handoff::Vote(()), Handoff::Stage(())] {
            deterministic::Runner::timed(Duration::from_secs(5)).start(move |context| async move {
                let genesis = TestBlock::new(0, 0);
                let child = TestBlock::child(&genesis, 1);
                let application = TestApp::with_handoff(decision).with_proposal(child.clone());
                let (mut mailbox, handle, _guards) = stateful_with(&context, application).await;
                let prepared = mailbox
                    .prepare(
                        (context.child("build"), child.context()),
                        ancestry::from_iter([digested(genesis)]),
                        (),
                    )
                    .await;
                assert_eq!(
                    prepared.map(|block| (block.inner().clone(), block.digest())),
                    decision.map(|()| (child.clone(), child.digest())),
                    "a built block must carry the {decision:?} decision"
                );
                handle.abort();
                let _ = handle.await;
            });
        }
    }

    #[rstest::rstest]
    #[case::ready(None)]
    #[case::closed(Some(RuntimeError::Closed))]
    #[case::aborted(Some(RuntimeError::Aborted))]
    #[should_panic(expected = "injected database open failure")]
    #[case::failed(Some(std::io::Error::other("injected database open failure").into()))]
    fn startup_serves_recovered_state_before_any_block(
        #[case] fault: Option<RuntimeError>,
        #[values(DbCall::Init, DbCall::Sync)] call: DbCall,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let mut signing_context = context.child("signing");
            let fixture = scheme_mocks::fixture(&mut signing_context, b"startup-serve", 1);

            // The same local anchor can seed ordinary recovery or a state sync.
            let genesis = TestBlock::new(0, 0);
            let floor = fixtures::finalization(&fixture, 0, Sha256Digest::from([0; 32]));
            let marshal = fixtures::marshal_fixture(
                context.child("marshal_fixture"),
                "startup-serve",
                fixture.schemes[0].clone(),
                (call == DbCall::Sync).then(|| (&genesis, floor.clone())),
                NZUsize!(1),
                true,
            )
            .await;

            let plan = SyncPlan::init(
                context.child("plan"),
                "startup-serve-stateful".to_string(),
                (),
            )
            .await
            .unwrap();
            let plan = if call == DbCall::Sync {
                plan.set_floor(floor).await.unwrap()
            } else {
                plan
            };
            let publication_context = context.child("publication");
            let (snapshot_publisher, snapshot_subscriber) = Publisher::new(&publication_context);
            let (stateful, mailbox) = Stateful::new(
                context.child("stateful"),
                Config {
                    application: TestApp::default(),
                    db_config: (),
                    provider: (),
                    marshal: (marshal.mailbox, marshal.floor),
                    mailbox_size: NZUsize!(8),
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

            // Subscribe before startup so the caller observes the actor stopping.
            let mut readers = Box::pin(mailbox.subscribe_databases());
            assert!(poll!(&mut readers).is_pending());

            // Neither startup path may publish a snapshot after an interruption.
            if let Some(error) = fault {
                TestDb::fail_next(call, error);
                stateful.start().await.unwrap();
                assert!(matches!(readers.await, Err(Closed)));
                assert!(matches!(mailbox.subscribe_databases().await, Err(Closed)));
                assert!(has_metric_value(&context.encode(), "publications_total", 0));

                // The next start must repeat the same recovery or sync.
                let reopened = SyncPlan::<_, TestScheme, TestVariant>::init(
                    context.child("reopen"),
                    "startup-serve-stateful",
                    (),
                )
                .await
                .unwrap();
                assert!(reopened.completed().is_none());
                assert_eq!(reopened.floor().is_some(), call == DbCall::Sync);
                return;
            }
            let handle = stateful.start();
            readers.await.unwrap();

            // No block is ever reported, so the recovered state alone must
            // publish and begin serving.
            while snapshot_subscriber.latest() != Some((0, None)) {
                reschedule().await;
            }

            handle.abort();
        });
    }

    #[test]
    fn mailbox_rejects_propose_while_floor_resolution_waits() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let mut signing_context = context.child("signing");
            let fixture = scheme_mocks::fixture(&mut signing_context, b"pending-floor", 1);
            let finalization = fixtures::finalization(&fixture, 1, Sha256Digest::from([7; 32]));
            let marshal = fixtures::marshal_fixture(
                context.child("marshal_fixture"),
                "pending-floor",
                fixture.schemes[0].clone(),
                None,
                NZUsize!(1),
                false,
            )
            .await;

            let plan = SyncPlan::init(
                context.child("plan"),
                "pending-floor-stateful".to_string(),
                (),
            )
            .await
            .unwrap();
            let publication_context = context.child("publication");
            let (stateful, mut mailbox) = Stateful::new(
                context.child("stateful"),
                Config {
                    application: TestApp::default(),
                    db_config: (),
                    provider: (),
                    marshal: (marshal.mailbox, marshal.floor),
                    mailbox_size: NZUsize!(8),
                    plan: plan.set_floor(finalization).await.unwrap(),
                    resolvers: (),
                    snapshot_publisher: Publisher::new(&publication_context).0,
                    sync_config: SyncEngineConfig {
                        fetch_batch_size: NZU64!(1),
                        apply_batch_size: NZU64!(1),
                        max_outstanding_requests: NZUsize!(1),
                    },
                    prune_config: None,
                    strategy: Sequential,
                },
            );
            let handle = stateful.start();

            select! {
                result = mailbox.propose(
                    (context.child("proposal"), TestBlock::new(1, 1).context()),
                    ancestry::from_iter([]),
                    (),
                ) => {
                    assert!(result.is_none());
                },
                _ = context.sleep(Duration::from_millis(100)) => {
                    panic!("stateful mailbox stalled while resolving state sync floor");
                },
            }

            handle.abort();
        });
    }

    #[test]
    fn startup_recovery_releases_cancelled_verify_ancestries() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            // Hold startup after database recovery but before processing polls the mailbox.
            let prefix = "startup-recovery-cancelled-verifications";
            let scheme = scheme_mocks::fixture(&mut context, prefix.as_bytes(), 1);
            let genesis = TestBlock::new(0, 0);
            let finalized = TestBlock::child(&genesis, 1);
            let marshal = fixtures::marshal_fixture(
                context.child("marshal"),
                prefix,
                scheme.schemes[0].clone(),
                None,
                NZUsize!(8),
                true,
            )
            .await;

            let (startup_started, startup_release) = TestDb::gate_next_snapshot();
            let plan = SyncPlan::init(context.child("plan"), format!("{prefix}-stateful"), ())
                .await
                .unwrap();
            let publication_context = context.child("publication");
            let (stateful, mut mailbox) = Stateful::new(
                context.child("stateful"),
                Config {
                    application: TestApp::default(),
                    db_config: (),
                    provider: (),
                    marshal: (marshal.mailbox.clone(), marshal.floor),
                    mailbox_size: NZUsize!(1),
                    plan,
                    resolvers: (),
                    snapshot_publisher: Publisher::new(&publication_context).0,
                    sync_config: SyncEngineConfig {
                        fetch_batch_size: NZU64!(1),
                        apply_batch_size: NZU64!(1),
                        max_outstanding_requests: NZUsize!(1),
                    },
                    prune_config: None,
                    strategy: Sequential,
                },
            );
            let actor = stateful.start();
            startup_started
                .await
                .expect("startup must start snapshot capture before processing");

            // Fill the single ready slot and reliable overflow with independently owned ancestries.
            let owners = [
                digested(TestBlock::new(2, 2)),
                digested(TestBlock::new(3, 3)),
                digested(TestBlock::new(4, 4)),
            ];
            let weak_owners = owners
                .iter()
                .map(|owner| Arc::downgrade(&owner.inner_shared()))
                .collect::<Vec<_>>();

            let mut first_mailbox = mailbox.clone();
            let mut first = Box::pin(first_mailbox.verify(
                (context.child("verify_first"), owners[0].context()),
                ancestry::from_iter([owners[0].clone()]),
            ));
            assert!(poll!(&mut first).is_pending());

            let mut second_mailbox = mailbox.clone();
            let mut second = Box::pin(second_mailbox.verify(
                (context.child("verify_second"), owners[1].context()),
                ancestry::from_iter([owners[1].clone()]),
            ));
            assert!(poll!(&mut second).is_pending());

            let mut third_mailbox = mailbox.clone();
            let mut third = Box::pin(third_mailbox.verify(
                (context.child("verify_third"), owners[2].context()),
                ancestry::from_iter([owners[2].clone()]),
            ));
            assert!(poll!(&mut third).is_pending());

            // Queue a finalization behind the verifications, then cancel every caller.
            let (acknowledgement, mut acknowledgement_waiter) = Exact::handle();
            let _ = mailbox.report(Update::Block(digested(finalized), acknowledgement));

            drop(first);
            drop(second);
            drop(third);
            drop(owners);

            // Startup remains blocked while cancellation releases every ancestry block.
            assert!(poll!(&mut acknowledgement_waiter).is_pending());
            for (index, owner) in weak_owners.iter().enumerate() {
                assert!(
                    owner.upgrade().is_none(),
                    "cancelled startup verification {index} retained its ancestry owner",
                );
            }

            // Resuming startup drains the queue and acknowledges the later finalization.
            startup_release
                .send(())
                .expect("startup should remain gated");
            acknowledgement_waiter
                .await
                .expect("finalized block should be acknowledged after startup");

            actor.abort();
            drop(marshal.guards);
        });
    }
}
