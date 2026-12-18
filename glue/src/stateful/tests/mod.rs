//! E2E tests for `stateful`

use self::{
    common::{
        EPOCH_LENGTH, IO_BUFFER_SIZE, PAGE_CACHE_SIZE, PAGE_SIZE, archive_config, stable_leaders,
    },
    mocks::digested,
    multi_db_app::{
        App as MultiApp, Block as MultiBlock, MultiDatabaseSet, MultiDbEngine,
        qmdb_config as multi_qmdb_config,
    },
    single_db_app::{App, Block, SingleDatabaseSet, SingleDbEngine, qmdb_config},
};
use crate::{
    simulate::{
        action::{Action, Crash, Schedule},
        engine::EngineDefinition,
        exit::{ExitCondition, ProcessedHeightAtLeast},
        plan::PlanBuilder,
        property::Property,
    },
    stateful::{
        Application, Config as StatefulConfig, ExecutionError, Finality, Input, Proposed,
        PruneConfig, Stateful as StatefulActor, SyncPlan,
        db::{DatabaseSet, ManagedDb, Merkleized as _, Publisher, SyncEngineConfig},
    },
};
use commonware_actor::Feedback;
use commonware_consensus::{
    Application as _, CertifiableAutomaton as _, Reporter,
    simplex::{
        elector::RoundRobin,
        marshal::{
            self,
            ancestry::{self, Ancestry},
            core::Actor as MarshalActor,
            resolver::handler,
            standard::{Deferred, Standard},
        },
        mocks::scheme as scheme_mocks,
        types::{Activity, Context},
    },
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Digested, Digestible as _, Hasher as _, Sha256, Signer as _, certificate::ConstantProvider,
    ed25519, sha256,
};
use commonware_macros::{select, test_group, test_traced};
use commonware_p2p::simulated::Link;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{DelayedSyncContext, PendingSyncs, drive_pending_syncs, release_pending_syncs},
    reschedule,
};
use commonware_storage::{
    archive::prunable,
    journal::segmented::value_cache::ValueCache,
    mmr,
    qmdb::{
        any::unordered::fixed,
        immutable::fixed as immutable_fixed,
        sync::{Request, Source as QmdbSource, source},
    },
};
use commonware_utils::{
    Acknowledgement as _, Array, NZU64, NZUsize,
    acknowledgement::Exact,
    channel::{mpsc, oneshot},
    non_empty_range, probability,
    sync::Mutex,
    vec::NonEmptyVec,
};
use futures::StreamExt as _;
use properties::{
    BlockAgreementAtHeight, CrashDuringStateSyncRecovery, LateJoinerStateSyncHandoff,
    MarshalPrunedBelow, QmdbPruned,
};
use rstest::rstest;
use std::{
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    future::Future,
    marker::PhantomData,
    ops::Range,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{self, Poll},
    time::Duration,
};

mod common;
pub(crate) mod fixtures;
mod floor;
pub(crate) mod mocks;
mod multi_db_app;
mod properties;
mod serving;
mod single_db_app;

const NUM_VALIDATORS: u32 = 5;
const STATE_SYNC_SEEDS: Range<u64> = 0..5;

// With stable leaders, height 50 can precede the first random crash at 1.5 s.
// Leave time for that tick and bound how far peers advance during a restart.
const CRASH_LINK: Link = Link {
    latency: Duration::from_millis(30),
    jitter: Duration::from_millis(5),
    success_rate: probability!(1.0),
};

fn delay_first<N: Array>(participants: &[N], view: u64) -> Crash<N> {
    Crash::DelayRound {
        participants: vec![participants[0].clone()],
        round: Round::new(Epoch::zero(), View::new(view)),
    }
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn all_validators_finalize_and_commit(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_finalize(SingleDbEngine::new(NUM_VALIDATORS).with_elector(elector.clone()));
    run_finalize(MultiDbEngine::new(NUM_VALIDATORS).with_elector(elector));
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn all_validators_finalize_and_commit_with_storage_faults(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_finalize_with_storage_faults(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_restart_retention(),
    );
    run_finalize_with_storage_faults(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_restart_retention(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn deterministic_across_seeds(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_determinism(SingleDbEngine::new(NUM_VALIDATORS).with_elector(elector.clone()));
    run_determinism(MultiDbEngine::new(NUM_VALIDATORS).with_elector(elector));
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn crash_and_restart_one_validator(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_crash_restart(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_restart_retention(),
    );
    run_crash_restart(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_restart_retention(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn pruning_bounds_finalized_history(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_pruning(SingleDbEngine::new(NUM_VALIDATORS).with_elector(elector.clone()));
    run_pruning(MultiDbEngine::new(NUM_VALIDATORS).with_elector(elector));
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn delayed_start_one_validator(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_delayed_start(SingleDbEngine::new(NUM_VALIDATORS).with_elector(elector.clone()));
    run_delayed_start(MultiDbEngine::new(NUM_VALIDATORS).with_elector(elector));
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn state_sync_hands_off_to_marshal(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_state_sync(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_state_sync(),
    );
    run_state_sync(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_state_sync(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn state_sync_hands_off_to_marshal_with_storage_faults(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_state_sync_with_storage_faults(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_state_sync(),
    );
    run_state_sync_with_storage_faults(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_state_sync(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn state_sync_deterministic(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_state_sync_deterministic(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_state_sync(),
    );
    run_state_sync_deterministic(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_state_sync(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn state_sync_random_crashes(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_state_sync_random_crashes(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_state_sync()
            .with_restart_retention(),
    );
    run_state_sync_random_crashes(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_state_sync()
            .with_restart_retention(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn state_sync_lossy_network(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let link = Link {
        latency: Duration::from_millis(200),
        jitter: Duration::from_millis(150),
        success_rate: probability!(0.7),
    };
    run_state_sync_lossy(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_state_sync(),
        link.clone(),
    );
    run_state_sync_lossy(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_state_sync(),
        link,
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn lossy_network(#[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin) {
    let link = Link {
        latency: Duration::from_millis(200),
        jitter: Duration::from_millis(150),
        success_rate: probability!(0.7),
    };
    run_lossy(
        SingleDbEngine::new(NUM_VALIDATORS).with_elector(elector.clone()),
        link.clone(),
    );
    run_lossy(
        MultiDbEngine::new(NUM_VALIDATORS).with_elector(elector),
        link,
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn random_crashes(#[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin) {
    run_random_crashes(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_restart_retention(),
    );
    run_random_crashes(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_restart_retention(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn many_concurrent_crashes(#[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin) {
    run_many_crashes(SingleDbEngine::new(NUM_VALIDATORS).with_elector(elector.clone()));
    run_many_crashes(MultiDbEngine::new(NUM_VALIDATORS).with_elector(elector));
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn full_cluster_outage_and_recovery(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_total_shutdown(SingleDbEngine::new(NUM_VALIDATORS).with_elector(elector.clone()));
    run_total_shutdown(MultiDbEngine::new(NUM_VALIDATORS).with_elector(elector));
}

/// Runs with rotating leaders only. Its crash at 6.25s is timed to land while the late joiner
/// syncs, and stable leaders reach the exit height before then.
#[test_group("slow")]
#[test_traced("DEBUG")]
fn state_sync_crash_during_sync() {
    run_state_sync_crash_during_sync(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_state_sync()
            .with_slow_state_sync(),
    );
    run_state_sync_crash_during_sync(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_state_sync()
            .with_slow_state_sync(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
#[should_panic(expected = "runtime timeout")]
fn state_sync_partitioned_restart_stays_stuck_until_network_heals_single_db(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_state_sync_partitioned_restart_stays_stuck_until_network_heals(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_state_sync()
            .with_slow_state_sync(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
#[should_panic(expected = "runtime timeout")]
fn state_sync_partitioned_restart_stays_stuck_until_network_heals_multi_db(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_state_sync_partitioned_restart_stays_stuck_until_network_heals(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_state_sync()
            .with_slow_state_sync(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn rapid_crashes(#[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin) {
    // Fast validators must keep the agreement block while a restarted peer catches up.
    run_rapid_crashes(
        SingleDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector.clone())
            .with_restart_retention(),
    );
    run_rapid_crashes(
        MultiDbEngine::new(NUM_VALIDATORS)
            .with_elector(elector)
            .with_restart_retention(),
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("DEBUG")]
fn network_partition_and_rejoin(
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    run_network_partition(SingleDbEngine::new(NUM_VALIDATORS).with_elector(elector.clone()));
    run_network_partition(MultiDbEngine::new(NUM_VALIDATORS).with_elector(elector));
}

fn run_finalize<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    finalize_plan(engine).run().unwrap();
}

fn run_finalize_with_storage_faults<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let participants = engine.participants();
    finalize_plan(engine)
        .crash(Crash::Schedule(default_storage_fault_schedule(
            participants,
        )))
        .timeout(Duration::from_secs(45))
        .run()
        .unwrap();
}

fn finalize_plan<D>(engine: D) -> PlanBuilder<D>
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    PlanBuilder::new(engine)
        .seeds(0..5)
        .exit_condition(ProcessedHeightAtLeast::new(100))
        .property(BlockAgreementAtHeight::new(100))
}

fn storage_fault_config() -> deterministic::FaultConfig {
    deterministic::FaultConfig::default().sync(probability!(0.01))
}

fn default_storage_fault_schedule<N>(restart_order: impl IntoIterator<Item = N>) -> Schedule<N>
where
    N: Array,
{
    storage_fault_schedule(
        restart_order,
        Duration::from_secs(1),
        Duration::from_secs(2),
        Duration::from_millis(2500),
    )
}

fn storage_fault_schedule<N>(
    restart_order: impl IntoIterator<Item = N>,
    fault_at: Duration,
    clear_at: Duration,
    restart_at: Duration,
) -> Schedule<N>
where
    N: Array,
{
    let mut schedule = Schedule::new()
        .at(fault_at, Action::SetStorageFault(storage_fault_config()))
        .at(
            clear_at,
            Action::SetStorageFault(deterministic::FaultConfig::default()),
        );

    for (index, participant) in restart_order.into_iter().enumerate() {
        schedule = schedule.at(
            restart_at + Duration::from_millis(250 * index as u64),
            Action::Restart(participant),
        );
    }

    schedule
}

fn run_determinism<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    D::State: PartialEq,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let seeds = 0..5;
    let r1 = PlanBuilder::new(engine.clone())
        .seeds(seeds.clone())
        .exit_condition(ProcessedHeightAtLeast::new(20))
        .property(BlockAgreementAtHeight::new(20))
        .run()
        .unwrap();
    let r2 = PlanBuilder::new(engine)
        .seeds(seeds.clone())
        .exit_condition(ProcessedHeightAtLeast::new(20))
        .property(BlockAgreementAtHeight::new(20))
        .run()
        .unwrap();
    for (seed, (left, right)) in seeds.zip(r1.iter().zip(r2.iter())) {
        assert_eq!(
            left.state, right.state,
            "seed {seed} produced different state"
        );
    }
}

fn run_crash_restart<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let validator = engine.participants()[0].clone();
    PlanBuilder::new(engine)
        .seeds(0..5)
        .link(CRASH_LINK)
        .crash(Crash::ProcessedHeight {
            participants: NonEmptyVec::new(validator),
            heights: 25..=49,
            downtime: Duration::from_millis(2500),
        })
        .exit_condition(ProcessedHeightAtLeast::new(50))
        .property(BlockAgreementAtHeight::new(50))
        .timeout(Duration::from_secs(60))
        .run()
        .unwrap()
        .into_iter()
        .for_each(|result| assert_eq!(result.crashes, 1));
}

/// Run through several maintenance intervals and check that each live actor prunes.
///
/// The engines enable pruning with `max_pending_acks = 1`,
/// `retained_marshal_blocks = 10`, and `retained_qmdb_blocks = 0`, so marshal
/// retains a 12 block window. Running to height 100:
/// - marshal must prune the block at height 1 while still serving height 95, and
/// - each QMDB must advance its live pruning boundary past the first blob.
///
/// These logs start at location 0. Only the deferred `Step::Prune` path advances the boundary.
fn run_pruning<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    MarshalPrunedBelow: Property<ed25519::PublicKey, D::State>,
    QmdbPruned: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    PlanBuilder::new(engine)
        .seeds(0..5)
        .exit_condition(ProcessedHeightAtLeast::new(100))
        .property(BlockAgreementAtHeight::new(100))
        .property(MarshalPrunedBelow::new(1, 95))
        .property(QmdbPruned::new(1))
        .run()
        .unwrap();
}

fn run_delayed_start<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let delay = delay_first(&engine.participants(), 5);
    PlanBuilder::new(engine)
        .seeds(0..5)
        .crash(delay)
        .exit_condition(ProcessedHeightAtLeast::new(20))
        .property(BlockAgreementAtHeight::new(20))
        .run()
        .unwrap();
}

fn run_state_sync<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    LateJoinerStateSyncHandoff: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    state_sync_plan(engine).run().unwrap();
}

fn run_state_sync_with_storage_faults<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    LateJoinerStateSyncHandoff: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    // The late joiner is not running during the fault window, and a restart would start it
    // before its delay round.
    let active = engine.participants().into_iter().skip(1);
    state_sync_plan(engine)
        .crash(Crash::Schedule(default_storage_fault_schedule(active)))
        .timeout(Duration::from_secs(90))
        .run()
        .unwrap();
}

fn state_sync_plan<D>(engine: D) -> PlanBuilder<D>
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    LateJoinerStateSyncHandoff: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let delay = delay_first(&engine.participants(), 80);
    PlanBuilder::new(engine)
        .seeds(STATE_SYNC_SEEDS)
        .crash(delay)
        .exit_condition(ProcessedHeightAtLeast::new(150))
        .property(LateJoinerStateSyncHandoff)
        .property(BlockAgreementAtHeight::new(150))
}

fn state_sync_partitioned_restart_schedule<N>(participants: &[N], late_joiner: N) -> Schedule<N>
where
    N: Array,
{
    let dead_link = Link {
        latency: Duration::from_secs(1),
        jitter: Duration::ZERO,
        success_rate: probability!(0.0),
    };

    let mut schedule = Schedule::new();
    for peer in participants {
        if peer == &late_joiner {
            continue;
        }

        schedule = schedule
            .at(
                Duration::from_millis(4500),
                Action::UpdateLink {
                    from: late_joiner.clone(),
                    to: peer.clone(),
                    link: dead_link.clone(),
                },
            )
            .at(
                Duration::from_millis(4500),
                Action::UpdateLink {
                    from: peer.clone(),
                    to: late_joiner.clone(),
                    link: dead_link.clone(),
                },
            );
    }

    schedule
        .at(Duration::from_secs(5), Action::Crash(late_joiner.clone()))
        .at(Duration::from_secs(7), Action::Restart(late_joiner))
}

/// Runs every seed twice over `link` and checks that both runs end in the same state.
fn run_lossy<D>(engine: D, link: Link)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let seeds = 0..5;
    let run = |engine: D| {
        PlanBuilder::new(engine)
            .seeds(seeds.clone())
            .link(link.clone())
            .exit_condition(ProcessedHeightAtLeast::new(20))
            .property(BlockAgreementAtHeight::new(20))
            .run()
            .unwrap()
    };
    let (r1, r2) = (run(engine.clone()), run(engine));
    for (seed, (left, right)) in seeds.zip(r1.iter().zip(r2.iter())) {
        assert_eq!(
            left.state, right.state,
            "seed {seed} produced different state"
        );
    }
}

fn run_random_crashes<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    PlanBuilder::new(engine)
        .seeds(0..5)
        .link(CRASH_LINK)
        .crash(Crash::Random {
            frequency: Duration::from_millis(1500),
            downtime: Duration::from_secs(1),
            count: 1,
        })
        .exit_condition(ProcessedHeightAtLeast::new(50))
        .property(BlockAgreementAtHeight::new(50))
        .timeout(Duration::from_secs(60))
        .run()
        .unwrap();
}

fn run_many_crashes<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    PlanBuilder::new(engine)
        .seeds(0..5)
        .link(CRASH_LINK)
        .crash(Crash::Random {
            frequency: Duration::from_millis(1500),
            downtime: Duration::from_secs(1),
            count: 3,
        })
        .exit_condition(ProcessedHeightAtLeast::new(50))
        .property(BlockAgreementAtHeight::new(50))
        .run()
        .unwrap();
}

fn run_total_shutdown<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let total = engine.participants().len();

    PlanBuilder::new(engine)
        .seeds(0..5)
        // Slow the links so views take long enough that the run spans many
        // full-cluster outages before reaching the exit height.
        .link(Link {
            latency: Duration::from_millis(100),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        })
        .crash(Crash::Random {
            // A full-cluster crash discards all in-flight votes, and a
            // restarted node that replayed its own proposal waits out the
            // full certification_timeout before nullifying. Keep frequency -
            // downtime comfortably above certification_timeout (plus replay
            // and vote exchange) so the cluster can assemble a certificate
            // between outages; otherwise the run livelocks, never completing
            // a view.
            frequency: Duration::from_millis(5000),
            downtime: Duration::from_millis(500),
            count: total,
        })
        .exit_condition(ProcessedHeightAtLeast::new(300))
        .property(BlockAgreementAtHeight::new(300))
        .run()
        .unwrap();
}

fn run_state_sync_deterministic<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    D::State: PartialEq,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    LateJoinerStateSyncHandoff: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    // Run the same state sync plan twice.
    let first = state_sync_plan(engine.clone()).run().unwrap();
    let second = state_sync_plan(engine).run().unwrap();

    // The runner returns results in seed order.
    for (seed, (left, right)) in STATE_SYNC_SEEDS.zip(first.iter().zip(&second)) {
        assert_eq!(
            left.state, right.state,
            "seed {seed} produced different state"
        );
    }
}

fn run_state_sync_random_crashes<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    LateJoinerStateSyncHandoff: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let delay = delay_first(&engine.participants(), 80);
    PlanBuilder::new(engine)
        .seeds(0..5)
        .crash(delay)
        .crash(Crash::Random {
            frequency: Duration::from_secs(3),
            downtime: Duration::from_secs(1),
            count: 1,
        })
        .exit_condition(ProcessedHeightAtLeast::new(150))
        .property(LateJoinerStateSyncHandoff)
        .property(BlockAgreementAtHeight::new(150))
        .timeout(Duration::from_secs(60))
        .run()
        .unwrap();
}

fn run_state_sync_lossy<D>(engine: D, link: Link)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    LateJoinerStateSyncHandoff: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let delay = delay_first(&engine.participants(), 30);
    PlanBuilder::new(engine)
        .seeds(0..5)
        .crash(delay)
        .link(link)
        .exit_condition(ProcessedHeightAtLeast::new(60))
        .property(LateJoinerStateSyncHandoff)
        .property(BlockAgreementAtHeight::new(60))
        .run()
        .unwrap();
}

/// Crash the late joiner mid-sync and restart it without clearing any state-sync
/// partitions. The restarted node should resume state sync from a compatible floor.
fn run_state_sync_crash_during_sync<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    CrashDuringStateSyncRecovery: Property<ed25519::PublicKey, D::State>,
    LateJoinerStateSyncHandoff: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let late_joiner = engine.participants()[0].clone();
    PlanBuilder::new(engine)
        .seeds(0..5)
        .crash(Crash::DelayRound {
            participants: vec![late_joiner.clone()],
            round: Round::new(Epoch::zero(), View::new(80)),
        })
        // Crash the late joiner while it is still catching up through startup
        // state sync, then restart it without clearing any partitions.
        .crash(Crash::Schedule(
            Schedule::new()
                .at(
                    Duration::from_millis(6_250),
                    Action::Crash(late_joiner.clone()),
                )
                .at(Duration::from_secs(7), Action::Restart(late_joiner)),
        ))
        .exit_condition(ProcessedHeightAtLeast::new(130))
        .property(CrashDuringStateSyncRecovery)
        .property(LateJoinerStateSyncHandoff)
        .property(BlockAgreementAtHeight::new(130))
        .run()
        .unwrap()
        .into_iter()
        .for_each(|result| assert_eq!(result.crashes, 1));
}

/// Partition the late joiner, crash it mid-sync, then restart it into the same
/// partition. Even with restartable state sync, the late joiner still cannot
/// recover until the network partition heals.
fn run_state_sync_partitioned_restart_stays_stuck_until_network_heals<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    LateJoinerStateSyncHandoff: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let participants = engine.participants();
    let late_joiner = participants[0].clone();
    PlanBuilder::new(engine)
        .seeds(0..5)
        .crash(Crash::DelayRound {
            participants: vec![late_joiner.clone()],
            round: Round::new(Epoch::zero(), View::new(20)),
        })
        .crash(Crash::Schedule(state_sync_partitioned_restart_schedule(
            &participants,
            late_joiner,
        )))
        .timeout(Duration::from_secs(20))
        .exit_condition(ProcessedHeightAtLeast::new(100))
        .property(LateJoinerStateSyncHandoff)
        .property(BlockAgreementAtHeight::new(100))
        .run()
        .unwrap();
}

/// Rapid successive crashes with very short downtime, targeting the
/// processor's lazy recovery path being interrupted by cancellation.
fn run_rapid_crashes<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    PlanBuilder::new(engine)
        .seeds(0..5)
        .crash(Crash::Random {
            frequency: Duration::from_millis(500),
            downtime: Duration::from_millis(100),
            count: 1,
        })
        .exit_condition(ProcessedHeightAtLeast::new(50))
        .property(BlockAgreementAtHeight::new(50))
        .run()
        .unwrap();
}

/// Temporarily partition one validator from the network, then heal,
/// testing lazy recovery without a full restart.
fn run_network_partition<D>(engine: D)
where
    D: EngineDefinition<Name = ed25519::PublicKey>,
    BlockAgreementAtHeight: Property<ed25519::PublicKey, D::State>,
    ProcessedHeightAtLeast: ExitCondition<ed25519::PublicKey, D::State>,
{
    let participants = engine.participants();
    let isolated = participants[0].clone();
    let good_link = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(5),
        success_rate: probability!(1.0),
    };
    let dead_link = Link {
        latency: Duration::from_secs(1),
        jitter: Duration::ZERO,
        success_rate: probability!(0.0),
    };

    // Build a schedule that kills all links to/from the isolated node at
    // 500ms, then heals all links at 2s.
    let mut schedule = Schedule::new();
    for peer in &participants[1..] {
        schedule = schedule
            .at(
                Duration::from_millis(500),
                Action::UpdateLink {
                    from: isolated.clone(),
                    to: peer.clone(),
                    link: dead_link.clone(),
                },
            )
            .at(
                Duration::from_millis(500),
                Action::UpdateLink {
                    from: peer.clone(),
                    to: isolated.clone(),
                    link: dead_link.clone(),
                },
            );
    }
    schedule = schedule.at(Duration::from_secs(2), Action::Heal(good_link));

    PlanBuilder::new(engine)
        .seeds(0..5)
        .crash(Crash::Schedule(schedule))
        .exit_condition(ProcessedHeightAtLeast::new(50))
        .property(BlockAgreementAtHeight::new(50))
        .run()
        .unwrap();
}

#[derive(Clone)]
struct NoopQmdbResolver;

type DelayedContext = DelayedSyncContext<deterministic::Context>;

impl QmdbSource for NoopQmdbResolver {
    type Family = mmr::Family;
    type Digest = sha256::Digest;
    type Op = fixed::Operation<mmr::Family, sha256::Digest, sha256::Digest>;
    type Error = Infallible;

    fn serve(
        &self,
        _request: Request<Self::Family>,
    ) -> impl Future<Output = source::Result<Self>> + Send {
        std::future::pending()
    }
}

#[derive(Clone)]
struct NoopCompactQmdbResolver;

impl QmdbSource for NoopCompactQmdbResolver {
    type Family = mmr::Family;
    type Digest = sha256::Digest;
    type Op = immutable_fixed::Operation<mmr::Family, sha256::Digest, sha256::Digest>;
    type Error = Infallible;

    fn serve(
        &self,
        _request: Request<Self::Family>,
    ) -> impl Future<Output = source::Result<Self>> + Send {
        std::future::pending()
    }
}

#[derive(Clone)]
struct NoopMarshalApplication;

impl Reporter for NoopMarshalApplication {
    type Activity = marshal::Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let marshal::Update::Block(_, acknowledgement) = activity {
            acknowledgement.acknowledge();
        }
        Feedback::Ok
    }
}

#[derive(Clone)]
struct NoopMultiMarshalApplication;

impl Reporter for NoopMultiMarshalApplication {
    type Activity = marshal::Update<MultiBlock>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let marshal::Update::Block(_, acknowledgement) = activity {
            acknowledgement.acknowledge();
        }
        Feedback::Ok
    }
}

/// Acknowledges every block marshal dispatches and reports its height. Marshal dispatches blocks
/// in height order, and a finalized block only once it and its finalization are durable.
#[derive(Clone)]
struct DispatchedMarshalApplication(mpsc::UnboundedSender<Height>);

impl Reporter for DispatchedMarshalApplication {
    type Activity = marshal::Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let marshal::Update::Block(block, acknowledgement) = activity {
            let _ = self.0.send(block.inner().height);
            acknowledgement.acknowledge();
        }
        Feedback::Ok
    }
}

struct ApplicationGate {
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

fn application_gate() -> (ApplicationGate, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (started, started_rx) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    (
        ApplicationGate {
            started,
            release: release_rx,
        },
        started_rx,
        release,
    )
}

type MultiReaders =
    <MultiDatabaseSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::Readers;

/// Read the committed targets after both databases have applied the block.
async fn committed_multi_targets(
    databases: &MultiReaders,
) -> <MultiDatabaseSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::SyncTargets
{
    let full = ManagedDb::sync_target(&*databases.0.read().await.unwrap());
    let compact = ManagedDb::sync_target(&*databases.1.read().await.unwrap());
    (full, compact)
}

#[derive(Clone)]
struct GatedMultiApp {
    inner: MultiApp,
    /// Each configured view writes one value per database under the same key.
    writes: BTreeMap<View, (u64, u64)>,
    process_gates: Arc<Mutex<VecDeque<ApplicationGate>>>,
    finalize_gate: Arc<Mutex<Option<ApplicationGate>>>,
    build: BuildGates<MultiReaders>,
}

type MultiBatches =
    <MultiDatabaseSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::Unmerkleized;

impl GatedMultiApp {
    fn write_inputs(&self, view: View, batches: MultiBatches) -> MultiBatches {
        let Some(&(full, compact)) = self.writes.get(&view) else {
            return batches;
        };
        let key = Sha256::hash(&[b"input"]);
        (
            batches.0.write(key, Some(common::u64_to_digest(full))),
            batches.1.set(key, common::u64_to_digest(compact)),
        )
    }
}

impl Application<deterministic::Context> for GatedMultiApp {
    type Verifier = <MultiApp as Application<deterministic::Context>>::Verifier;
    type Context = <MultiApp as Application<deterministic::Context>>::Context;
    type Block = MultiBlock;
    type Databases = MultiDatabaseSet<deterministic::Context>;
    type Captured = <MultiApp as Application<deterministic::Context>>::Captured;
    type Provider = ();
    type Input = ();

    async fn genesis(&mut self) -> Self::Block {
        <MultiApp as Application<deterministic::Context>>::genesis(&mut self.inner).await
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: MultiBatches,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
        let mut ancestry = Box::pin(ancestry);
        let Some(parent) = ancestry.next().await else {
            return Ok(None);
        };

        // The batch must see this parent's input even with a cached sibling at the same height.
        if let Some(&(value, _)) = self.writes.get(&parent.inner().context.round.view()) {
            let key = Sha256::hash(&[b"input"]);
            assert_eq!(
                batches.0.get(&key).await?,
                Some(common::u64_to_digest(value))
            );
        }
        if self.build.between_reads.lock().is_some() || self.build.guarded.lock().is_some() {
            // Execution reads the counter again when the build resumes.
            batches.0.get(&Sha256::hash(&[b"counter"])).await?;

            // The build holds a database read guard, as a storage call does while it runs.
            if self.build.guarded.lock().is_some() {
                let readers = self
                    .build
                    .readers
                    .lock()
                    .clone()
                    .expect("a guarded build must have database readers");
                let guard = readers.0.read().await?;
                BuildGates::<MultiReaders>::park(&self.build.guarded).await;
                drop(guard);
            }
            BuildGates::<MultiReaders>::park(&self.build.between_reads).await;
        }
        let height = parent.inner().height.next();
        let batches = self.write_inputs(context.1.round.view(), batches);
        let merkleized = MultiApp::execute_with(
            height,
            batches,
            BuildGates::<MultiReaders>::park(&self.build.before_merkleize),
            BuildGates::<MultiReaders>::park(&self.build.before_compact_merkleize),
        )
        .await;
        self.build.observe(&merkleized);
        BuildGates::<MultiReaders>::park(&self.build.merkleized).await;
        let (merkleized_a, merkleized_b) = merkleized?;
        let bounds_b = merkleized_b.bounds();
        let block = MultiBlock {
            context: context.1,
            parent: parent.digest(),
            height,
            root_a: merkleized_a.root(),
            range_a: merkleized_a.target().range,
            root_b: merkleized_b.root(),
            range_b: non_empty_range!(bounds_b.inactivity_floor, bounds_b.tip.size),
        };
        Ok(Some(Proposed {
            block,
            merkleized: (merkleized_a, merkleized_b),
        }))
    }

    async fn process(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: MultiBatches,
        finality: Finality,
    ) -> Result<
        Option<<Self::Databases as DatabaseSet<deterministic::Context>>::Merkleized>,
        ExecutionError,
    > {
        if finality == Finality::Finalized {
            self.build.reconstructions.fetch_add(1, Ordering::SeqCst);
        }
        let gate = self.process_gates.lock().pop_front();
        if let Some(mut gate) = gate {
            let _ = gate.started.send(());
            let _ = (&mut gate.release).await;
        }
        let batches = self.write_inputs(context.1.round.view(), batches);
        <MultiApp as Application<deterministic::Context>>::process(
            &mut self.inner,
            context,
            ancestry,
            batches,
            finality,
        )
        .await
    }

    async fn capture(
        &mut self,
        context: (deterministic::Context, Self::Context),
        block: &Self::Block,
        batches: &<Self::Databases as DatabaseSet<deterministic::Context>>::Merkleized,
        readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
    ) -> Self::Captured {
        <MultiApp as Application<deterministic::Context>>::capture(
            &mut self.inner,
            context,
            block,
            batches,
            readers,
        )
        .await
    }

    async fn finalized(
        &mut self,
        context: (deterministic::Context, Self::Context),
        block: &Self::Block,
        captured: Self::Captured,
        readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
    ) {
        <MultiApp as Application<deterministic::Context>>::finalized(
            &mut self.inner,
            context,
            block,
            captured,
            readers,
        )
        .await;
        let gate = self.finalize_gate.lock().take();
        if let Some(mut gate) = gate {
            let _ = gate.started.send(());
            let _ = (&mut gate.release).await;
        }
    }

    fn sync_targets(
        block: &Self::Block,
    ) -> <Self::Databases as DatabaseSet<deterministic::Context>>::SyncTargets {
        <MultiApp as Application<deterministic::Context>>::sync_targets(block)
    }
}

/// An ancestry whose parent never arrives, so a proposal built on it stays active until the
/// proposal is dropped.
#[derive(Clone)]
struct PendingAncestry<B>(PhantomData<fn() -> B>);

impl<B: commonware_consensus::Block> futures::Stream for PendingAncestry<B> {
    type Item = Digested<B>;

    fn poll_next(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Pending
    }
}

impl<B: commonware_consensus::Block> Ancestry<B> for PendingAncestry<B> {
    fn peek(&self) -> Option<&Digested<B>> {
        None
    }
}

async fn build_chain(context: &deterministic::Context, blocks: u64) -> (Block, Vec<Block>) {
    let initial_target =
        <SingleDatabaseSet<deterministic::Context> as DatabaseSet<_>>::initial_sync_targets();
    let genesis = Block::genesis(initial_target.root, initial_target.range);
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let databases = <SingleDatabaseSet<deterministic::Context> as DatabaseSet<_>>::init(
        context.child("chain_builder"),
        qmdb_config("certify-chain-builder", page_cache),
        None,
    )
    .await;
    let mut batches = <SingleDatabaseSet<deterministic::Context> as DatabaseSet<
        deterministic::Context,
    >>::new_batches(&databases.readers())
    .await
    .unwrap();
    let mut parent = genesis.clone();
    let mut chain = Vec::with_capacity(blocks as usize);

    // QMDB descendants retain uncommitted ancestry by weak reference after
    // merkleization, so keep the complete speculative chain alive here.
    let mut speculative = Vec::with_capacity(blocks as usize);

    for height in 1..=blocks {
        let height = Height::new(height);
        let merkleized = App::execute(height, batches).await.unwrap();
        let block = Block {
            context: Context {
                round: Round::new(Epoch::zero(), View::new(height.get())),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (parent.context.round.view(), parent.digest()),
            },
            parent: parent.digest(),
            height,
            state_root: merkleized.root(),
            range: merkleized.target().range,
        };
        speculative.push(merkleized);
        batches = <SingleDatabaseSet<deterministic::Context> as DatabaseSet<_>>::fork_batches(
            speculative.last().expect("speculative batch missing"),
        );
        parent = block.clone();
        chain.push(block);
    }

    (genesis, chain)
}

fn multi_genesis() -> MultiBlock {
    let (initial_a, initial_b) =
        <MultiDatabaseSet<deterministic::Context> as DatabaseSet<_>>::initial_sync_targets();
    MultiBlock::genesis(
        initial_a.root,
        initial_a.range,
        initial_b.root,
        non_empty_range!(mmr::Location::new(0), initial_b.range.end()),
    )
}

async fn build_multi_chain(
    context: &deterministic::Context,
    blocks: u64,
) -> (MultiBlock, Vec<MultiBlock>) {
    let genesis = multi_genesis();
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let databases = <MultiDatabaseSet<deterministic::Context> as DatabaseSet<_>>::init(
        context.child("multi_chain_builder"),
        multi_qmdb_config("certify-multi-chain-builder", page_cache),
        None,
    )
    .await;
    let mut batches = <MultiDatabaseSet<deterministic::Context> as DatabaseSet<
        deterministic::Context,
    >>::new_batches(&databases.readers())
    .await
    .unwrap();
    let mut parent = genesis.clone();
    let mut chain = Vec::with_capacity(blocks as usize);
    let mut speculative = Vec::with_capacity(blocks as usize);

    for height in 1..=blocks {
        let height = Height::new(height);
        let (merkleized_a, merkleized_b) = MultiApp::execute(height, batches).await.unwrap();
        let bounds_b = merkleized_b.bounds();
        let block = MultiBlock {
            context: Context {
                round: Round::new(Epoch::zero(), View::new(height.get())),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (parent.context.round.view(), parent.digest()),
            },
            parent: parent.digest(),
            height,
            root_a: merkleized_a.root(),
            range_a: merkleized_a.target().range,
            root_b: merkleized_b.root(),
            range_b: non_empty_range!(bounds_b.inactivity_floor, bounds_b.tip.size),
        };
        speculative.push((merkleized_a, merkleized_b));
        batches = <MultiDatabaseSet<deterministic::Context> as DatabaseSet<_>>::fork_batches(
            speculative.last().expect("speculative batches missing"),
        );
        parent = block.clone();
        chain.push(block);
    }

    (genesis, chain)
}

#[test]
fn out_of_order_certifications_complete_on_qmdb() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_chain(&context, 6).await;
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let mut signing_context = context.child("signing");
        let fixture = scheme_mocks::fixture(
            &mut signing_context,
            b"_COMMONWARE_GLUE_QMDB_OUT_OF_ORDER_CERTIFY",
            1,
        );
        let provider = ConstantProvider::new(fixture.schemes[0].clone());
        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(
                "certify-qmdb-marshal",
                "finalizations",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            archive_config("certify-qmdb-marshal", "blocks", page_cache.clone(), ()),
        )
        .await
        .expect("failed to initialize blocks archive");
        let (marshal_actor, marshal, floor) =
            MarshalActor::<_, Standard<Block>, _, _, _, _, _>::init(
                context.child("marshal"),
                finalizations_by_height,
                finalized_blocks,
                marshal::Config {
                    block_cache: ValueCache::new(NZUsize!(64)),
                    notarization_cache: ValueCache::new(NZUsize!(64)),
                    finalization_cache: ValueCache::new(NZUsize!(64)),
                    provider,
                    epocher: FixedEpocher::new(EPOCH_LENGTH),
                    start: marshal::Start::Genesis(digested(genesis.clone())),
                    partition_prefix: "certify-qmdb-marshal".to_string(),
                    mailbox_size: NZUsize!(8),
                    view_retention: ViewDelta::new(10),
                    prunable_items_per_section: NZU64!(10),
                    page_cache: page_cache.clone(),
                    replay_buffer: IO_BUFFER_SIZE,
                    key_write_buffer: IO_BUFFER_SIZE,
                    value_write_buffer: IO_BUFFER_SIZE,
                    block_codec_config: (),
                    max_repair: NZUsize!(10),
                    max_pending_acks: NZUsize!(1),
                    strategy: Sequential,
                },
            )
            .await;
        let (resolver_receiver, _resolver_handler) =
            handler::init(context.child("marshal_resolver"), NZUsize!(8));
        let marshal_actor = marshal_actor.start_unbuffered(
            NoopMarshalApplication,
            (resolver_receiver, fixtures::IgnoreResolver),
        );

        let plan = SyncPlan::init(
            context.child("plan"),
            "certify-qmdb-stateful".to_string(),
            (),
        )
        .await;
        let publication_context = context.child("publication");
        let (snapshot_publisher, _snapshot_subscriber) = Publisher::new(&publication_context);
        let (stateful, stateful_mailbox) = StatefulActor::new(
            context.child("stateful"),
            StatefulConfig {
                application: App::new(genesis),
                db_config: qmdb_config("certify-qmdb-stateful", page_cache),
                provider: (),
                marshal: (marshal.clone(), floor),
                mailbox_size: NZUsize!(1),
                plan,
                resolvers: NoopQmdbResolver,
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                prune_config: None,
                snapshot_publisher,
                strategy: Sequential,
            },
        );
        let stateful_actor = stateful.start();
        let _databases = stateful_mailbox.subscribe_databases().await;

        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }

        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox,
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );
        let mut certifications = Vec::with_capacity(blocks.len());
        for index in [5, 1, 4, 0, 3, 2] {
            let block = &blocks[index];
            certifications.push(deferred.certify(block.context.round, block.digest()).await);
        }

        for result in futures::future::join_all(certifications).await {
            assert!(result.expect("certification must return its result"));
        }

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// On a real QMDB, finalizations and the out-of-order certifications queued after them
/// complete while a proposal still waits for its parent.
#[test]
fn finalizations_and_certifications_complete_during_proposal_parent_lookup_on_qmdb() {
    // The runner budget is only a hang guard. The proposal's parent never arrives, so a
    // finalization or certification waiting for the proposal would never complete.
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_chain(&context, 6).await;
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let mut signing_context = context.child("signing");
        let fixture = scheme_mocks::fixture(
            &mut signing_context,
            b"_COMMONWARE_GLUE_QMDB_DEFERRED_FINALIZATION_CERTIFY",
            1,
        );
        let provider = ConstantProvider::new(fixture.schemes[0].clone());
        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(
                "deferred-qmdb-marshal",
                "finalizations",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            archive_config("deferred-qmdb-marshal", "blocks", page_cache.clone(), ()),
        )
        .await
        .expect("failed to initialize blocks archive");
        let (marshal_actor, marshal, floor) =
            MarshalActor::<_, Standard<Block>, _, _, _, _, _>::init(
                context.child("marshal"),
                finalizations_by_height,
                finalized_blocks,
                marshal::Config {
                    block_cache: ValueCache::new(NZUsize!(64)),
                    notarization_cache: ValueCache::new(NZUsize!(64)),
                    finalization_cache: ValueCache::new(NZUsize!(64)),
                    provider,
                    epocher: FixedEpocher::new(EPOCH_LENGTH),
                    start: marshal::Start::Genesis(digested(genesis.clone())),
                    partition_prefix: "deferred-qmdb-marshal".to_string(),
                    mailbox_size: NZUsize!(8),
                    view_retention: ViewDelta::new(10),
                    prunable_items_per_section: NZU64!(10),
                    page_cache: page_cache.clone(),
                    replay_buffer: IO_BUFFER_SIZE,
                    key_write_buffer: IO_BUFFER_SIZE,
                    value_write_buffer: IO_BUFFER_SIZE,
                    block_codec_config: (),
                    max_repair: NZUsize!(10),
                    max_pending_acks: NZUsize!(1),
                    strategy: Sequential,
                },
            )
            .await;
        let (resolver_receiver, _resolver_handler) =
            handler::init(context.child("marshal_resolver"), NZUsize!(8));
        let (dispatched_sender, mut dispatched) = mpsc::unbounded_channel();
        let marshal_actor = marshal_actor.start_unbuffered(
            DispatchedMarshalApplication(dispatched_sender),
            (resolver_receiver, fixtures::IgnoreResolver),
        );

        let plan = SyncPlan::init(
            context.child("plan"),
            "deferred-qmdb-stateful".to_string(),
            (),
        )
        .await;
        let publication_context = context.child("publication");
        let (snapshot_publisher, _snapshot_subscriber) = Publisher::new(&publication_context);
        let (stateful, stateful_mailbox) = StatefulActor::new(
            context.child("stateful"),
            StatefulConfig {
                application: App::new(genesis),
                db_config: qmdb_config("deferred-qmdb-stateful", page_cache),
                provider: (),
                marshal: (marshal.clone(), floor),
                mailbox_size: NZUsize!(1),
                plan,
                resolvers: NoopQmdbResolver,
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                snapshot_publisher,
                prune_config: None,
                strategy: Sequential,
            },
        );
        let stateful_actor = stateful.start();
        let databases = stateful_mailbox.subscribe_databases().await;

        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }

        // Marshal finalizes the first three blocks before the stateful actor applies them, so a
        // certification below the applied tip can look up the canonical block. Marshal dispatches
        // genesis and then each finalized block to its application once the block and its
        // finalization are durable.
        let mut finalizer = marshal.clone();
        for block in &blocks[..3] {
            let _ = finalizer.report(Activity::Finalization(fixtures::finalization(
                &fixture,
                block.context.round.view().get(),
                block.digest(),
            )));
        }
        let heights =
            std::iter::once(Height::zero()).chain(blocks[..3].iter().map(|block| block.height));
        for height in heights {
            assert_eq!(
                dispatched.recv().await,
                Some(height),
                "marshal must dispatch the finalized blocks in height order",
            );
        }
        for block in &blocks[..3] {
            assert!(
                marshal.get_finalization(block.height).await.is_some(),
                "marshal must store the finalization of a dispatched block",
            );
        }

        // Start a proposal whose parent never arrives, then report the first three finalizations.
        let mut proposer = stateful_mailbox.clone();
        let mut proposal = Box::pin(proposer.propose(
            (context.child("propose"), blocks[5].context.clone()),
            PendingAncestry(PhantomData),
            (),
        ));
        assert!(futures::poll!(&mut proposal).is_pending());
        let mut reporter = stateful_mailbox.clone();
        let mut finalizations = Vec::with_capacity(3);
        for block in &blocks[..3] {
            let (acknowledgement, waiter) = Exact::handle();
            let _ = reporter.report(marshal::Update::Block(
                digested(block.clone()),
                acknowledgement,
            ));
            finalizations.push(waiter);
        }

        // Out-of-order certifications queued after them complete as well.
        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox,
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );
        let mut certifications = Vec::with_capacity(blocks.len());
        for index in [5, 1, 4, 0, 3, 2] {
            let block = &blocks[index];
            certifications.push(deferred.certify(block.context.round, block.digest()).await);
        }
        for result in futures::future::join_all(certifications).await {
            assert!(result.expect("certification result missing"));
        }
        for acknowledgement in futures::future::join_all(finalizations).await {
            acknowledgement.expect("finalized block should be durable");
        }

        // The proposal still waits for its parent until its caller cancels it.
        assert!(
            futures::poll!(&mut proposal).is_pending(),
            "proposal must keep waiting for its parent",
        );
        drop(proposal);
        let committed = ManagedDb::sync_target(&*databases.read().await.unwrap());
        let expected = <App as Application<deterministic::Context>>::sync_targets(&blocks[2]);
        assert_eq!(committed, expected, "QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

#[test]
fn stable_leader_finalizations_outpace_slow_qmdb_sync() {
    deterministic::Runner::timed(Duration::from_secs(20)).start(|context| async move {
        const BLOCKS: u64 = 32;
        const BLOCK_INTERVAL: Duration = Duration::from_millis(10);

        let (genesis, blocks) = build_chain(&context, BLOCKS).await;
        let leader = blocks[0].context.leader.clone();
        assert!(
            blocks.iter().all(|block| block.context.leader == leader),
            "test chain must model one stable leader",
        );

        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let mut signing_context = context.child("signing");
        let fixture = scheme_mocks::fixture(
            &mut signing_context,
            b"_COMMONWARE_GLUE_QMDB_STABLE_LEADER",
            1,
        );
        let provider = ConstantProvider::new(fixture.schemes[0].clone());
        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(
                "stable-leader-qmdb-marshal",
                "finalizations",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            archive_config(
                "stable-leader-qmdb-marshal",
                "blocks",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize blocks archive");
        let (marshal_actor, marshal, floor) =
            MarshalActor::<_, Standard<Block>, _, _, _, _, _>::init(
                context.child("marshal"),
                finalizations_by_height,
                finalized_blocks,
                marshal::Config {
                    block_cache: ValueCache::new(NZUsize!(64)),
                    notarization_cache: ValueCache::new(NZUsize!(64)),
                    finalization_cache: ValueCache::new(NZUsize!(64)),
                    provider,
                    epocher: FixedEpocher::new(EPOCH_LENGTH),
                    start: marshal::Start::Genesis(digested(genesis.clone())),
                    partition_prefix: "stable-leader-qmdb-marshal".to_string(),
                    mailbox_size: NZUsize!(64),
                    view_retention: ViewDelta::new(BLOCKS),
                    prunable_items_per_section: NZU64!(64),
                    page_cache: page_cache.clone(),
                    replay_buffer: IO_BUFFER_SIZE,
                    key_write_buffer: IO_BUFFER_SIZE,
                    value_write_buffer: IO_BUFFER_SIZE,
                    block_codec_config: (),
                    max_repair: NZUsize!(64),
                    max_pending_acks: NZUsize!(64),
                    strategy: Sequential,
                },
            )
            .await;
        let (resolver_receiver, _resolver_handler) =
            handler::init(context.child("marshal_resolver"), NZUsize!(8));
        let marshal_actor = marshal_actor.start_unbuffered(
            NoopMarshalApplication,
            (resolver_receiver, fixtures::IgnoreResolver),
        );

        let pending = PendingSyncs::default();
        let delayed = DelayedContext {
            inner: context.child("delayed"),
            pending: pending.clone(),
        };
        let plan = drive_pending_syncs(
            &pending,
            SyncPlan::<
                DelayedContext,
                scheme_mocks::Scheme<ed25519::PublicKey>,
                Standard<Block>,
            >::init(delayed.child("metadata"), "stable-leader-qmdb-stateful", ()),
        )
        .await;
        let mut db_config = qmdb_config("stable-leader-qmdb-stateful", page_cache);
        db_config.log.items_per_blob = NZU64!(1024);
        let publication_context = delayed.child("publication");
        let (snapshot_publisher, _snapshot_subscriber) = Publisher::new(&publication_context);
        let (stateful, mut stateful_mailbox) = StatefulActor::new(
            delayed.child("stateful"),
            StatefulConfig {
                application: App::new(genesis),
                db_config,
                provider: (),
                marshal: (marshal, floor),
                mailbox_size: NZUsize!(64),
                plan,
                resolvers: NoopQmdbResolver,
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                prune_config: None,
                snapshot_publisher,
                strategy: Sequential,
            },
        );
        let stateful_actor = stateful.start();
        let databases = drive_pending_syncs(&pending, stateful_mailbox.subscribe_databases()).await;

        // The actor answers the database subscription from its processing loop, after startup has
        // completed every sync, so the syncs counted once the gate is armed come from finalization.
        assert_eq!(
            pending.starts(),
            pending.completions(),
            "startup must complete every started sync before serving databases",
        );
        assert!(
            pending.lock().is_empty(),
            "startup must leave no parked sync before serving databases",
        );

        // Model storage that is slower than the 10 ms block pace but continues making progress.
        // Every 50 ms, all currently issued low-level syncs are allowed to finish.
        const SYNC_INTERVAL: Duration = Duration::from_millis(50);
        pending.arm();
        let pending_for_flusher = pending.clone();
        let flusher = context.child("slow_qmdb_sync").spawn(move |task_context| async move {
            loop {
                task_context.sleep(SYNC_INTERVAL).await;
                release_pending_syncs(&pending_for_flusher);
            }
        });

        let mut waiters = Vec::with_capacity(BLOCKS as usize);
        for block in &blocks {
            let (acknowledgement, waiter) = Exact::handle();
            let _ = stateful_mailbox.report(marshal::Update::Block(
                digested(block.clone()),
                acknowledgement,
            ));
            waiters.push(waiter);
            context.sleep(BLOCK_INTERVAL).await;
        }

        let expected = <App as Application<DelayedContext>>::sync_targets(
            blocks.last().expect("stable-leader chain is non-empty"),
        );

        // Durability keeps pace with the blocks: every finalization becomes durable within a few
        // sync intervals of the last report, so sync is not serialized per block.
        select! {
            results = futures::future::join_all(waiters) => {
                for result in results {
                    result.expect("stable-leader finalization must become durable");
                }
            },
            _ = context.sleep(Duration::from_millis(500)) => {
                panic!(
                    "stable-leader finalization stalled behind QMDB sync (calls={}, starts={}, entered={}, completions={})",
                    pending.calls(),
                    pending.starts(),
                    pending.entered(),
                    pending.completions(),
                );
            },
        }
        let calls_at_tip = pending.calls();
        assert!(calls_at_tip > 0, "stable-leader run did not start QMDB syncs");
        assert!(
            calls_at_tip < BLOCKS as usize,
            "QMDB durability work was not coalesced (calls={calls_at_tip}, blocks={BLOCKS})",
        );
        let committed = ManagedDb::sync_target(&*databases.read().await.unwrap());
        assert_eq!(committed, expected, "stable-leader QMDB target diverged");

        flusher.abort();
        pending.unblock();
        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

#[test]
fn overlapping_finalizations_complete_on_multi_qmdb() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_multi_chain(&context, 6).await;
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let mut signing_context = context.child("signing");
        let fixture = scheme_mocks::fixture(
            &mut signing_context,
            b"_COMMONWARE_GLUE_MULTI_QMDB_OVERLAPPING_FINALIZATION",
            1,
        );
        let provider = ConstantProvider::new(fixture.schemes[0].clone());
        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(
                "certify-multi-qmdb-marshal",
                "finalizations",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            archive_config(
                "certify-multi-qmdb-marshal",
                "blocks",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize blocks archive");
        let (marshal_actor, marshal, floor) =
            MarshalActor::<_, Standard<MultiBlock>, _, _, _, _, _>::init(
                context.child("marshal"),
                finalizations_by_height,
                finalized_blocks,
                marshal::Config {
                    block_cache: ValueCache::new(NZUsize!(64)),
                    notarization_cache: ValueCache::new(NZUsize!(64)),
                    finalization_cache: ValueCache::new(NZUsize!(64)),
                    provider,
                    epocher: FixedEpocher::new(EPOCH_LENGTH),
                    start: marshal::Start::Genesis(digested(genesis.clone())),
                    partition_prefix: "certify-multi-qmdb-marshal".to_string(),
                    mailbox_size: NZUsize!(8),
                    view_retention: ViewDelta::new(10),
                    prunable_items_per_section: NZU64!(10),
                    page_cache: page_cache.clone(),
                    replay_buffer: IO_BUFFER_SIZE,
                    key_write_buffer: IO_BUFFER_SIZE,
                    value_write_buffer: IO_BUFFER_SIZE,
                    block_codec_config: (),
                    max_repair: NZUsize!(10),
                    max_pending_acks: NZUsize!(1),
                    strategy: Sequential,
                },
            )
            .await;
        let (resolver_receiver, _resolver_handler) =
            handler::init(context.child("marshal_resolver"), NZUsize!(8));
        let marshal_actor = marshal_actor.start_unbuffered(
            NoopMultiMarshalApplication,
            (resolver_receiver, fixtures::IgnoreResolver),
        );

        let application = gated_multi_app(genesis.clone());
        let process_gates = application.process_gates.clone();
        let finalize_gate = application.finalize_gate.clone();
        let plan = SyncPlan::init(
            context.child("plan"),
            "certify-multi-qmdb-stateful".to_string(),
            (),
        )
        .await;
        let publication_context = context.child("publication");
        let (snapshot_publisher, _snapshot_subscriber) = Publisher::new(&publication_context);
        let (stateful, stateful_mailbox) = StatefulActor::new(
            context.child("stateful"),
            StatefulConfig {
                application,
                db_config: multi_qmdb_config("certify-multi-qmdb-stateful", page_cache),
                provider: (),
                marshal: (marshal.clone(), floor),
                mailbox_size: NZUsize!(1),
                plan,
                resolvers: (NoopQmdbResolver, NoopCompactQmdbResolver),
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                prune_config: None,
                snapshot_publisher,
                strategy: Sequential,
            },
        );
        let stateful_actor = stateful.start();
        let databases = stateful_mailbox.subscribe_databases().await;

        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }

        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Cache the batches that will be finalized so the held descendant
        // verification does not own their replay.
        for block in &blocks[..3] {
            let certification = deferred.certify(block.context.round, block.digest()).await;
            assert!(
                certification
                    .await
                    .expect("priming certification result missing"),
            );
        }

        // Park a sibling after it forks batches from genesis. Its execution reads the
        // keyed database, which will have advanced outside those batches' chain.
        let mut sibling = blocks[0].clone();
        sibling.context.round = Round::new(Epoch::zero(), View::new(7));
        let (gate, sibling_started, sibling_release) = application_gate();
        process_gates.lock().push_back(gate);
        let mut verifier = stateful_mailbox.clone();
        let mut losing = Box::pin(verifier.verify(
            (context.child("sibling"), sibling.context.clone()),
            ancestry::from_iter([digested(sibling), digested(genesis)]),
        ));
        assert!(futures::poll!(&mut losing).is_pending());
        sibling_started
            .await
            .expect("the sibling must reach execution");

        // Hold the compatible descendant across the same apply.
        let (gate, process_started, process_release) = application_gate();
        process_gates.lock().push_back(gate);
        let (gate, finalize_started, finalize_release) = application_gate();
        assert!(
            finalize_gate.lock().replace(gate).is_none(),
            "finalization gate already installed",
        );

        let mut certifications = Vec::with_capacity(3);
        for index in [5, 3, 4] {
            let block = &blocks[index];
            certifications.push((
                index,
                deferred.certify(block.context.round, block.digest()).await,
            ));
        }

        // `blocks[4]` and `blocks[5]` need the state of `blocks[3]`, so only `blocks[3]` is
        // processed while the gate holds it.
        process_started
            .await
            .expect("multi-QMDB verification must reach the application gate");
        for (_, certification) in &mut certifications {
            assert!(
                futures::poll!(certification).is_pending(),
                "multi-QMDB certification completed before finalization",
            );
        }

        let mut reporter = stateful_mailbox;
        let mut finalizations = Vec::with_capacity(3);
        let (acknowledgement, waiter) = Exact::handle();
        let _ = reporter.report(marshal::Update::Block(
            digested(blocks[0].clone()),
            acknowledgement,
        ));
        finalizations.push(waiter);
        finalize_started
            .await
            .expect("first multi-QMDB finalization should reach the application gate");
        assert!(
            !process_release.is_closed(),
            "the first finalization must retain descendant processing",
        );

        // The first block is applied, but its hook is still waiting. No later block or
        // archive lookup is needed to reject the stale sibling.
        sibling_release.send(()).unwrap();
        assert!(!losing.await);

        // Finalizations queued behind the active one must not stop descendant processing.
        // Releasing the process gate succeeds only while that processing remains active, so
        // releasing it once every finalization is durable proves none of them stopped it.
        for block in &blocks[1..3] {
            let (acknowledgement, waiter) = Exact::handle();
            let _ = reporter.report(marshal::Update::Block(
                digested(block.clone()),
                acknowledgement,
            ));
            finalizations.push(waiter);
        }
        finalize_release
            .send(())
            .expect("first multi-QMDB finalization should remain active");
        for acknowledgement in futures::future::join_all(finalizations).await {
            acknowledgement.expect("finalized block must become durable");
        }
        process_release
            .send(())
            .expect("descendant processing must remain active across every finalization");
        for (index, certification) in certifications {
            let result = certification
                .await
                .expect("certification must return its result");
            assert!(
                result,
                "multi-QMDB certification {index} must pass after finalization",
            );
        }

        let mut descendant_finalizations = Vec::new();
        for block in &blocks[3..] {
            let (acknowledgement, waiter) = Exact::handle();
            let _ = reporter.report(marshal::Update::Block(
                digested(block.clone()),
                acknowledgement,
            ));
            descendant_finalizations.push(waiter);
        }
        for acknowledgement in futures::future::join_all(descendant_finalizations).await {
            acknowledgement.expect("descendant block must become durable");
        }

        let committed = committed_multi_targets(&databases).await;
        let expected =
            <GatedMultiApp as Application<deterministic::Context>>::sync_targets(&blocks[5]);
        assert_eq!(committed.0, expected.0, "full QMDB target diverged");
        assert_eq!(committed.1, expected.1, "compact QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// The next step when a parked build resumes.
#[derive(Clone, Copy, Debug)]
enum BuildStep {
    Read,
    MerkleizeKeyed,
    MerkleizeCompact,
    Return,
}

/// Gates and observations for a build on real QMDB databases. `R` is the readers type of the
/// database set.
#[derive(Clone)]
struct BuildGates<R> {
    /// Parks the build between two batch reads, while it holds nothing.
    between_reads: Arc<Mutex<Option<ApplicationGate>>>,
    /// Parks the build while it holds a database read guard, as a storage call does while it
    /// runs.
    guarded: Arc<Mutex<Option<ApplicationGate>>>,
    /// Readers the guarded gate takes its guard from, set once the actor hands them out.
    readers: Arc<Mutex<Option<R>>>,
    /// Parks the build after its last batch read and write, before it merkleizes anything.
    before_merkleize: Arc<Mutex<Option<ApplicationGate>>>,
    /// Parks the build after the keyed database merkleized, before the compact database does.
    before_compact_merkleize: Arc<Mutex<Option<ApplicationGate>>>,
    /// Parks the build once the application has merkleized its state, before the build returns.
    merkleized: Arc<Mutex<Option<ApplicationGate>>>,
    /// Whether a build ended with [`ExecutionError::Stale`] from a batch read or a merkleize.
    stale: Arc<AtomicBool>,
    /// Calls to [`Application::process`] that reconstruct a finalized block.
    reconstructions: Arc<AtomicUsize>,
}

impl<R> Default for BuildGates<R> {
    fn default() -> Self {
        Self {
            between_reads: Arc::default(),
            guarded: Arc::default(),
            readers: Arc::default(),
            before_merkleize: Arc::default(),
            before_compact_merkleize: Arc::default(),
            merkleized: Arc::default(),
            stale: Arc::default(),
            reconstructions: Arc::default(),
        }
    }
}

impl<R> BuildGates<R> {
    /// Hold the next build just before `step`.
    fn pause_before(&self, step: BuildStep) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let slot = match step {
            BuildStep::Read => &self.between_reads,
            BuildStep::MerkleizeKeyed => &self.before_merkleize,
            BuildStep::MerkleizeCompact => &self.before_compact_merkleize,
            BuildStep::Return => &self.merkleized,
        };
        let (gate, parked, release) = application_gate();
        slot.lock().replace(gate);
        (parked, release)
    }

    /// Parks on the gate in `slot`, if one is installed, consuming it.
    async fn park(slot: &Mutex<Option<ApplicationGate>>) {
        let gate = slot.lock().take();
        if let Some(mut gate) = gate {
            let _ = gate.started.send(());
            let _ = (&mut gate.release).await;
        }
    }

    /// Records a build that `result` shows was refused by storage.
    fn observe<T>(&self, result: &Result<T, ExecutionError>) {
        if matches!(result, Err(ExecutionError::Stale)) {
            self.stale.store(true, Ordering::SeqCst);
        }
    }
}

type SingleReaders =
    <SingleDatabaseSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::Readers;

/// The single-database application with [`BuildGates`] on its builds.
#[derive(Clone)]
struct GatedSingleApp {
    inner: App,
    build: BuildGates<SingleReaders>,
}

impl Application<deterministic::Context> for GatedSingleApp {
    type Verifier = <App as Application<deterministic::Context>>::Verifier;
    type Context = <App as Application<deterministic::Context>>::Context;
    type Block = Block;
    type Databases = SingleDatabaseSet<deterministic::Context>;
    type Captured = <App as Application<deterministic::Context>>::Captured;
    type Provider = ();
    type Input = ();

    async fn genesis(&mut self) -> Self::Block {
        <App as Application<deterministic::Context>>::genesis(&mut self.inner).await
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<deterministic::Context>>::Unmerkleized,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
        let mut ancestry = Box::pin(ancestry);
        let Some(parent) = ancestry.next().await else {
            return Ok(None);
        };
        if self.build.between_reads.lock().is_some() {
            // The first batch read. The execution reads the same key again once released.
            batches.get(&Sha256::hash(&[b"counter"])).await?;
            BuildGates::<SingleReaders>::park(&self.build.between_reads).await;
        }
        let height = parent.inner().height.next();
        let merkleized = App::execute_with(
            height,
            batches,
            BuildGates::<SingleReaders>::park(&self.build.before_merkleize),
        )
        .await;
        self.build.observe(&merkleized);
        let merkleized = merkleized?;
        let block = Block {
            context: context.1,
            parent: parent.digest(),
            height,
            state_root: merkleized.root(),
            range: merkleized.target().range,
        };
        Ok(Some(Proposed { block, merkleized }))
    }

    async fn process(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<deterministic::Context>>::Unmerkleized,
        finality: Finality,
    ) -> Result<
        Option<<Self::Databases as DatabaseSet<deterministic::Context>>::Merkleized>,
        ExecutionError,
    > {
        if finality == Finality::Finalized {
            self.build.reconstructions.fetch_add(1, Ordering::SeqCst);
        }
        <App as Application<deterministic::Context>>::process(
            &mut self.inner,
            context,
            ancestry,
            batches,
            finality,
        )
        .await
    }

    async fn capture(
        &mut self,
        context: (deterministic::Context, Self::Context),
        block: &Self::Block,
        batches: &<Self::Databases as DatabaseSet<deterministic::Context>>::Merkleized,
        readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
    ) -> Self::Captured {
        <App as Application<deterministic::Context>>::capture(
            &mut self.inner,
            context,
            block,
            batches,
            readers,
        )
        .await
    }

    async fn finalized(
        &mut self,
        context: (deterministic::Context, Self::Context),
        block: &Self::Block,
        captured: Self::Captured,
        readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
    ) {
        <App as Application<deterministic::Context>>::finalized(
            &mut self.inner,
            context,
            block,
            captured,
            readers,
        )
        .await;
    }

    fn sync_targets(
        block: &Self::Block,
    ) -> <Self::Databases as DatabaseSet<deterministic::Context>>::SyncTargets {
        <App as Application<deterministic::Context>>::sync_targets(block)
    }
}

/// Returns the consensus context of a build on `parent` at `view`.
fn build_context(
    parent: (View, sha256::Digest),
    view: u64,
) -> Context<sha256::Digest, ed25519::PublicKey> {
    Context {
        round: Round::new(Epoch::zero(), View::new(view)),
        leader: ed25519::PrivateKey::from_seed(0).public_key(),
        parent,
    }
}

/// Reports `block` to the actor as finalized and waits until it is durable and acknowledged.
async fn finalize_durably<B>(reporter: &mut impl Reporter<Activity = marshal::Update<B>>, block: &B)
where
    B: commonware_consensus::Block,
{
    let (acknowledgement, waiter) = Exact::handle();
    let _ = reporter.report(marshal::Update::Block(
        digested(block.clone()),
        acknowledgement,
    ));
    waiter.await.expect("finalized block must become durable");
}

/// Starts a marshal and a stateful actor over real QMDB databases. The `@start` arm lets
/// restarts reuse the signing fixture and deliver blocks to the application. Returns the marshal
/// actor's handle, the marshal mailbox, the stateful actor's handle, the stateful mailbox, and
/// guards that must outlive the test body.
macro_rules! start_qmdb_node {
    (
        $context:expr, $prefix:literal, $namespace:literal, $block:ty, $genesis:expr,
        $reporter:expr, $($rest:tt)*
    ) => {{
        let mut signing_context = $context.child("signing");
        let fixture = scheme_mocks::fixture(&mut signing_context, $namespace, 1);
        start_qmdb_node!(
            @start $context, $prefix, fixture, $block, $genesis, |_| $reporter, $($rest)*
        )
    }};
    (
        @start $context:expr,
        $prefix:literal,
        $fixture:ident,
        $block:ty,
        $genesis:expr,
        $reporter:expr,
        $application:expr,
        $db_config:path,
        $resolvers:expr,
        $prune_config:expr $(,)?
    ) => {{
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let provider = ConstantProvider::new($fixture.schemes[0].clone());
        let finalizations_by_height = prunable::Archive::init(
            $context.child("finalizations_by_height"),
            archive_config(
                concat!($prefix, "-marshal"),
                "finalizations",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = prunable::Archive::init(
            $context.child("finalized_blocks"),
            archive_config(
                concat!($prefix, "-marshal"),
                "blocks",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize blocks archive");
        let (marshal_actor, marshal, floor) =
            MarshalActor::<_, Standard<$block>, _, _, _, _, _>::init(
                $context.child("marshal"),
                finalizations_by_height,
                finalized_blocks,
                marshal::Config {
                    block_cache: ValueCache::new(NZUsize!(64)),
                    notarization_cache: ValueCache::new(NZUsize!(64)),
                    finalization_cache: ValueCache::new(NZUsize!(64)),
                    provider,
                    epocher: FixedEpocher::new(EPOCH_LENGTH),
                    start: marshal::Start::Genesis(digested($genesis)),
                    partition_prefix: concat!($prefix, "-marshal").to_string(),
                    mailbox_size: NZUsize!(8),
                    view_retention: ViewDelta::new(10),
                    prunable_items_per_section: NZU64!(10),
                    page_cache: page_cache.clone(),
                    replay_buffer: IO_BUFFER_SIZE,
                    key_write_buffer: IO_BUFFER_SIZE,
                    value_write_buffer: IO_BUFFER_SIZE,
                    block_codec_config: (),
                    max_repair: NZUsize!(10),
                    max_pending_acks: NZUsize!(1),
                    strategy: Sequential,
                },
            )
            .await;
        let (resolver_receiver, resolver_handler) =
            handler::init($context.child("marshal_resolver"), NZUsize!(8));
        let plan = SyncPlan::init(
            $context.child("plan"),
            concat!($prefix, "-stateful").to_string(),
            (),
        )
        .await;
        let publication_context = $context.child("publication");
        let (snapshot_publisher, snapshot_subscriber) = Publisher::new(&publication_context);
        let (stateful, stateful_mailbox) = StatefulActor::new(
            $context.child("stateful"),
            StatefulConfig {
                application: $application,
                db_config: $db_config(concat!($prefix, "-stateful"), page_cache),
                provider: (),
                marshal: (marshal.clone(), floor),
                mailbox_size: NZUsize!(1),
                plan,
                resolvers: $resolvers,
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                prune_config: $prune_config,
                snapshot_publisher,
                strategy: Sequential,
            },
        );
        let marshal_actor = marshal_actor.start_unbuffered(
            ($reporter)(stateful_mailbox.clone()),
            (resolver_receiver, fixtures::IgnoreResolver),
        );
        let stateful_actor = stateful.start();
        (
            marshal_actor,
            marshal,
            stateful_actor,
            stateful_mailbox,
            (resolver_handler, snapshot_subscriber),
        )
    }};
}

mod parents;

/// A build on the applied QMDB state loses its branch while parked. Storage
/// reports stale execution when the build resumes and the proposal declines.
#[rstest]
#[case::read(BuildStep::Read)]
#[case::merkleize(BuildStep::MerkleizeKeyed)]
fn build_on_losing_branch_goes_stale_on_qmdb(#[case] step: BuildStep) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_chain(&context, 1).await;
        let build = BuildGates::default();
        let application = GatedSingleApp {
            inner: App::new(genesis.clone()),
            build: build.clone(),
        };
        let (marshal_actor, marshal, stateful_actor, stateful_mailbox, _guards) = start_qmdb_node!(
            context,
            "stale-build-qmdb",
            b"_COMMONWARE_GLUE_QMDB_STALE_BUILD",
            Block,
            genesis.clone(),
            NoopMarshalApplication,
            application,
            qmdb_config,
            NoopQmdbResolver,
            None,
        );
        let databases = stateful_mailbox.subscribe_databases().await;
        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }

        // Park a build on genesis, a sibling of the first block.
        let (parked, release) = build.pause_before(step);
        let mut proposer = stateful_mailbox.clone();
        let mut proposal = Box::pin(proposer.propose(
            (
                context.child("propose"),
                build_context((genesis.context.round.view(), genesis.digest()), 9),
            ),
            ancestry::from_iter([digested(genesis)]),
            (),
        ));
        assert!(futures::poll!(&mut proposal).is_pending());
        parked.await.expect("the build must reach its gate");
        assert!(!build.stale.load(Ordering::SeqCst));

        // The first block is finalized and durable while the build is parked.
        let mut reporter = stateful_mailbox;
        finalize_durably(&mut reporter, &blocks[0]).await;

        // The refusal comes from storage before cache admission.
        release.send(()).expect("the build must still be parked");
        assert!(
            proposal.await.is_none(),
            "a build on a losing branch must decline",
        );
        assert!(
            build.stale.load(Ordering::SeqCst),
            "the build must fail on its batches",
        );

        let committed = ManagedDb::sync_target(&*databases.read().await.unwrap());
        let expected = <App as Application<deterministic::Context>>::sync_targets(&blocks[0]);
        assert_eq!(committed, expected, "QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// Apply the parent between two reads on the same keyed QMDB batch. The build must finish with the
/// same state as a fresh execution and finalization must reuse that state.
#[test]
fn build_completes_across_parent_finalization_on_qmdb() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_chain(&context, 3).await;
        let build = BuildGates::default();
        let application = GatedSingleApp {
            inner: App::new(genesis.clone()),
            build: build.clone(),
        };
        let (marshal_actor, marshal, stateful_actor, stateful_mailbox, _guards) = start_qmdb_node!(
            context,
            "parent-build-qmdb",
            b"_COMMONWARE_GLUE_QMDB_PARENT_BUILD",
            Block,
            genesis,
            NoopMarshalApplication,
            application,
            qmdb_config,
            NoopQmdbResolver,
            None,
        );
        let databases = stateful_mailbox.subscribe_databases().await;
        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }
        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Cache the states of the first two blocks. The build forks from the second.
        for block in &blocks[..2] {
            let certification = deferred.certify(block.context.round, block.digest()).await;
            assert!(
                certification
                    .await
                    .expect("certification must return a verdict"),
            );
        }

        // A build of the third block parks between two batch reads.
        let (gate, parked, release) = application_gate();
        build.between_reads.lock().replace(gate);
        let mut proposer = stateful_mailbox.clone();
        let mut proposal = Box::pin(proposer.propose(
            (context.child("propose"), blocks[2].context.clone()),
            ancestry::from_iter([digested(blocks[1].clone())]),
            (),
        ));
        assert!(futures::poll!(&mut proposal).is_pending());
        parked
            .await
            .expect("the build must park after its first read");

        // The build's ancestors, its parent last, are finalized and durable while it is parked.
        let mut reporter = stateful_mailbox;
        for block in &blocks[..2] {
            finalize_durably(&mut reporter, block).await;
        }

        // The same block executed afresh on the applied state.
        let fresh =
            App::execute(
                blocks[2].height,
                <SingleDatabaseSet<deterministic::Context> as DatabaseSet<
                    deterministic::Context,
                >>::new_batches(&databases)
                .await
                .unwrap(),
            )
            .await
            .unwrap();

        // The released build finishes on the batches it forked before the finalizations.
        release.send(()).expect("the build must still be parked");
        let built = proposal
            .await
            .expect("the build must complete on its finalized parent");
        assert!(!build.stale.load(Ordering::SeqCst));
        assert_eq!(built.digest(), blocks[2].digest());
        assert_eq!(built.inner().state_root, fresh.root());
        drop(fresh);

        // The built block applies as finalized from the cached state, without a reconstruction.
        finalize_durably(&mut reporter, &blocks[2]).await;
        assert_eq!(
            build.reconstructions.load(Ordering::SeqCst),
            0,
            "finalization must reuse the cached state",
        );
        let committed = ManagedDb::sync_target(&*databases.read().await.unwrap());
        let expected = <App as Application<deterministic::Context>>::sync_targets(&blocks[2]);
        assert_eq!(committed, expected, "QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// Returns the multi-database application with no gate installed.
fn gated_multi_app(genesis: MultiBlock) -> GatedMultiApp {
    GatedMultiApp {
        inner: MultiApp::new(genesis),
        writes: BTreeMap::new(),
        process_gates: Arc::default(),
        finalize_gate: Arc::default(),
        build: BuildGates::default(),
    }
}

/// A build forks from a pending parent, then loses its branch after the parent
/// is applied. Each database must detect staleness on its remaining work.
#[rstest]
#[case::read(BuildStep::Read)]
#[case::keyed(BuildStep::MerkleizeKeyed)]
#[case::compact(BuildStep::MerkleizeCompact)]
fn build_on_losing_branch_goes_stale_on_multi_qmdb(#[case] step: BuildStep) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_multi_chain(&context, 2).await;
        let application = gated_multi_app(genesis.clone());
        let build = application.build.clone();
        let (marshal_actor, marshal, stateful_actor, stateful_mailbox, _guards) = start_qmdb_node!(
            context,
            "stale-build-multi-qmdb",
            b"_COMMONWARE_GLUE_MULTI_QMDB_STALE_BUILD",
            MultiBlock,
            genesis,
            NoopMultiMarshalApplication,
            application,
            multi_qmdb_config,
            (NoopQmdbResolver, NoopCompactQmdbResolver),
            None,
        );
        let databases = stateful_mailbox.subscribe_databases().await;
        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }
        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Cache both blocks' states. The build forks from the first.
        for block in &blocks {
            let certification = deferred.certify(block.context.round, block.digest()).await;
            assert!(
                certification
                    .await
                    .expect("certification must return a verdict"),
            );
        }

        // Park a build on the first block, a sibling of the second.
        let (parked, release) = build.pause_before(step);
        let mut proposer = stateful_mailbox.clone();
        let mut proposal = Box::pin(proposer.propose(
            (
                context.child("propose"),
                build_context((blocks[0].context.round.view(), blocks[0].digest()), 9),
            ),
            ancestry::from_iter([digested(blocks[0].clone())]),
            (),
        ));
        assert!(futures::poll!(&mut proposal).is_pending());
        parked.await.expect("the build must reach its gate");
        assert!(!build.stale.load(Ordering::SeqCst));

        // Both blocks are finalized and durable while the build is parked.
        let mut reporter = stateful_mailbox;
        for block in &blocks {
            finalize_durably(&mut reporter, block).await;
        }

        // The refusal comes from storage before cache admission.
        release.send(()).expect("the build must still be parked");
        assert!(
            proposal.await.is_none(),
            "a build on a losing branch must decline",
        );
        assert!(
            build.stale.load(Ordering::SeqCst),
            "the build must fail on its batches",
        );

        let committed = committed_multi_targets(&databases).await;
        let expected =
            <GatedMultiApp as Application<deterministic::Context>>::sync_targets(&blocks[1]);
        assert_eq!(committed.0, expected.0, "full QMDB target diverged");
        assert_eq!(committed.1, expected.1, "compact QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// The build finishes merkleization before its branch loses, so both databases accept its batches.
/// After finalizing the parent and a competing child, the cache must reject the completed build.
#[test]
fn build_merkleized_before_losing_is_refused_by_the_cache_on_multi_qmdb() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_multi_chain(&context, 3).await;
        let application = gated_multi_app(genesis.clone());
        let build = application.build.clone();
        let (marshal_actor, marshal, stateful_actor, stateful_mailbox, _guards) = start_qmdb_node!(
            context,
            "refused-build-multi-qmdb",
            b"_COMMONWARE_GLUE_MULTI_QMDB_REFUSED_BUILD",
            MultiBlock,
            genesis,
            NoopMultiMarshalApplication,
            application,
            multi_qmdb_config,
            (NoopQmdbResolver, NoopCompactQmdbResolver),
            None,
        );
        let databases = stateful_mailbox.subscribe_databases().await;
        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }
        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Cache every block's state. The build forks from the first.
        for block in &blocks {
            let certification = deferred.certify(block.context.round, block.digest()).await;
            assert!(
                certification
                    .await
                    .expect("certification must return a verdict"),
            );
        }

        // A build on the first block, a sibling of the second, merkleizes its state and parks.
        let (parked, release) = build.pause_before(BuildStep::Return);
        let mut proposer = stateful_mailbox.clone();
        let mut proposal = Box::pin(proposer.propose(
            (
                context.child("propose"),
                build_context((blocks[0].context.round.view(), blocks[0].digest()), 9),
            ),
            ancestry::from_iter([digested(blocks[0].clone())]),
            (),
        ));
        assert!(futures::poll!(&mut proposal).is_pending());
        parked
            .await
            .expect("the build must park after its merkleization");
        assert!(!build.stale.load(Ordering::SeqCst));

        // The first two blocks are finalized and durable while the build is parked.
        let mut reporter = stateful_mailbox;
        for block in &blocks[..2] {
            finalize_durably(&mut reporter, block).await;
        }

        // The released build returns its block and state, which the cache refuses.
        release.send(()).expect("the build must still be parked");
        assert!(
            proposal.await.is_none(),
            "a build on a losing branch must decline",
        );
        assert!(
            !build.stale.load(Ordering::SeqCst),
            "the build must not have failed on its batches",
        );

        // The winning branch can still finalize its next block from cached state.
        finalize_durably(&mut reporter, &blocks[2]).await;
        assert_eq!(
            build.reconstructions.load(Ordering::SeqCst),
            0,
            "the cached state of the winning branch must survive",
        );
        let committed = committed_multi_targets(&databases).await;
        let expected =
            <GatedMultiApp as Application<deterministic::Context>>::sync_targets(&blocks[2]);
        assert_eq!(committed.0, expected.0, "full QMDB target diverged");
        assert_eq!(committed.1, expected.1, "compact QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// Apply the parent between two reads on the same full and compact QMDB batches. The build must
/// match a fresh execution and finalization must reuse its cached state.
#[test]
fn build_completes_across_parent_finalization_on_multi_qmdb() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_multi_chain(&context, 4).await;
        let application = gated_multi_app(genesis.clone());
        let build = application.build.clone();
        let (marshal_actor, marshal, stateful_actor, stateful_mailbox, _guards) = start_qmdb_node!(
            context,
            "parent-build-multi-qmdb",
            b"_COMMONWARE_GLUE_MULTI_QMDB_PARENT_BUILD",
            MultiBlock,
            genesis,
            NoopMultiMarshalApplication,
            application,
            multi_qmdb_config,
            (NoopQmdbResolver, NoopCompactQmdbResolver),
            None,
        );
        let databases = stateful_mailbox.subscribe_databases().await;
        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }
        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Cache the states of the first three blocks. The build forks from the third.
        for block in &blocks[..3] {
            let certification = deferred.certify(block.context.round, block.digest()).await;
            assert!(
                certification
                    .await
                    .expect("certification must return a verdict"),
            );
        }

        // A build of the fourth block parks between two batch reads.
        let (gate, parked, release) = application_gate();
        build.between_reads.lock().replace(gate);
        let mut proposer = stateful_mailbox.clone();
        let mut proposal = Box::pin(proposer.propose(
            (context.child("propose"), blocks[3].context.clone()),
            ancestry::from_iter([digested(blocks[2].clone())]),
            (),
        ));
        assert!(futures::poll!(&mut proposal).is_pending());
        parked
            .await
            .expect("the build must park after its first read");

        // The build's ancestors, its parent last, are finalized and durable while it is parked.
        let mut reporter = stateful_mailbox;
        for block in &blocks[..3] {
            finalize_durably(&mut reporter, block).await;
        }

        // The same block executed afresh on the applied state.
        let fresh = MultiApp::execute(
            blocks[3].height,
            <MultiDatabaseSet<deterministic::Context> as DatabaseSet<
                deterministic::Context,
            >>::new_batches(&databases)
            .await
            .unwrap(),
        )
        .await
        .unwrap();

        // The released build finishes on the batches it forked before the finalizations.
        release.send(()).expect("the build must still be parked");
        let built = proposal
            .await
            .expect("the build must complete on its finalized parent");
        assert!(!build.stale.load(Ordering::SeqCst));
        assert_eq!(built.digest(), blocks[3].digest());
        assert_eq!(built.inner().root_a, fresh.0.root());
        assert_eq!(built.inner().root_b, fresh.1.root());
        drop(fresh);

        // The built block applies as finalized from the cached state, without a reconstruction.
        finalize_durably(&mut reporter, &blocks[3]).await;
        assert_eq!(
            build.reconstructions.load(Ordering::SeqCst),
            0,
            "finalization must reuse the cached state",
        );
        let committed = committed_multi_targets(&databases).await;
        let expected =
            <GatedMultiApp as Application<deterministic::Context>>::sync_targets(&blocks[3]);
        assert_eq!(committed.0, expected.0, "full QMDB target diverged");
        assert_eq!(committed.1, expected.1, "compact QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// A build holds a read guard across the start of finalization. On both full and compact QMDBs,
/// apply waits for the guard and then proceeds while the build is still parked. The build's parent
/// determines whether the result is usable.
#[rstest]
#[case::competing_block(false)]
#[case::own_parent(true)]
fn apply_waits_for_a_read_guard_held_by_a_build_on_multi_qmdb(#[case] parent_finalized: bool) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_multi_chain(&context, 2).await;
        let application = gated_multi_app(genesis.clone());
        let build = application.build.clone();
        let finalize_gate = application.finalize_gate.clone();
        let (marshal_actor, marshal, stateful_actor, stateful_mailbox, _guards) = start_qmdb_node!(
            context,
            "storage-call-multi-qmdb",
            b"_COMMONWARE_GLUE_MULTI_QMDB_STORAGE_CALL",
            MultiBlock,
            genesis.clone(),
            NoopMultiMarshalApplication,
            application,
            multi_qmdb_config,
            (NoopQmdbResolver, NoopCompactQmdbResolver),
            None,
        );
        let databases = stateful_mailbox.subscribe_databases().await;
        build.readers.lock().replace(databases.clone());
        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }
        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Cache the first block's state.
        let certification = deferred
            .certify(blocks[0].context.round, blocks[0].digest())
            .await;
        assert!(
            certification
                .await
                .expect("certification must return a verdict"),
        );

        // The build is the second block when its own parent is finalized, and a sibling of the
        // first block otherwise. It takes its read guard.
        let (gate, guarded, unguard) = application_gate();
        build.guarded.lock().replace(gate);
        let (gate, parked, release) = application_gate();
        build.between_reads.lock().replace(gate);
        let (gate, applied, resume) = application_gate();
        finalize_gate.lock().replace(gate);
        let (parent, build_context) = if parent_finalized {
            (blocks[0].clone(), blocks[1].context.clone())
        } else {
            (
                genesis.clone(),
                build_context((genesis.context.round.view(), genesis.digest()), 9),
            )
        };
        let mut proposer = stateful_mailbox.clone();
        let mut proposal = Box::pin(proposer.propose(
            (context.child("propose"), build_context),
            ancestry::from_iter([digested(parent)]),
            (),
        ));
        assert!(futures::poll!(&mut proposal).is_pending());
        guarded.await.expect("the build must take its read guard");

        // The first block is finalized. Its apply needs the database the build holds a guard on.
        let mut reporter = stateful_mailbox;
        let (acknowledgement, finalized) = Exact::handle();
        let _ = reporter.report(marshal::Update::Block(
            digested(blocks[0].clone()),
            acknowledgement,
        ));

        // A read guard is granted at once unless a mutation waits, so the first read that
        // queues shows that the apply is waiting for the build's guard.
        loop {
            let mut probe = Box::pin(databases.0.read());
            if futures::poll!(&mut probe).is_pending() {
                break;
            }
            drop(probe);
            reschedule().await;
        }

        // The guard drops. The block applies while the build is parked again, holding nothing.
        unguard
            .send(())
            .expect("the build must still hold its guard");
        parked
            .await
            .expect("the build must continue to its next read");
        applied
            .await
            .expect("the block must apply once the guard drops");
        resume
            .send(())
            .expect("the finalization must remain active");
        finalized
            .await
            .expect("the block must become durable during the build");

        // The released build ends as its branch decides.
        release.send(()).expect("the build must still be parked");
        let built = proposal.await;
        if parent_finalized {
            let built = built.expect("the build must complete on its finalized parent");
            assert_eq!(built.digest(), blocks[1].digest());
            assert!(!build.stale.load(Ordering::SeqCst));
        } else {
            assert!(built.is_none(), "a build on a losing branch must decline");
            assert!(
                build.stale.load(Ordering::SeqCst),
                "the build must fail on its batches",
            );
        }

        let committed = committed_multi_targets(&databases).await;
        let expected =
            <GatedMultiApp as Application<deterministic::Context>>::sync_targets(&blocks[0]);
        assert_eq!(committed.0, expected.0, "full QMDB target diverged");
        assert_eq!(committed.1, expected.1, "compact QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// A build on the finalized tip must survive pruning on both databases. It finishes on the original
/// batches and finalization reuses the cached result.
#[test]
fn build_completes_across_prune_on_multi_qmdb() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_multi_chain(&context, 5).await;
        let application = gated_multi_app(genesis.clone());
        let build = application.build.clone();
        let (marshal_actor, marshal, stateful_actor, stateful_mailbox, _guards) = start_qmdb_node!(
            context,
            "prune-build-multi-qmdb",
            b"_COMMONWARE_GLUE_MULTI_QMDB_PRUNE_BUILD",
            MultiBlock,
            genesis,
            NoopMultiMarshalApplication,
            application,
            multi_qmdb_config,
            (NoopQmdbResolver, NoopCompactQmdbResolver),
            // The first prune runs at block 4 and targets block 3's floor, which crosses the
            // full QMDB's first journal blob.
            Some(PruneConfig {
                maintenance_interval: NZUsize!(1),
                retained_marshal_blocks: 2,
                retained_qmdb_blocks: 0,
            }),
        );
        let databases = stateful_mailbox.subscribe_databases().await;
        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }
        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Cache the states of the first four blocks. The build forks from the fourth.
        for block in &blocks[..4] {
            let certification = deferred.certify(block.context.round, block.digest()).await;
            assert!(
                certification
                    .await
                    .expect("certification must return a verdict"),
            );
        }

        // A build of the fifth block parks between two batch reads.
        let (gate, parked, release) = application_gate();
        build.between_reads.lock().replace(gate);
        let mut proposer = stateful_mailbox.clone();
        let mut proposal = Box::pin(proposer.propose(
            (context.child("propose"), blocks[4].context.clone()),
            ancestry::from_iter([digested(blocks[3].clone())]),
            (),
        ));
        assert!(futures::poll!(&mut proposal).is_pending());
        parked
            .await
            .expect("the build must park after its first read");

        // Four blocks are finalized and durable, and the prune that follows the fourth discards
        // history, all while the build is parked.
        let mut reporter = stateful_mailbox;
        for block in &blocks[..4] {
            finalize_durably(&mut reporter, block).await;
        }
        while databases.0.read().await.unwrap().bounds().start == mmr::Location::new(0) {
            reschedule().await;
        }

        // The released build finishes on the batches it forked before the prune.
        release.send(()).expect("the build must still be parked");
        let built = proposal
            .await
            .expect("the build must complete across the prune");
        assert!(!build.stale.load(Ordering::SeqCst));
        assert_eq!(built.digest(), blocks[4].digest());

        // The built block applies as finalized from the cached state, without a reconstruction.
        finalize_durably(&mut reporter, &blocks[4]).await;
        assert_eq!(
            build.reconstructions.load(Ordering::SeqCst),
            0,
            "finalization must reuse the cached state",
        );
        let committed = committed_multi_targets(&databases).await;
        let expected =
            <GatedMultiApp as Application<deterministic::Context>>::sync_targets(&blocks[4]);
        assert_eq!(committed.0, expected.0, "full QMDB target diverged");
        assert_eq!(committed.1, expected.1, "compact QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// A prune waits for a held read guard, not for a verification in flight. The verification
/// keeps running across the prune and processes its block once.
#[test]
fn pruning_waits_for_held_reader_on_real_qmdbs() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (genesis, blocks) = build_multi_chain(&context, 5).await;
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let mut signing_context = context.child("signing");
        let fixture = scheme_mocks::fixture(
            &mut signing_context,
            b"_COMMONWARE_GLUE_MULTI_QMDB_PRUNE_OVERLAP",
            1,
        );
        let provider = ConstantProvider::new(fixture.schemes[0].clone());
        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(
                "prune-overlap-multi-qmdb-marshal",
                "finalizations",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            archive_config(
                "prune-overlap-multi-qmdb-marshal",
                "blocks",
                page_cache.clone(),
                (),
            ),
        )
        .await
        .expect("failed to initialize blocks archive");
        let (marshal_actor, marshal, floor) =
            MarshalActor::<_, Standard<MultiBlock>, _, _, _, _, _>::init(
                context.child("marshal"),
                finalizations_by_height,
                finalized_blocks,
                marshal::Config {
                    block_cache: ValueCache::new(NZUsize!(64)),
                    notarization_cache: ValueCache::new(NZUsize!(64)),
                    finalization_cache: ValueCache::new(NZUsize!(64)),
                    provider,
                    epocher: FixedEpocher::new(EPOCH_LENGTH),
                    start: marshal::Start::Genesis(digested(genesis.clone())),
                    partition_prefix: "prune-overlap-multi-qmdb-marshal".to_string(),
                    mailbox_size: NZUsize!(8),
                    view_retention: ViewDelta::new(10),
                    prunable_items_per_section: NZU64!(10),
                    page_cache: page_cache.clone(),
                    replay_buffer: IO_BUFFER_SIZE,
                    key_write_buffer: IO_BUFFER_SIZE,
                    value_write_buffer: IO_BUFFER_SIZE,
                    block_codec_config: (),
                    max_repair: NZUsize!(10),
                    max_pending_acks: NZUsize!(1),
                    strategy: Sequential,
                },
            )
            .await;
        let (resolver_receiver, _resolver_handler) =
            handler::init(context.child("marshal_resolver"), NZUsize!(8));
        let marshal_actor = marshal_actor.start_unbuffered(
            NoopMultiMarshalApplication,
            (resolver_receiver, fixtures::IgnoreResolver),
        );

        let application = gated_multi_app(genesis);
        let process_gates = application.process_gates.clone();
        let finalize_gate = application.finalize_gate.clone();
        let plan = SyncPlan::init(
            context.child("plan"),
            "prune-overlap-multi-qmdb-stateful".to_string(),
            (),
        )
        .await;
        let publication_context = context.child("publication");
        let (snapshot_publisher, _snapshot_subscriber) = Publisher::new(&publication_context);
        let (stateful, stateful_mailbox) = StatefulActor::new(
            context.child("stateful"),
            StatefulConfig {
                application,
                db_config: multi_qmdb_config("prune-overlap-multi-qmdb-stateful", page_cache),
                provider: (),
                marshal: (marshal.clone(), floor),
                mailbox_size: NZUsize!(1),
                plan,
                resolvers: (NoopQmdbResolver, NoopCompactQmdbResolver),
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(1),
                    apply_batch_size: NZU64!(1),
                    max_outstanding_requests: NZUsize!(1),
                },
                // The first prune runs at block 4 and targets block 3's floor,
                // which crosses the full QMDB's first journal blob.
                prune_config: Some(PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 2,
                    retained_qmdb_blocks: 0,
                }),
                snapshot_publisher,
                strategy: Sequential,
            },
        );
        let stateful_actor = stateful.start();
        let databases = stateful_mailbox.subscribe_databases().await;

        for block in &blocks {
            assert!(
                marshal
                    .verified(block.context.round, digested(block.clone()))
                    .await
            );
        }

        let mut deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal,
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Keep the first four batches available so the verification of block 5 executes
        // only block 5.
        for block in &blocks[..4] {
            let certification = deferred.certify(block.context.round, block.digest()).await;
            assert!(
                certification
                    .await
                    .expect("priming certification result missing"),
            );
        }

        let mut reporter = stateful_mailbox;
        for block in &blocks[..3] {
            let (acknowledgement, waiter) = Exact::handle();
            let _ = reporter.report(marshal::Update::Block(
                digested(block.clone()),
                acknowledgement,
            ));
            waiter
                .await
                .expect("priming finalization must become durable");
        }

        let expected_floor = *blocks[2].range_a.start();
        assert!(
            expected_floor > mmr::Location::new(0),
            "the prune target must discard real QMDB history",
        );

        // Hold block 5's execution and block 4's finalization. A second execution gate detects
        // any repeated processing of block 5.
        let (first_gate, first_started, first_release) = application_gate();
        let (duplicate_gate, mut duplicate_started, _duplicate_release) = application_gate();
        process_gates.lock().extend([first_gate, duplicate_gate]);
        let (gate, finalize_started, finalize_release) = application_gate();
        assert!(
            finalize_gate.lock().replace(gate).is_none(),
            "finalization gate already installed",
        );

        let block = &blocks[4];
        let mut certification = deferred.certify(block.context.round, block.digest()).await;
        first_started
            .await
            .expect("verification should start before pruning");
        assert!(
            futures::poll!(&mut certification).is_pending(),
            "verification completed before pruning",
        );

        let (acknowledgement, finalized) = Exact::handle();
        let _ = reporter.report(marshal::Update::Block(
            digested(blocks[3].clone()),
            acknowledgement,
        ));
        finalize_started
            .await
            .expect("block 4 finalization should reach the application gate");
        assert!(
            !first_release.is_closed(),
            "same-branch finalization should retain verification",
        );

        // A prune takes the write side of each database, so it waits for this reader before
        // removing history. It does not wait for the gated verification.
        let full_database = databases.0.read().await.unwrap();
        let before_prune = full_database.bounds();
        assert_eq!(
            before_prune.start,
            mmr::Location::new(0),
            "QMDB pruned before the configured retention window filled",
        );
        finalize_release
            .send(())
            .expect("block 4 finalization should remain active");

        // Block 4's acknowledgement follows its durability barrier, after which the prune is the
        // actor's next step. The held reader keeps the prune from running, and the gated
        // verification stays alive.
        finalized
            .await
            .expect("block 4 finalization must become durable");
        assert!(
            !first_release.is_closed(),
            "pruning must keep active execution alive",
        );
        assert_eq!(
            full_database.bounds(),
            before_prune,
            "QMDB history must remain available while its reader is held",
        );
        assert!(
            futures::poll!(&mut certification).is_pending(),
            "verification must wait for its execution",
        );

        // Release just the guard. A new read queues behind the pending prune.
        drop(full_database);
        let after_prune = databases.0.read().await.unwrap().bounds();
        assert!(
            after_prune.start > before_prune.start,
            "the full QMDB must discard history at the scheduled prune",
        );
        assert!(
            after_prune.start <= expected_floor,
            "the full QMDB must retain history at the requested floor",
        );
        assert_eq!(
            after_prune.end, before_prune.end,
            "pruning must preserve the full QMDB tip",
        );

        // The history moved while the verification was still waiting.
        assert!(!first_release.is_closed());
        first_release
            .send(())
            .expect("execution must remain active until released");

        select! {
            result = certification => {
                assert!(result.expect("certification must return its result"));
            },
            _ = &mut duplicate_started => {
                panic!("block 5 must be processed only once across pruning");
            },
        }

        let committed = committed_multi_targets(&databases).await;
        let expected =
            <GatedMultiApp as Application<deterministic::Context>>::sync_targets(&blocks[3]);
        assert_eq!(committed.0, expected.0, "full QMDB target diverged");
        assert_eq!(committed.1, expected.1, "compact QMDB target diverged");

        stateful_actor.abort();
        marshal_actor.abort();
        let _ = stateful_actor.await;
        let _ = marshal_actor.await;
    });
}

/// QMDB staleness maps to [`ExecutionError::Stale`], refusals that depend only on the block to
/// [`ExecutionError::Invalid`], and every other failure to [`ExecutionError::Fatal`].
#[test]
fn qmdb_errors_map_to_execution_errors() {
    use commonware_storage::{mmr, qmdb};
    type Error = qmdb::Error<mmr::Family>;
    let location = mmr::Location::new(1);
    assert!(matches!(
        ExecutionError::from(Error::StaleRead),
        ExecutionError::Stale
    ));
    assert!(matches!(
        ExecutionError::from(Error::StaleBatch),
        ExecutionError::Stale
    ));
    assert!(matches!(
        ExecutionError::from(Error::BelowInactivityFloor(location)),
        ExecutionError::Invalid(_)
    ));
    assert!(matches!(
        ExecutionError::from(Error::FloorRegressed(location, location)),
        ExecutionError::Invalid(_)
    ));
    assert!(matches!(
        ExecutionError::from(Error::FloorBeyondCommit(location, location)),
        ExecutionError::Invalid(_)
    ));
    assert!(matches!(
        ExecutionError::from(Error::LocationOutOfBounds(location, location)),
        ExecutionError::Invalid(_)
    ));
    assert!(matches!(
        ExecutionError::from(Error::LocationOutOfOrder(location, location)),
        ExecutionError::Invalid(_)
    ));
    assert!(matches!(
        ExecutionError::from(Error::NotCommitBoundary(location)),
        ExecutionError::Fatal(_)
    ));
}
