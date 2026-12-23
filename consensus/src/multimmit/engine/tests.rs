//! Engine configuration derivation, lifecycle, and recovery tests.

use super::{
    ActorLimits, CHECKPOINT_INTERVAL, Config, Engine, Overrides, Planes, Readiness, Running,
    Stopped, critical_threads, derive_profile, inflight_application,
};
use crate::{
    Epochable as _,
    multimmit::{
        actors::{
            resolver,
            voter::{VoterLimits, validation_parallelism},
        },
        config::{Error as ConfigError, LeaderSchedule, Profile, Role, Tuning},
        machine::{DischargeKind, Inspection},
        mocks::{
            Committee, FnDsa, MockApplication, NoopReporter,
            cluster::{QUOTA, link_all, start_network},
        },
        storage::{OpenError, Recovered, RecoveryConfig, partitions, recover},
        types::{PathLimits, SignedTransactionBlock, ViewProof},
        wire::{CertificateMessage, ConsensusMessage, DataMessage, Envelope, EnvelopeConfig},
    },
    types::{Height, Participant, View},
};
use commonware_codec::{Decode as _, Encode as _};
use commonware_cryptography::{Sha256, ed25519, sha256::Digest as Sha256Digest};
use commonware_macros::{select, test_collect_traces, test_traced};
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    simulated::{Oracle, Receiver as SimulatedReceiver, Sender as SimulatedSender},
    utils::mocks::{NoopBlocker, inert_channel},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Error as RuntimeError, Runner as _, Spawner, Storage as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic::{self, Runner as DeterministicRunner},
    mocks::{
        DelayedSyncContext, MutationFaultContext, MutationFaults, PendingSyncs,
        drive_pending_syncs, next_pending_sync,
    },
    telemetry::{metrics::count_running_tasks, traces::collector::TraceStorage},
};
use commonware_storage::Context as StorageContext;
use commonware_utils::{NZU64, NZUsize, channel::oneshot, test_rng};
use rand_core::CryptoRng;
use rstest::rstest;
use std::{
    collections::BTreeSet,
    num::{NonZeroU64, NonZeroUsize},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    time::Duration,
};
use tracing::Level;

type TestBlocker = NoopBlocker<ed25519::PublicKey>;

type TestPlanes = Planes<
    SimulatedSender<ed25519::PublicKey, deterministic::Context>,
    SimulatedReceiver<ed25519::PublicKey>,
>;

/// Registers `identity`'s four engine planes on channels 0 through 3.
async fn register_planes(
    oracle: &Oracle<ed25519::PublicKey, deterministic::Context>,
    identity: &ed25519::PublicKey,
) -> TestPlanes {
    let control = oracle.control(identity.clone());
    Planes {
        data: control.register(0, QUOTA).await.unwrap(),
        consensus: control.register(1, QUOTA).await.unwrap(),
        certificates: control.register(2, QUOTA).await.unwrap(),
        resolver: control.register(3, QUOTA).await.unwrap(),
    }
}

fn tuning() -> Tuning {
    Tuning {
        production_interval: Duration::from_millis(100),
        ..Tuning::new(Duration::from_millis(500))
    }
}

fn profile(committee: &Committee<FnDsa>, role: Role) -> Profile<Sha256Digest> {
    Profile::new::<FnDsa>(committee.config.clone(), role, tuning()).unwrap()
}

/// The suite these tests run on.
type Suite = FnDsa;

fn config(
    committee: &Committee<Suite>,
    index: usize,
    prefix: &str,
) -> Config<
    Sha256,
    Suite,
    MockApplication,
    MockApplication,
    NoopReporter<Suite, Sha256Digest>,
    Sequential,
    Sequential,
    TestBlocker,
> {
    let application = MockApplication::new();
    Config {
        scheme: committee.signers[index].clone(),
        protocol: committee.config.clone(),
        tuning: tuning(),
        automaton: application.clone(),
        relay: application,
        reporter: NoopReporter::default(),
        strategy: Sequential,
        critical_strategy: Sequential,
        blocker: NoopBlocker::default(),
        partition_prefix: format!("{prefix}_{index}"),
        page_cache: CacheRef::new(paged::page_size(4_096), NZUsize!(8)),
        mailbox_size: NonZeroUsize::new(128).unwrap(),
    }
}

fn assert_same_durable_prefix(
    live: &Inspection<Sha256Digest>,
    recovered: &Inspection<Sha256Digest>,
) {
    assert!(live.is_live());
    assert!(!live.is_recovering());
    assert!(!recovered.is_live());
    assert!(recovered.is_recovering());

    // Admission queues and jobs are generation-local service metadata. The fields below are
    // the semantic projection owned by the checkpoint and contiguous journal suffix.
    assert_eq!(recovered.epoch(), live.epoch());
    assert_eq!(recovered.view(), live.view());
    assert_eq!(recovered.generation(), live.generation());
    assert_eq!(recovered.cursor(), live.cursor());
    assert_eq!(recovered.local_artifacts(), live.local_artifacts());
    assert_eq!(recovered.outbox(), live.outbox());
    assert_eq!(recovered.produced_blocks(), live.produced_blocks());
    assert_eq!(recovered.chain_progress(), live.chain_progress());
    assert_eq!(recovered.pools(), live.pools());
    assert_eq!(recovered.finality(), live.finality());
    assert_eq!(
        recovered.retained_artifact_references(),
        live.retained_artifact_references()
    );
    assert_eq!(
        recovered.nullification_suffix(),
        live.nullification_suffix()
    );
    assert_eq!(recovered.retired_view(), live.retired_view());
    assert_eq!(recovered.finality_floor(), live.finality_floor());

    let live_producer = live.producer().expect("validator must have producer state");
    let recovered_producer = recovered.producer().expect("producer state must recover");
    assert_eq!(recovered_producer.chain(), live_producer.chain());
    assert_eq!(recovered_producer.produced(), live_producer.produced());
    assert_eq!(recovered_producer.certified(), live_producer.certified());
    assert_eq!(recovered_producer.da_quorum(), live_producer.da_quorum());
    assert_eq!(
        recovered_producer.pipeline_window(),
        live_producer.pipeline_window()
    );
}

#[test]
fn skip_timeout_follows_the_tuning() {
    DeterministicRunner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(944, 6).build();

        // An unset window is five view timeouts of its own tuning.
        for (label, skip_timeout, expected) in [
            ("default", None, Duration::from_millis(2500)),
            (
                "explicit",
                Some(Duration::from_secs(3)),
                Duration::from_secs(3),
            ),
        ] {
            let mut config = config(&committee, 0, label);
            config.tuning.skip_timeout = skip_timeout;
            let engine = Engine::open(context.child(label), config)
                .await
                .expect("engine must open");
            assert_eq!(
                engine.actors.voter.skip_timeout(),
                Some(expected),
                "skip timeout must follow the {label} tuning"
            );
        }
    });
}

#[rstest]
#[case(Duration::ZERO)]
#[case(Duration::from_millis(500))]
#[case(Duration::from_secs(1))]
fn skip_timeout_rejects_windows_below_the_retry_ceiling(#[case] window: Duration) {
    DeterministicRunner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(944, 6).build();
        let mut config = config(&committee, 0, "skip_timeout");
        config.tuning.skip_timeout = Some(window);
        let Err(error) = Engine::open(context.child("engine"), config).await else {
            panic!("a skip timeout at or below the retry ceiling must be rejected");
        };
        assert!(matches!(
            error,
            OpenError::Config(ConfigError::SkipTimeoutTooShort { actual, .. }) if actual == window
        ));
        assert!(
            error
                .to_string()
                .contains("skip timeout must exceed the publication retry ceiling")
        );
    });
}

#[test]
fn voter_limits_are_nonzero_and_overflow_safe() {
    let committee = Committee::<FnDsa>::builder(77, 6).build();
    for view_timeout in [Duration::from_nanos(1), Duration::MAX] {
        let profile: Profile<Sha256Digest> = Profile::new::<FnDsa>(
            committee.config.clone(),
            Role::Observer,
            Tuning {
                production_interval: Duration::from_millis(1),
                ..Tuning::new(view_timeout)
            },
        )
        .unwrap();
        let limits = VoterLimits::from_profile(&profile, CHECKPOINT_INTERVAL);
        assert_eq!(inflight_application(&profile).get(), 12);
        assert!(!limits.retry_initial.is_zero());
        assert!(limits.retry_initial <= limits.retry_ceiling);
        assert!(limits.retry_ceiling <= limits.heartbeat);
        assert_eq!(limits.skip_timeout, view_timeout.checked_mul(5));
    }
}

#[test]
fn the_view_critical_pool_scales_with_the_committee() {
    // One view's view-critical cryptography is bounded by the committee, so the pool that runs it
    // scales with the committee.
    for (participants, threads) in [(1, 2), (6, 2), (16, 2), (32, 4), (50, 6), (100, 12)] {
        assert_eq!(
            critical_threads(participants).get(),
            threads,
            "thread count must scale with participants={participants}"
        );
    }
}

#[test]
fn inflight_application_covers_each_producer_pipeline() {
    for (seed, namespace, participants, producers, expected) in [
        (
            79,
            b"_COMMONWARE_CONSENSUS_MULTIMMIT_ALL_CHAIN_CAPACITY_TEST".as_slice(),
            11,
            11,
            22,
        ),
        (
            80,
            b"_COMMONWARE_CONSENSUS_MULTIMMIT_APPLICATION_CAPACITY_TEST",
            41,
            9,
            18,
        ),
        (
            83,
            b"_COMMONWARE_CONSENSUS_MULTIMMIT_CHAIN_CAPACITY_TEST",
            51,
            10,
            20,
        ),
    ] {
        let committee = Committee::<FnDsa>::builder(seed, participants)
            .namespace(namespace)
            .producers((0..producers).map(Participant::new).collect())
            .build();
        let profile = profile(&committee, Role::Observer);
        assert_eq!(
            inflight_application(&profile).get(),
            expected,
            "concurrency must cover each pipeline for participants={participants} producers={producers}"
        );
    }
}

#[test]
fn inflight_application_does_not_exceed_retained_artifact_capacity() {
    let producers = (0..100).map(Participant::new).collect();
    let committee = Committee::<FnDsa>::builder(89, 100)
        .namespace(b"_COMMONWARE_CONSENSUS_MULTIMMIT_APPLICATION_ARTIFACT_CAP_TEST")
        .producers(producers)
        .limits(PathLimits::new(800, 1))
        .build();
    let tuning = Tuning::default();
    let derived: Profile<Sha256Digest> =
        Profile::new::<FnDsa>(committee.config.clone(), Role::Observer, tuning).unwrap();
    let uncapped = derived
        .codec()
        .chains()
        .checked_mul(validation_parallelism(&derived))
        .unwrap();

    // A derived cache holds every chain's block window, so only explicit limits fall below the
    // chains' combined validation width.
    assert!(uncapped <= derived.resources().max_cached_artifacts());
    let resources = derived
        .resources()
        .with_max_cached_artifacts(NonZeroUsize::new(uncapped / 2).unwrap());
    let profile =
        Profile::with_limits(committee.config, Role::Observer, tuning, resources).unwrap();
    assert!(uncapped > profile.resources().max_cached_artifacts());
    assert_eq!(
        inflight_application(&profile).get(),
        profile.resources().max_cached_artifacts(),
    );
}

#[test_traced]
fn readiness_wait_survives_cancellation_and_remembers_failure() {
    DeterministicRunner::default().start(|context| async move {
        let (sender, receiver) = oneshot::channel();
        let mut readiness = Readiness::Pending(receiver);
        select! {
            result = readiness.wait() => panic!("pending readiness must not resolve: {result:?}"),
            () = context.sleep(Duration::from_millis(1)) => {},
        }

        drop(sender);
        assert!(matches!(readiness.wait().await, Err(Stopped)));
        assert!(matches!(readiness.wait().await, Err(Stopped)));

        let (sender, receiver) = oneshot::channel();
        let mut readiness = Readiness::Pending(receiver);
        sender.send(()).unwrap();
        assert!(readiness.wait().await.is_ok());
        assert!(readiness.wait().await.is_ok());
    });
}

#[test_traced]
fn open_spawns_no_task_until_start() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = Committee::<FnDsa>::builder(79, 6).build();
        let oracle = start_network(&context, committee.identities.clone(), 4 * 1024 * 1024).await;
        let planes = register_planes(&oracle, &committee.identities[0]).await;
        let engine_context = context.child("split");
        let task_prefix = engine_context.name().label;
        let config = config(&committee, 0, "split");
        let engine = Engine::open(engine_context, config)
            .await
            .expect("engine must open");
        assert_eq!(
            count_running_tasks(&context, &task_prefix),
            0,
            "open must not spawn a task before start"
        );

        let mut running = engine.start(planes);
        assert!(running.ready().await.is_ok());
        assert!(count_running_tasks(&context, &task_prefix) > 0);
        running.abort();
        assert!(running.join().await.is_err(), "join must report the abort");
        assert_eq!(count_running_tasks(&context, &task_prefix), 0);
    });
}

/// A joined engine has released its partition and key material, whatever it was doing when it was
/// aborted.
#[test]
fn a_joined_engine_reopens_at_once() {
    for seed in 0..32 {
        DeterministicRunner::seeded(seed).start(|context| async move {
            let committee = Committee::<FnDsa>::builder(82, 6).build();
            let oracle =
                start_network(&context, committee.identities.clone(), 4 * 1024 * 1024).await;
            let planes = register_planes(&oracle, &committee.identities[0]).await;
            let parameters = Arc::clone(committee.config.parameters());
            let held = Arc::strong_count(&parameters);
            let engine = Engine::open(context.child("first"), config(&committee, 0, "reopen"))
                .await
                .unwrap();
            let running = engine.start(planes);
            context.sleep(Duration::from_millis(seed)).await;
            running.abort();
            assert!(running.join().await.is_err());
            assert_eq!(Arc::strong_count(&parameters), held, "seed {seed}");
            Engine::open(context.child("second"), config(&committee, 0, "reopen"))
                .await
                .unwrap_or_else(|error| panic!("seed {seed}: {error}"));
        });
    }
}

/// Starts validator zero alone on `context` over idle planes and waits until it is ready.
///
/// Every durable event is followed by a checkpoint, so storage work of each kind keeps coming.
async fn start_alone<E: CryptoRng + Spawner + StorageContext>(
    context: E,
    pending: &PendingSyncs,
    application: MockApplication,
) -> Running<Sha256Digest> {
    let committee = Committee::<FnDsa>::builder(83, 6).build();
    let mut config = config(&committee, 0, "alone");
    config.automaton = application.clone();
    config.relay = application;
    let overrides = Overrides {
        checkpoint_interval: NZU64!(1),
        ..Overrides::default()
    };
    let engine = drive_pending_syncs(pending, Engine::open_with(context, config, overrides))
        .await
        .expect("engine must open");
    let peers = &committee.identities;
    let mut running = engine.start(Planes {
        data: inert_channel(peers),
        consensus: inert_channel(peers),
        certificates: inert_channel(peers),
        resolver: inert_channel(peers),
    });
    drive_pending_syncs(pending, running.ready())
        .await
        .expect("engine must become ready");
    running
}

/// Whichever storage operation fails, the panic carries its cause to the runner.
#[test]
fn every_storage_fault_panics_with_its_cause() {
    let mut causes = BTreeSet::new();
    for allowed in 0..16 {
        let run = AssertUnwindSafe(|| {
            DeterministicRunner::timed(Duration::from_secs(120)).start(|context| async move {
                let faults = MutationFaults::default();
                let faulty = MutationFaultContext {
                    inner: context.child("engine"),
                    faults: faults.clone(),
                };
                let application = MockApplication::new();
                let running = start_alone(faulty, &PendingSyncs::default(), application).await;
                faults.allow(allowed);
                let _ = running.join().await;
            });
        });
        let panic = catch_unwind(run).expect_err("a storage fault must panic");
        let cause = *panic
            .downcast::<String>()
            .expect("the panic must name its cause");
        assert!(cause.contains("injected mutation failure"), "{cause}");
        causes.insert(cause);
    }

    // The sweep reaches appends, syncs, snapshot writes, and prunes.
    for operation in [
        "segmented journal failed",
        "sync failed",
        "checkpoint store failed",
    ] {
        assert!(
            causes.iter().any(|cause| cause.contains(operation)),
            "{operation}: {causes:?}"
        );
    }
}

/// What ends a running engine without a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Runtime,
    Caller,
    StorageInterrupted,
    ApplicationGone,
}

#[test_collect_traces]
fn an_engine_stops_quietly_without_a_failure(traces: TraceStorage) {
    for stop in [
        Stop::Runtime,
        Stop::Caller,
        Stop::StorageInterrupted,
        Stop::ApplicationGone,
    ] {
        DeterministicRunner::timed(Duration::from_secs(120)).start(|context| async move {
            let verdict = (stop != Stop::ApplicationGone).then_some(true);
            let application = MockApplication::builder().verify_result(verdict).build();
            application.pause_building();
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("engine"),
                pending: pending.clone(),
            };
            let running = start_alone(delayed, &pending, application.clone()).await;
            match stop {
                Stop::Runtime => context.child("stop").stop(0, None).await.unwrap(),
                Stop::Caller => running.abort(),
                Stop::StorageInterrupted => {
                    application.permit_builds(1);
                    while pending.lock().is_empty() {
                        context.sleep(Duration::from_millis(1)).await;
                    }
                    let sync = next_pending_sync(&pending);
                    sync.release.send(Err(RuntimeError::Closed)).unwrap();
                }
                Stop::ApplicationGone => application.permit_builds(1),
            }
            let joined = drive_pending_syncs(&pending, running.join()).await;
            assert_eq!(
                joined.is_err(),
                stop == Stop::Caller,
                "{stop:?}: {joined:?}"
            );
        });
        assert!(traces.get_by_level(Level::ERROR).is_empty(), "{stop:?}");
    }
}

#[test_traced]
fn ready_reports_an_engine_stopped_before_readiness() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = Committee::<FnDsa>::builder(80, 6).build();
        let oracle = start_network(&context, committee.identities.clone(), 4 * 1024 * 1024).await;
        let planes = register_planes(&oracle, &committee.identities[0]).await;
        let config = config(&committee, 0, "stopped_before_ready");
        let engine = Engine::open(context.child("stopped"), config)
            .await
            .expect("engine must open");
        let mut running = engine.start(planes);
        running.abort();
        assert!(matches!(running.ready().await, Err(Stopped)));
        assert!(running.inspector().inspect().await.is_none());
    });
}

/// Peers may fill every observation credit while the voter waits for storage, however small the
/// mailboxes are.
#[test_traced]
fn traffic_behind_a_slow_startup_does_not_stop_a_small_mailbox() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = Committee::<FnDsa>::builder(81, 6).build();
        let oracle = start_network(&context, committee.identities.clone(), 4 * 1024 * 1024).await;
        let planes = register_planes(&oracle, &committee.identities[0]).await;
        let mut peers = Vec::new();
        for identity in &committee.identities[1..] {
            peers.push(register_planes(&oracle, identity).await);
        }
        link_all(&oracle, &committee.identities).await;
        let mut config = config(&committee, 0, "small_mailbox");
        config.mailbox_size = NonZeroUsize::MIN;
        let pending = PendingSyncs::default();
        let delayed = DelayedSyncContext {
            inner: context.child("small_mailbox"),
            pending: pending.clone(),
        };
        let engine = drive_pending_syncs(&pending, Engine::open(delayed, config))
            .await
            .expect("engine must open");
        let credits = ActorLimits::from_profile::<FnDsa, _>(
            &profile(&committee, Role::Validator(Participant::new(0))),
            Overrides::default(),
        )
        .observation_credits
        .get();
        let mut running = engine.start(planes);

        // Hold the startup barrier while more no-votes arrive than the voter may have queued, each
        // in its own cohort.
        for index in 0..2 * credits {
            let signer = index % peers.len();
            let view = View::new(1 + (index / peers.len()) as u64);
            let novote = committee.novote(Participant::from_usize(signer + 1), view);
            peers[signer].consensus.0.send(
                Recipients::One(committee.identities[0].clone()),
                Envelope::new(
                    committee.config.epoch(),
                    ConsensusMessage::<FnDsa, Sha256Digest>::NoVote(novote),
                )
                .encode(),
                true,
            );
            context.sleep(Duration::from_millis(1)).await;
        }
        context.sleep(Duration::from_millis(100)).await;
        assert!(!pending.lock().is_empty(), "startup must wait for storage");

        drive_pending_syncs(&pending, async {
            running
                .ready()
                .await
                .expect("queued traffic must not stop the engine");
            context.sleep(Duration::from_millis(50)).await;
            assert!(running.inspector().inspect().await.is_some());
        })
        .await;
    });
}

#[test_traced]
fn maximum_timer_durations_do_not_overflow_actor_deadlines() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = Committee::<FnDsa>::builder(78, 6).build();
        let oracle = start_network(&context, committee.identities.clone(), 4 * 1024 * 1024).await;
        let planes = register_planes(&oracle, &committee.identities[0]).await;
        let mut config = config(&committee, 0, "maximum_timer_durations");
        config.tuning = Tuning {
            production_interval: Duration::MAX,
            ..Tuning::new(Duration::MAX)
        };

        let engine = Engine::open(context.child("engine"), config)
            .await
            .expect("the voter must open with representable saturated deadlines");
        let _running = engine.start(planes);
    });
}

fn proof_covers_view(proof: &ViewProof<FnDsa, Sha256Digest>, requested: View) -> bool {
    match proof {
        ViewProof::Nullification(_) | ViewProof::Vqc(_) => proof.view() == requested,
        ViewProof::Lqc(_) => proof.view() >= requested,
    }
}

/// Returns whether `proofs` serves a proof that crosses `view`.
async fn serves_view(proofs: &resolver::Server<FnDsa, Sha256Digest>, view: View) -> bool {
    proofs
        .serve(view)
        .await
        .ok()
        .flatten()
        .is_some_and(|proof| proof_covers_view(&proof, view))
}

#[test]
fn engine_derives_the_protocol_from_the_scheme() {
    let limits = PathLimits::new(2, 1);
    let reversed =
        LeaderSchedule::from_order((0..6).rev().map(Participant::new).collect(), 6).unwrap();
    let committee = Committee::<FnDsa>::builder(76, 6)
        .namespace(b"_COMMONWARE_CONSENSUS_MULTIMMIT_ENGINE_PROTOCOL_TEST")
        .producers(vec![Participant::new(4), Participant::new(1)])
        .limits(limits)
        .leaders(reversed)
        .build();
    DeterministicRunner::default().start(|_| async move {
        let config = config(&committee, 0, "protocol");
        let profile: Profile<Sha256Digest> = derive_profile(&config).unwrap();

        // The profile shares the scheme's parameters, so the two cannot disagree.
        assert!(Arc::ptr_eq(
            profile.protocol().parameters(),
            config.scheme.parameters()
        ));
        assert_eq!(profile.protocol().genesis(), config.protocol.genesis());
    });
}

#[test]
fn engine_derives_the_role_from_the_scheme() {
    let committee = Committee::<FnDsa>::builder(77, 6).build();
    DeterministicRunner::default().start(|_| async move {
        let mut config = config(&committee, 2, "role");
        let validator: Profile<Sha256Digest> = derive_profile(&config).unwrap();
        assert_eq!(validator.role(), Role::Validator(Participant::new(2)));

        config.scheme = committee.verifier.clone();
        let observer: Profile<Sha256Digest> = derive_profile(&config).unwrap();
        assert_eq!(observer.role(), Role::Observer);
    });
}

#[test]
fn invalid_configurations_fail_before_touching_storage() {
    DeterministicRunner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(78, 6).build();
        let other = Committee::<FnDsa>::builder(79, 6).build();
        for label in ["prefix", "small_artifact", "large_artifact", "genesis"] {
            let mut invalid = config(&committee, 0, label);
            match label {
                "prefix" => invalid.partition_prefix = format!("{label}-hyphenated"),
                "small_artifact" => invalid.tuning.max_artifact_bytes = NonZeroUsize::new(1),
                "large_artifact" => {
                    invalid.tuning.max_artifact_bytes = NonZeroUsize::new(usize::MAX)
                }
                _ => invalid.protocol = other.config.clone(),
            }
            let partition_prefix = invalid.partition_prefix.clone();
            let Err(OpenError::Config(error)) = Engine::open(context.child(label), invalid).await
            else {
                panic!("{label}: an invalid configuration must fail validation");
            };
            let expected = match label {
                "prefix" => matches!(error, ConfigError::InvalidPartitionPrefix),
                "small_artifact" => matches!(
                    error,
                    ConfigError::ArtifactByteLimitTooSmall { actual: 1, .. }
                ),
                "large_artifact" => matches!(
                    error,
                    ConfigError::ArtifactByteLimitTooLarge {
                        actual: usize::MAX,
                        ..
                    }
                ),
                _ => matches!(error, ConfigError::EpochConfiguration),
            };
            assert!(
                expected,
                "{label}: validation must return the expected error: {error:?}"
            );
            let partitions = partitions(&partition_prefix);
            for partition in [partitions.journal, partitions.checkpoints] {
                assert!(
                    context
                        .scan(&partition)
                        .await
                        .map_or(true, |blobs| blobs.is_empty()),
                    "{label}: {partition} must not be created"
                );
            }
        }
    });
}

#[test]
fn an_unset_artifact_byte_limit_resolves_to_the_codec_bound_or_one_mebibyte() {
    DeterministicRunner::default().start(|_| async move {
        for (participants, limits) in [(6, PathLimits::new(2, 1)), (200, PathLimits::new(8, 8))] {
            let committee = Committee::<FnDsa>::builder(81, participants)
                .limits(limits)
                .build();
            let config = config(&committee, 0, "resolved");
            let required = committee
                .codec()
                .max_artifact_bytes::<FnDsa, Sha256Digest>()
                .unwrap()
                .get();
            let profile: Profile<Sha256Digest> = derive_profile(&config).unwrap();
            assert_eq!(
                profile.resources().max_artifact_bytes(),
                required.max(1024 * 1024),
                "unset limit must resolve to the codec bound or floor for participants={participants}"
            );
        }
    });
}

/// An engine the tests started, with the handle that reads the proofs it serves.
struct Launched {
    running: Running<Sha256Digest>,
    proofs: resolver::Server<FnDsa, Sha256Digest>,
}

/// How a test launches validator zero's engine.
struct LaunchOptions<'a> {
    /// Task label of the engine.
    label: &'static str,
    /// Storage partition prefix. The engine stores under `{prefix}_0`.
    prefix: &'a str,
    /// Replayed journal events between machine checkpoints.
    checkpoint_interval: NonZeroU64,
    /// Application the engine builds and verifies with.
    application: MockApplication,
}

impl<'a> LaunchOptions<'a> {
    /// Launches under `label` and `prefix` with the default checkpoint cadence and a fresh
    /// application.
    fn new(label: &'static str, prefix: &'a str) -> Self {
        Self {
            label,
            prefix,
            checkpoint_interval: CHECKPOINT_INTERVAL,
            application: MockApplication::new(),
        }
    }
}

/// Starts validator zero's engine over four freshly registered planes.
async fn launch(
    context: &deterministic::Context,
    oracle: &Oracle<ed25519::PublicKey, deterministic::Context>,
    committee: Committee<FnDsa>,
    options: LaunchOptions<'_>,
) -> Launched {
    let LaunchOptions {
        label,
        prefix,
        checkpoint_interval,
        application,
    } = options;
    let planes = register_planes(oracle, &committee.identities[0]).await;
    let mut config = config(&committee, 0, prefix);
    config.automaton = application.clone();
    config.relay = application;
    let overrides = Overrides {
        checkpoint_interval,
        ..Overrides::default()
    };
    let engine = Engine::open_with(context.child(label), config, overrides)
        .await
        .expect("engine must open");
    let proofs = engine.proofs();
    Launched {
        running: engine.start(planes),
        proofs,
    }
}

/// Runs validator zero until it produced a block and consumed its persistence barrier, and
/// returns its inspection for an unclean crash at that point.
async fn produce_one_block(
    context: &deterministic::Context,
    seed: u64,
    prefix: &str,
) -> Inspection<Sha256Digest> {
    let committee = Committee::<FnDsa>::builder(seed, 6).build();
    let oracle = start_network(context, committee.identities.clone(), 4 * 1024 * 1024).await;
    link_all(&oracle, &committee.identities).await;
    let application = MockApplication::new();
    application.permit_builds(1);
    let mut engine = Box::pin(launch(
        context,
        &oracle,
        committee,
        LaunchOptions {
            application,
            ..LaunchOptions::new("first", prefix)
        },
    ))
    .await;
    assert!(engine.running.ready().await.is_ok());

    // Production is applied before its barrier is acknowledged so private work can overlap
    // storage. Wait until the barrier clears and verification is idle, so recovery can replay the
    // produced block.
    for _ in 0..600 {
        context.sleep(Duration::from_millis(50)).await;
        let inspection = engine
            .running
            .inspector()
            .inspect()
            .await
            .expect("engine must be running");
        if inspection.produced_blocks() >= 1
            && inspection.pending_barrier().is_none()
            && inspection.verification_jobs().is_empty()
        {
            return inspection;
        }
    }
    panic!("a block must be produced before the crash");
}

/// Recovers validator zero's durable state as `Engine::open` does, without starting actors.
async fn recover_validator(
    context: &deterministic::Context,
    committee: &Committee<FnDsa>,
    label: &'static str,
    partition_prefix: &str,
    page_cache: CacheRef,
    checkpoint_interval: NonZeroU64,
    application: &MockApplication,
) -> Result<Recovered<deterministic::Context, Sha256, FnDsa>, OpenError> {
    let profile = profile(committee, Role::Validator(Participant::new(0)));
    let inflight_application = inflight_application(&profile);
    let mut store_context = context.child(label);
    Box::pin(recover(
        &mut store_context,
        RecoveryConfig {
            profile,
            partition_prefix,
            scheme: &committee.verifier,
            strategy: &Sequential,
            page_cache,
            checkpoint_interval,
            inflight_application,
        },
        application,
    ))
    .await
}

#[test_traced]
fn recovery_checks_custody_before_compacting_the_suffix() {
    let seed = 73;
    let runner = DeterministicRunner::timed(Duration::from_secs(120));
    let (_, checkpoint) = runner.start_and_recover(|context| async move {
        produce_one_block(&context, seed, "custody").await
    });

    DeterministicRunner::from(checkpoint).start(|context| async move {
        let committee = Committee::<FnDsa>::builder(seed, 6).build();
        let page_cache = || CacheRef::new(paged::page_size(4_096), NZUsize!(8));

        // Compaction is due, but the application has lost a recovered payload.
        let failure = recover_validator(
            &context,
            &committee,
            "unverified",
            "custody_0",
            page_cache(),
            NZU64!(1),
            &MockApplication::builder()
                .verify_result(Some(false))
                .build(),
        )
        .await;
        assert!(matches!(
            failure,
            Err(OpenError::RecoveredPayloadUnverified)
        ));

        // The failed fence left the replay suffix in place.
        let recovered = recover_validator(
            &context,
            &committee,
            "verified",
            "custody_0",
            page_cache(),
            CHECKPOINT_INTERVAL,
            &MockApplication::new(),
        )
        .await
        .expect("stores must reopen");
        let replayed = recovered
            .replayed
            .expect("durable state must select recovery");
        assert!(
            replayed > 0,
            "a failed custody fence must not compact the suffix"
        );
        drop(recovered);

        // Once custody holds, a due compaction replaces the suffix with a checkpoint that later
        // recoveries restore without replaying anything.
        for label in ["compacting", "compacted"] {
            let recovered = recover_validator(
                &context,
                &committee,
                label,
                "custody_0",
                page_cache(),
                NZU64!(1),
                &MockApplication::new(),
            )
            .await
            .expect("stores must recover");
            assert_eq!(recovered.replayed, Some(0));
        }
    });
}

#[test_traced]
fn recovery_verification_precedes_actor_construction_and_dependent_effects() {
    let seed = 72;
    let runner = DeterministicRunner::timed(Duration::from_secs(120));
    let (before, checkpoint) = runner.start_and_recover(|context| async move {
        produce_one_block(&context, seed, "restart").await
    });

    let runner = DeterministicRunner::from(checkpoint);
    runner.start(|context| async move {
        let committee = Committee::<FnDsa>::builder(seed, 6).build();
        let oracle = start_network(&context, committee.identities.clone(), 4 * 1024 * 1024).await;
        link_all(&oracle, &committee.identities).await;

        // Recovery without actors restores the crashed engine's durable prefix.
        let recovered = recover_validator(
            &context,
            &committee,
            "rebuild",
            "restart_0",
            CacheRef::new(paged::page_size(4_096), NZUsize!(8)),
            CHECKPOINT_INTERVAL,
            &MockApplication::new(),
        )
        .await
        .expect("stores must reopen");
        assert!(
            recovered.replayed.is_some(),
            "durable state must select recovery startup"
        );
        let inspection = recovered.core.machine().inspect();
        assert_same_durable_prefix(&before, &inspection);
        assert!(inspection.is_recovering());
        assert!(!inspection.is_live());
        assert!(
            inspection.produced_blocks() >= 1,
            "recovery must restore durable production state"
        );
        assert!(
            !inspection.outbox().is_empty(),
            "recovery must restore the outbox"
        );
        let requirements = recovered.core.machine().recovered_payloads();
        assert!(!requirements.is_empty());
        drop(recovered);

        // With verification gated, the relaunched engine must not start before the application
        // verifies every recovered payload.
        let application = MockApplication::new();
        let mut verification = application.gate_verification();
        application.pause_building();
        let application_log = application.log();
        let mut starting = Box::pin(launch(
            &context,
            &oracle,
            committee,
            LaunchOptions {
                application,
                ..LaunchOptions::new("second", "restart")
            },
        ));
        select! {
            () = verification.wait_started() => {},
            _ = &mut starting => {
                panic!("the recovered engine must not start before checking application custody");
            },
        }
        assert_eq!(application_log.lock().verifications, requirements);
        assert_eq!(application_log.lock().proposed, 0);
        select! {
            _ = &mut starting => {
                panic!("the recovered engine must not cross the pending application custody fence");
            },
            () = context.sleep(Duration::from_millis(100)) => {},
        }
        verification.release();

        // Released verification lets the engine start with its durable obligations reissued.
        let mut engine = starting.await;
        assert!(
            engine.running.ready().await.is_ok(),
            "recovered engine must become ready"
        );
        let inspection = engine
            .running
            .inspector()
            .inspect()
            .await
            .expect("engine must be running");
        assert!(
            inspection.produced_blocks() >= 1,
            "durable production state must survive the crash"
        );
        assert!(
            !inspection.outbox().is_empty(),
            "the outbox must be reissued"
        );
    });
}

#[rstest]
#[case(4_096)]
#[case(16_384)]
#[test_traced]
fn engine_restart_preserves_every_active_publication_family(#[case] physical_page_size: u32) {
    let seed = 75;
    let prefix = "typed_obligation_restart";
    let runner = DeterministicRunner::timed(Duration::from_secs(120));
    let ((first, second), checkpoint) = runner.start_and_recover(|context| async move {
        let fixture = Committee::<FnDsa>::builder(seed, 6).build();
        let oracle = start_network(&context, fixture.identities.clone(), 4 * 1024 * 1024).await;
        link_all(&oracle, &fixture.identities).await;

        let peer = fixture.identities[1].clone();
        let (mut data_tx, mut data_rx) = oracle
            .control(peer.clone())
            .register(0, QUOTA)
            .await
            .unwrap();
        let (mut certificates_tx, _) = oracle.control(peer).register(2, QUOTA).await.unwrap();
        let planes = register_planes(&oracle, &fixture.identities[0]).await;
        let application = MockApplication::new();
        application.pause_building();
        application.permit_builds(2);
        let mut engine_config = config(&Committee::<FnDsa>::builder(seed, 6).build(), 0, prefix);
        engine_config.automaton = application.clone();
        engine_config.relay = application;
        engine_config.page_cache = CacheRef::new(paged::page_size(physical_page_size), NZUsize!(2));
        let overrides = Overrides {
            checkpoint_interval: NZU64!(2),
            ..Overrides::default()
        };
        let engine = Engine::open_with(context.child("typed_first"), engine_config, overrides)
            .await
            .expect("engine must open");
        let proofs = engine.proofs();
        let mut engine = engine.start(planes);
        assert!(engine.ready().await.is_ok());

        // Collect the engine's first two block publications on the peer's data plane.
        let mut blocks = Vec::new();
        let deadline = context.current() + Duration::from_secs(5);
        while blocks.len() < 2 {
            select! {
                result = data_rx.recv() => {
                    let (_, bytes) = result.expect("network must remain connected");
                    let envelope = Envelope::<DataMessage<FnDsa, Sha256Digest>>::decode_cfg(
                        bytes,
                        &EnvelopeConfig {
                            max_frame_bytes: usize::MAX,
                            epoch: fixture.config.epoch(),
                            payload: fixture.codec(),
                        },
                    )
                    .expect("engine must emit canonical data");
                    let DataMessage::Block(block) = envelope.into_payload() else {
                        continue;
                    };
                    if !blocks.iter().any(|existing: &SignedTransactionBlock<_, _>| {
                        existing.header().height() == block.header().height()
                    }) {
                        blocks.push(block);
                        blocks.sort_unstable_by_key(|block| block.header().height());
                    }
                },
                () = context.sleep_until(deadline) => {
                    panic!("engine must create two active block publications");
                },
            }
        }
        let first = blocks[0].clone();
        let second = blocks[1].clone();
        assert_eq!(first.header().height(), Height::new(1));
        assert_eq!(second.header().height(), Height::new(2));

        // Let the view timeout create the local NoVote/Nullify batch before admitting its
        // exact exit. The two DA blocks remain below the pipeline limit while this happens.
        context.sleep(Duration::from_millis(600)).await;
        let votes = (0..fixture.codec().da_quorum())
            .map(|signer| fixture.da_vote(Participant::from_usize(signer), first.header().clone()))
            .collect::<Vec<_>>();
        let certificate = fixture
            .verifier
            .assemble_da_certificate(&mut test_rng(), &votes, &Sequential)
            .expect("a quorum of valid shares must recover the DA certificate");
        let _ = data_tx.send(
            Recipients::One(fixture.identities[0].clone()),
            Envelope::new(
                fixture.config.epoch(),
                DataMessage::<FnDsa, Sha256Digest>::DaCertificate(certificate),
            )
            .encode(),
            false,
        );
        let _ = certificates_tx.send(
            Recipients::One(fixture.identities[0].clone()),
            Envelope::new(
                fixture.config.epoch(),
                CertificateMessage::<FnDsa, Sha256Digest>::Nullification(
                    fixture.nullification(View::new(1)),
                ),
            )
            .encode(),
            true,
        );

        // Wait until view 2 is current, height 1 is certified, and view 1's exit proof is served.
        let exit_view = View::new(1);
        let deadline = context.current() + Duration::from_secs(10);
        loop {
            let settled = engine
                .inspector()
                .inspect()
                .await
                .is_some_and(|inspection| {
                    inspection.view() >= View::new(2)
                        && inspection
                            .producer()
                            .is_some_and(|producer| producer.certified() >= first.header().height())
                        && inspection.pending_barrier().is_none()
                });
            let view_retained = serves_view(&proofs, exit_view).await;
            if settled && view_retained {
                break;
            }
            assert!(
                context.current() < deadline,
                "typed obligations must settle before the deadline"
            );
            context.sleep(Duration::from_millis(25)).await;
        }

        // The nullification retires view 1's own messages. Let view 2's timeout create the
        // local NoVote/Nullify batch. Its publication stays active until view 2 retires.
        context.sleep(Duration::from_millis(600)).await;

        // Wait for the checkpoint to reach storage.
        let checkpoint_partition = partitions(&format!("{prefix}_0")).checkpoints;
        let deadline = context.current() + Duration::from_secs(10);
        loop {
            if context
                .scan(&checkpoint_partition)
                .await
                .is_ok_and(|blobs| !blobs.is_empty())
            {
                break;
            }
            assert!(
                context.current() < deadline,
                "checkpoint sync must complete before the deadline"
            );
            context.sleep(Duration::from_millis(25)).await;
        }

        // No more application work is permitted and the next view timer is still distant.
        // Give the acknowledged snapshot a quiet interval before the unclean stop.
        context.sleep(Duration::from_millis(100)).await;

        engine.abort();
        assert!(
            engine.join().await.is_err(),
            "the aborted engine must report its abort"
        );
        (first, second)
    });

    DeterministicRunner::from(checkpoint).start(move |context| async move {
        let committee = Committee::<FnDsa>::builder(seed, 6).build();
        let recovered = recover_validator(
            &context,
            &committee,
            "typed_stores",
            &format!("{prefix}_0"),
            CacheRef::new(paged::page_size(physical_page_size), NZUsize!(2)),
            CHECKPOINT_INTERVAL,
            &MockApplication::new(),
        )
        .await
        .expect("stores must recover");
        assert!(
            recovered.replayed.is_some(),
            "active typed obligations must select recovery startup"
        );

        // The recovered outbox holds an obligation of every publication family.
        let snapshot = recovered.core.machine().live_snapshot_for_test();
        let mut families = BTreeSet::new();
        for entry in snapshot.outbox().values() {
            assert!(!entry.discharges().is_empty());
            for discharge in entry.discharges() {
                match discharge.until() {
                    DischargeKind::BlockCertifiedAtLeast { height, .. } => {
                        assert_eq!(height, second.header().height());
                        families.insert("block");
                    }
                    DischargeKind::VoteCertifiedAtLeast { height, .. } => {
                        assert_eq!(height, second.header().height());
                        families.insert("vote");
                    }
                    DischargeKind::CertificateSupersededAbove { height, .. } => {
                        assert_eq!(height, first.header().height());
                        families.insert("certificate");
                    }
                    DischargeKind::ExitReplacedAfter { view } => {
                        assert_eq!(view, View::new(1));
                        families.insert("exit");
                    }
                    DischargeKind::ViewRetired { .. } => {
                        families.insert("own-message");
                    }
                }
            }
        }
        assert_eq!(
            families,
            BTreeSet::from(["block", "certificate", "exit", "own-message", "vote"])
        );

        drop(recovered);

        // The restarted engine serves view 1's exit proof again.
        let oracle = start_network(&context, committee.identities.clone(), 4 * 1024 * 1024).await;
        link_all(&oracle, &committee.identities).await;
        let mut engine = Box::pin(launch(
            &context,
            &oracle,
            committee,
            LaunchOptions {
                checkpoint_interval: NZU64!(2),
                ..LaunchOptions::new("typed_second", prefix)
            },
        ))
        .await;
        assert!(engine.running.ready().await.is_ok());
        let deadline = context.current() + Duration::from_secs(10);
        loop {
            let exit_view = View::new(1);
            let view_ready = serves_view(&engine.proofs, exit_view).await;
            if view_ready {
                break;
            }
            assert!(
                context.current() < deadline,
                "recovered view proof must become ready before the deadline"
            );
            context.sleep(Duration::from_millis(25)).await;
        }
    });
}
