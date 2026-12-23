//! Deterministic multi-node Multimmit integration tests.
//!
//! Every scenario runs complete production engines through [`mocks::cluster::Cluster`]. Schedules
//! are deterministic per seed, so failures replay exactly.
//!
//! Protocol scenarios run on [`Suite`], the ledger-backed [`Mock`] suite. The cluster smoke tests
//! and [`n7_f1_cluster_survives_crash_and_recovery`] run complete engines on every real suite.

use super::{
    mocks::{
        Fixture, FnDsa, Mock, MockApplication, RecordingReporter,
        cluster::{Cluster, ClusterOptions, LaunchSpec, Plane},
    },
    test_utils::benchmarks::{
        ENGINE_BLOCKS_PER_CHAIN, ENGINE_NODES, ENGINE_VIEW_ADVANCE, run_engine_profile,
    },
};
use crate::{
    Epochable as _, Roundable as _, Viewable as _,
    multimmit::{
        config::{LeaderSchedule, Profile, ProposalPolicy, Role, Tuning},
        machine::{Generation, Inspection},
        testing::metric_total,
        types::{
            Activity, Artifact, ChainId, Context, PathLimits, TransactionBlockHeader, ViewProof,
        },
        wire::{CertificateMessage, ConsensusMessage, DataMessage, Envelope, EnvelopeConfig},
    },
    types::{Height, Participant, View, ViewDelta},
};
use commonware_codec::{Decode as _, Encode as _};
use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
use commonware_cryptography_fn_dsa::FnDsa1024;
use commonware_macros::{select, test_group, test_traced};
use commonware_p2p::{Receiver as _, Recipients, Sender as _, simulated::Link};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Metrics as _, Quota, Runner as _, Spawner as _, Supervisor as _,
    deterministic::{self, Config as DeterministicConfig, Runner as DeterministicRunner},
};
use commonware_utils::{probability, test_rng};
use rstest::rstest;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

/// The suite protocol scenarios run on.
///
/// Real signing and verification would dominate these scenarios without changing the protocol
/// behavior they check, and none of them asserts encoded sizes or signature semantics beyond what
/// [`Mock`] models.
type Suite = Mock;

#[test_traced]
fn single_node_views_follow_the_minimum_view_duration() {
    // Run through several minimum view durations to check the proposal cadence.
    const DURATION: Duration = Duration::from_millis(50);
    const RUN: Duration = Duration::from_secs(2);

    let executor = DeterministicRunner::timed(Duration::from_secs(60));
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                min_view_duration: Some(DURATION),
                ..ClusterOptions::new(902, 1)
            },
        )
        .await;
        cluster.start_all().await;
        let start = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        context.sleep(RUN).await;
        let end = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();

        // Each view waits out the minimum duration before its proposal, and nothing else slows a
        // single node, so the views follow the duration without timing out.
        let views = end.get() - start.get();
        let most = RUN.as_millis() as u64 / DURATION.as_millis() as u64;
        assert!(
            views <= most,
            "views must not outpace the minimum duration, advanced {views} views in {RUN:?}"
        );
        assert!(
            views >= most / 2,
            "views must keep pace with the minimum duration, advanced {views} views in {RUN:?}"
        );
    });
}

#[test_traced]
fn producer_subset_progresses_with_validator_only_nodes() {
    let executor = DeterministicRunner::timed(Duration::from_secs(300));
    executor.start(|context| async move {
        let producers = vec![Participant::new(4), Participant::new(1)];
        let mut cluster = Cluster::<Suite>::new_with_producers(
            &context,
            ClusterOptions::new(898, 6),
            producers.clone(),
        )
        .await;
        cluster.start_all().await;
        cluster.produce_every(1);
        cluster
            .wait_finalized_all(2, Duration::from_secs(240))
            .await;

        cluster.crash(3).await;
        cluster.restart(3).await;
        cluster.crash(4).await;
        cluster.restart(4).await;
        cluster
            .wait_finalized_all(3, Duration::from_secs(240))
            .await;

        let all = cluster.all_nodes();
        for &node in &all {
            let inspection = cluster
                .inspect(node)
                .await
                .expect("engine must remain live");
            assert_eq!(inspection.chain_progress().len(), producers.len());
            let expected = producers
                .iter()
                .position(|producer| usize::from(*producer) == node)
                .map(|chain| u32::try_from(chain).expect("chain index must fit u32"));
            assert_eq!(
                inspection.producer().map(|producer| producer.chain().get()),
                expected
            );
        }
        cluster.observe_finality(&all).await;
    });
}

/// Asserts that every bounded field of `inspection` stays within `profile`'s derived resource
/// limits.
fn assert_profile_resource_bounds(
    inspection: &Inspection<Sha256Digest>,
    profile: &Profile<Sha256Digest>,
) {
    let resources = profile.resources();
    assert!(inspection.cached_artifacts() <= resources.max_cached_artifacts());
    assert!(inspection.waiting_artifacts() <= profile.max_waiting_artifacts());
    assert!(inspection.future_artifacts() <= resources.max_future_artifacts());
    assert!(inspection.verification_jobs().len() <= resources.max_inflight_verifications());
    assert!(inspection.local_artifacts() <= resources.max_cached_artifacts());
    assert!(inspection.outbox().len() <= resources.max_outbox_effects());
    assert!(inspection.resolution_jobs() <= resources.max_proof_requests());
    assert!(inspection.pools().len() <= resources.max_finality_pools());
    assert!(inspection.finality().len() <= resources.max_finality_pools());
    assert!(inspection.retained_artifact_references() <= resources.max_cached_artifacts());
    assert_eq!(
        inspection.pending_artifacts()
            + inspection.waiting_artifacts()
            + inspection.ready_artifacts().len()
            + inspection.dropped_artifacts(),
        inspection.cached_artifacts(),
        "every retained artifact must have exactly one lifecycle state"
    );
    assert_eq!(inspection.chain_progress().len(), profile.codec().chains());
    if let Some(producer) = inspection.producer() {
        assert_eq!(
            producer.pipeline_window(),
            u64::from(
                profile
                    .protocol()
                    .chain_limits()
                    .get(producer.chain())
                    .expect("the producer chain must be in the epoch")
                    .pipeline_window()
            )
        );
    }
}

#[test_traced]
fn storage_sync_releaser_stops_across_restart() {
    let executor = DeterministicRunner::timed(Duration::from_secs(60));
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(&context, ClusterOptions::new(899, 6)).await;
        cluster.set_storage_sync_interval(Duration::from_millis(20));
        cluster.start_one(0).await;
        cluster.await_ready(&[0]).await;

        cluster.crash(0).await;
        cluster.restart(0).await;
        cluster.crash(0).await;
    });
}

#[test_group("slow")]
#[test_traced]
fn checkpoint_compaction_soak_survives_a_bounded_restart() {
    let executor = DeterministicRunner::timed(Duration::from_secs(1800));
    executor.start(|context| async move {
        // Exercise several checkpoint intervals and retention windows before restarting.
        const NODES: usize = 6;
        const RETENTION: u64 = 8;
        const CHECKPOINT_INTERVAL: u64 = RETENTION * 4;
        const REQUIRED_CURSOR_ADVANCE: u64 = CHECKPOINT_INTERVAL * 3;
        const REQUIRED_VIEW_ADVANCE: u64 = RETENTION * 4;

        // Require progress on every chain within a bounded number of inspections.
        const BUILDS_PER_CHAIN: u64 = 4;
        const MAX_POLLS: usize = 12_000;

        let peers = [0usize, 1, 2, 3, 4];
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                latency: Duration::from_millis(15),
                jitter: Duration::from_millis(12),
                production: Duration::from_millis(100),
                view_retention: ViewDelta::new(RETENTION),
                ..ClusterOptions::new(900, NODES as u32)
            },
        )
        .await;
        let all = cluster.all_nodes();
        let chains = cluster.all_chains();
        cluster.set_checkpoint_interval(
            NonZeroU64::new(CHECKPOINT_INTERVAL).expect("checkpoint interval must be non-zero"),
        );
        cluster.start_all().await;

        // Record each engine's starting view, journal cursor, and finality floor.
        let mut initial_views = [0u64; NODES];
        let mut initial_cursors = [0u64; NODES];
        let mut previous_views = [0u64; NODES];
        let mut previous_cursors = [0u64; NODES];
        let mut previous_finality_floors = [0u64; NODES];
        for &node in &all {
            let inspection = cluster.inspect(node).await.expect("engine must remain live");
            initial_views[node] = inspection.view().get();
            initial_cursors[node] = inspection.cursor().get();
            previous_views[node] = inspection.view().get();
            previous_cursors[node] = inspection.cursor().get();
            previous_finality_floors[node] = inspection.finality_floor().get();
        }

        // Admit exactly four builds per producer. Consensus keeps advancing after production
        // stops, so the rest of the soak exercises protocol and storage work under a bounded
        // workload.
        for target in 1..=BUILDS_PER_CHAIN {
            cluster.produce_once();
            cluster.wait_produced(&all, target, Duration::from_secs(120)).await;
        }
        cluster.stop_producing();

        // Poll until views, journal cursors, and finality advance and every engine has pruned its
        // journal twice. No view, cursor, or finality floor may regress along the way.
        let mut observed_first_prune = [false; NODES];
        let mut observed_second_prune = [false; NODES];
        let mut max_finality_facts = [0usize; NODES];
        let mut completed = false;
        for poll in 0..MAX_POLLS {
            context.sleep(Duration::from_millis(50)).await;

            let mut views_advanced = true;
            let mut cursors_advanced = true;
            let mut chains_finalized = true;
            for &node in &all {
                let inspection = cluster.inspect(node).await.expect("engine must remain live");
                let view = inspection.view().get();
                let cursor = inspection.cursor().get();
                let finality_floor = inspection.finality_floor().get();
                assert!(view >= previous_views[node], "engine {node} must not regress its view");
                assert!(
                    cursor >= previous_cursors[node],
                    "engine {node} must not regress its journal cursor"
                );
                assert!(
                    finality_floor >= previous_finality_floors[node],
                    "engine {node} must not regress its finality floor"
                );
                previous_views[node] = view;
                previous_cursors[node] = cursor;
                previous_finality_floors[node] = finality_floor;
                max_finality_facts[node] =
                    max_finality_facts[node].max(inspection.finality().len());

                views_advanced &=
                    view.saturating_sub(initial_views[node]) >= REQUIRED_VIEW_ADVANCE;
                cursors_advanced &=
                    cursor.saturating_sub(initial_cursors[node]) >= REQUIRED_CURSOR_ADVANCE;
                chains_finalized &= chains.iter().all(|chain| {
                    inspection.chain_progress()[*chain as usize]
                        .finalized()
                        .get()
                        >= BUILDS_PER_CHAIN
                });
            }
            cluster.observe_finality(&all).await;

            if poll.is_multiple_of(10) {
                for &node in &all {
                    let sections = cluster.journal_sections(node).await;
                    if matches!(sections.as_slice(), [section] if *section >= 1) {
                        observed_first_prune[node] = true;
                    }
                    if matches!(sections.as_slice(), [section] if *section >= 2) {
                        observed_second_prune[node] = true;
                    }
                }
            }

            if views_advanced
                && cursors_advanced
                && chains_finalized
                && observed_first_prune.iter().all(|observed| *observed)
                && observed_second_prune.iter().all(|observed| *observed)
            {
                completed = true;
                break;
            }
        }
        assert!(completed, "cluster must complete the bounded storage soak");
        assert!(
            max_finality_facts.iter().all(|facts| *facts >= 2),
            "jittered execution must expose multiple concurrent finality facts: {max_finality_facts:?}"
        );
        for &node in &all {
            assert!(cluster.checkpoint_blobs(node).await > 0);
        }

        // Crash engine 5 and let its peers advance less than one retention window.
        let before = cluster.inspect(5).await.expect("engine must remain live");
        let application = cluster.app(5).log();
        cluster.crash(5).await;
        cluster
            .wait_view(
                &peers,
                View::new(before.view().get() + RETENTION / 2),
                Duration::from_secs(12),
            )
            .await;
        for node in peers {
            let advanced = cluster
                .inspect(node)
                .await
                .expect("peer must remain live")
                .view()
                .get()
                .saturating_sub(before.view().get());
            assert!(
                advanced < RETENTION,
                "peer {node} must stay within retention during the restart, advanced {advanced} views"
            );
        }

        // The restarted engine opens a new generation over the same application.
        cluster.restart(5).await;
        let recovered = cluster.inspect(5).await.expect("engine must restart");
        assert_eq!(recovered.generation(), Generation::new(before.generation().get() + 1));
        cluster.observe_finality(&all).await;
        assert!(Arc::ptr_eq(&application, &cluster.app(5).log()));

        // Recovery may discard the latest rolled section when no barrier reached it before the
        // crash, and it retains the first section the durable checkpoint does not cover. A
        // checkpoint published right after recovery prunes everything below the live section, and
        // the live section's blob appears only on its first append. The soak above already
        // observed two completed rolls, so only that uncovered section and the live suffix may
        // survive the restart.
        let sections = cluster.journal_sections(5).await;
        assert!(
            sections.len() <= 2,
            "restart must retain at most the uncovered prefix and the live suffix: {sections:?}"
        );

        // Production resumes and every chain finalizes one more block.
        cluster.produce_once();
        cluster
            .wait_finalized_all(BUILDS_PER_CHAIN + 1, Duration::from_secs(360))
            .await;
        cluster.observe_finality(&all).await;
    });
}

#[test_group("slow")]
#[test_traced]
fn retained_artifacts_plateau_across_retention_windows() {
    let executor = DeterministicRunner::timed(Duration::from_secs(900));
    executor.start(|context| async move {
        // Observe a full committee across successive view retention windows.
        const NODES: usize = 6;
        const RETENTION: u64 = 16;
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                latency: Duration::from_millis(10),
                production: Duration::from_millis(100),
                view_retention: ViewDelta::new(RETENTION),
                ..ClusterOptions::new(91, NODES as u32)
            },
        )
        .await;
        cluster.set_checkpoint_interval(
            NonZeroU64::new(RETENTION * 4).expect("checkpoint interval must be non-zero"),
        );
        let fixture = cluster.fixture();
        let bounds = Profile::new::<Suite>(
            fixture.config.clone(),
            Role::Validator(Participant::new(0)),
            Tuning {
                view_timeout: Duration::from_millis(500),
                production_interval: Duration::from_millis(100),
                view_retention: ViewDelta::new(RETENTION),
                ..Tuning::default()
            },
        )
        .expect("cluster profile must be valid");
        cluster.start_all().await;
        cluster.produce();

        // Advance every node past `target` while checking every variable-size Inspection field
        // against the profile-derived ceilings the engines use.
        let advance_past = async |cluster: &mut Cluster<Suite>, target: u64| {
            for _ in 0..4000 {
                cluster.refresh();
                context.sleep(Duration::from_millis(50)).await;
                let mut lowest = u64::MAX;
                for node in 0..NODES {
                    let inspection = cluster
                        .inspect(node)
                        .await
                        .unwrap_or_else(|| panic!("engine {node} must still be running"));
                    lowest = lowest.min(inspection.view().get());
                    assert_profile_resource_bounds(&inspection, &bounds);
                }
                if lowest >= target {
                    for node in 0..NODES {
                        let checkpoints = cluster.checkpoint_blobs(node).await;
                        assert!(
                            (1..=2).contains(&checkpoints),
                            "node {node} must retain one or two checkpoint slots, retained {checkpoints}"
                        );

                        // The post-checkpoint section is created lazily by its first append, so
                        // a fully covered journal may have no physical suffix.
                        let sections = cluster.journal_sections(node).await;
                        assert!(
                            sections.len() <= 2,
                            "node {node} must retain at most two journal sections: {sections:?}"
                        );
                    }
                    return;
                }
            }
            panic!("cluster must advance past view {target}");
        };

        // Warm through the richest retained window, then keep checking the same independent
        // ceilings and complete durable-blob inventory across several later windows.
        for target in [RETENTION * 8, RETENTION * 10, RETENTION * 12] {
            advance_past(&mut cluster, target).await;
        }
    });
}

/// Runs on real FN-DSA keys, so recovery replays persisted real signatures and certificates.
#[test_traced]
fn n7_f1_cluster_survives_crash_and_recovery() {
    let executor = DeterministicRunner::timed(Duration::from_secs(600));
    executor.start(|context| async move {
        let mut cluster = Cluster::<FnDsa>::new(&context, ClusterOptions::new(81, 7)).await;
        cluster.start_all().await;

        // Keep production poll-driven so the prefix checker observes every bounded diagnostic
        // tail even when persistence becomes fast enough to order hundreds of blocks per tick.
        cluster.produce_every(1);

        cluster
            .wait_finalized_all(1, Duration::from_secs(120))
            .await;

        // Crash one validator uncleanly. The remaining n - 1 = 6 >= n - f keep finalizing.
        cluster.crash(6).await;
        let rest = [0usize, 1, 2, 3, 4, 5];
        cluster
            .wait_finalized(&rest, &[0, 1, 2, 3, 4, 5], 2, Duration::from_secs(120))
            .await;

        // The crashed node recovers from its own durable prefix and catches up.
        cluster.restart(6).await;
        cluster
            .wait_finalized_all(3, Duration::from_secs(240))
            .await;
        cluster.observe_finality(&cluster.all_nodes()).await;
    });
}

/// Crashes and restarts four nodes in turn under jitter, each long enough for its peers to pass
/// its retention window, and returns the runtime's auditor state.
fn run_hailstorm(seed: u64) -> String {
    // Crash different validators in a fixed order while the retention window turns over.
    const NODES: usize = 6;
    const RETENTION: u64 = 4;
    const CRASHES: [usize; 4] = [5, 2, 4, 1];

    let executor = DeterministicRunner::new(
        commonware_runtime::deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(900))),
    );
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                latency: Duration::from_millis(15),
                jitter: Duration::from_millis(12),
                production: Duration::from_millis(100),
                view_retention: ViewDelta::new(RETENTION),
                ..ClusterOptions::new(200 + seed, NODES as u32)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.produce_every(5);

        let all = cluster.all_nodes();
        let mut finalized_height = 1;
        cluster
            .wait_finalized_all(finalized_height, Duration::from_secs(240))
            .await;

        // Each restarted node must catch up beyond its retention window before the next crash.
        for crashed in CRASHES {
            let before = cluster
                .inspect(crashed)
                .await
                .expect("engine must remain live before the crash");
            let generation = before.generation();
            let crashed_view = before.view();
            cluster.crash(crashed).await;

            let survivors = all
                .iter()
                .copied()
                .filter(|node| *node != crashed)
                .collect::<Vec<_>>();
            let survivor_view = View::new(crashed_view.get() + RETENTION + 2);
            cluster
                .wait_view(&survivors, survivor_view, Duration::from_secs(24))
                .await;

            cluster.restart(crashed).await;
            let recovered = cluster
                .inspect(crashed)
                .await
                .expect("restarted engine must remain live");
            assert_eq!(
                recovered.generation(),
                Generation::new(generation.get() + 1)
            );

            cluster
                .wait_view(
                    &all,
                    View::new(survivor_view.get() + 2),
                    Duration::from_secs(36),
                )
                .await;
            finalized_height += 1;
            cluster
                .wait_finalized_all(finalized_height, Duration::from_secs(360))
                .await;
            cluster.observe_finality(&all).await;
        }

        finalized_height += 1;
        cluster
            .wait_finalized_all(finalized_height, Duration::from_secs(360))
            .await;
        cluster.observe_finality(&all).await;
        context.auditor().state()
    })
}

#[test_group("slow")]
#[test_traced]
fn hailstorm_restarts_catch_up_beyond_retention() {
    assert_eq!(run_hailstorm(0), run_hailstorm(0));
}

#[test_traced]
fn staggered_startup_recovers_after_initial_asynchrony() {
    let executor = DeterministicRunner::timed(Duration::from_secs(600));
    executor.start(|context| async move {
        // Start the members of a one-fault committee at different times.
        const NODES: usize = 6;

        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                latency: Duration::from_millis(40),
                jitter: Duration::from_millis(35),
                production: Duration::from_millis(100),
                view_retention: ViewDelta::new(4),
                ..ClusterOptions::new(201, NODES as u32)
            },
        )
        .await;
        cluster
            .set_network_conditions(Duration::from_millis(40), Duration::from_millis(35), 0.0)
            .await;
        cluster.produce_every(5);

        for node in 0..NODES {
            cluster.start_one(node).await;
            cluster.await_ready(&[node]).await;
            context.sleep(Duration::from_millis(200)).await;
        }
        context.sleep(Duration::from_secs(2)).await;
        cluster
            .set_network_conditions(Duration::from_millis(40), Duration::from_millis(35), 1.0)
            .await;

        let all = cluster.all_nodes();
        for height in 1..=3 {
            cluster
                .wait_finalized_all(height, Duration::from_secs(360))
                .await;
            cluster.observe_finality(&all).await;
        }
    });
}

#[test_group("slow")]
#[test_traced]
fn n11_f2_finalizes_under_partition_and_heal() {
    let executor = DeterministicRunner::timed(Duration::from_secs(900));
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(64),
                ..ClusterOptions::new(82, 11)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.produce_every(10);

        cluster.wait_finalized_all(1, Duration::from_secs(60)).await;

        // Cut a two-node minority off. The nine-node majority is exactly n - f and keeps going.
        let majority = [0usize, 1, 2, 3, 4, 5, 6, 7, 8];
        let minority = [9usize, 10];
        cluster.partition(&majority, &minority).await;
        cluster
            .wait_finalized(
                &majority,
                &[0, 1, 2, 3, 4, 5, 6, 7, 8],
                2,
                Duration::from_secs(60),
            )
            .await;

        // After healing, the minority resumes finality progress with the majority.
        cluster.heal().await;
        cluster.wait_finalized_all(2, Duration::from_secs(60)).await;
        cluster.observe_finality(&cluster.all_nodes()).await;
    });
}

/// Validator 0 withholds its votes but forwards V-QCs that carry them. Its links are fast, so
/// each V-QC reaches the others before their own votes do. Their proofs still keep up with their
/// views, because they use the votes they hold.
#[test_traced]
fn a_withheld_vote_cannot_stop_proven_finality() {
    deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(&context, ClusterOptions::new(83, 6)).await;
        cluster.start_all().await;
        let honest = [1, 2, 3, 4, 5];
        let slow = Link {
            latency: Duration::from_millis(40),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        for from in honest {
            cluster.block(Plane::Consensus, 0, from);
            for to in honest {
                if from != to {
                    cluster.set_link(from, to, slow.clone()).await;
                }
            }
        }
        cluster
            .wait_view(&honest, View::new(10), Duration::from_secs(10))
            .await;

        // Validator 0's own views end without a leader. Every other view is proven as soon as the
        // slow votes arrive.
        for _ in 0..50 {
            context.sleep(Duration::from_millis(100)).await;
            for node in honest {
                let inspection = cluster.inspect(node).await.unwrap();
                let floor = inspection.finality_floor();
                assert!(
                    inspection.view().get() - floor.get() <= 4,
                    "node {node} in view {} must have proven more than view {floor}",
                    inspection.view(),
                );
            }
        }
    });
}

/// The validator that produces chain 5 in the isolation tests.
const PAYMENT_PRODUCER: usize = 5;

/// Asserts that no observer finalized chain 5 above `ceiling`.
fn check_isolated_heights(heights: impl IntoIterator<Item = (usize, u64)>, ceiling: u64) {
    for (node, height) in heights {
        assert!(
            height <= ceiling,
            "observer {node} must not finalize chain 5 above {ceiling}, finalized {height}"
        );
    }
}

#[test]
#[should_panic(expected = "observer 1 must not finalize chain 5 above 2, finalized 3")]
fn a_lagging_observer_cannot_hide_an_isolation_violation() {
    check_isolated_heights([(0, 0), (1, 3), (2, 2)], UNCERTIFIED_WINDOW);
}

/// Cuts every incoming data-plane link to chain 5's producer while the other chains advance, and
/// checks that chain 5 finalizes no higher than `ceiling` and that nobody certifies it.
async fn finality_without_votes_at_the_producer(
    context: &deterministic::Context,
    payments: bool,
    ceiling: u64,
    timeout: Duration,
) {
    // Isolate the same producer with and without payments enabled.
    const PRODUCER: usize = PAYMENT_PRODUCER;

    let mut options = ClusterOptions::new(94, 6);
    if payments {
        let mut limits = vec![PathLimits::new(2, 1); 6];
        limits[PRODUCER] = PathLimits::new(0, 0);
        options.chain_limits = Some(limits);
        options.payments = true;
    }
    let mut cluster = Cluster::<Suite>::new(context, options).await;
    let reporter = RecordingReporter::default();
    let others = (0..6).filter(|node| *node != PRODUCER).collect::<Vec<_>>();
    cluster
        .launch(LaunchSpec::new(0).reporter(reporter.clone()))
        .await;
    for &node in &others {
        if node != 0 {
            cluster.start_one(node).await;
        }
        cluster.block(Plane::Data, node, PRODUCER);
    }
    cluster.start_one(PRODUCER).await;
    cluster.await_ready(&cluster.all_nodes()).await;
    cluster.produce();

    let deadline = context.current() + timeout;
    let mut control = [0; PRODUCER];
    while context.current() < deadline {
        context.sleep(Duration::from_secs(2)).await;
        let mut heights = [0; PRODUCER];
        for &node in &others {
            let inspection = cluster
                .inspect(node)
                .await
                .expect("engine must remain live");
            let chains = inspection.chain_progress();
            heights[node] = chains[PRODUCER].finalized().get();
            control[node] = chains[0].finalized().get();
        }
        check_isolated_heights(heights.into_iter().enumerate(), ceiling);
    }
    assert!(
        control.iter().all(|h| *h > 0),
        "chain 0 must progress at every observer: {control:?}"
    );

    // Observer 0 receives every certificate. Votes travel only to their producer, so a certificate
    // of chain 5 would mean that some reached it.
    let certified = reporter
        .activities()
        .into_iter()
        .filter_map(|activity| match activity {
            Activity::ProtocolAccepted { artifact, .. } => match artifact.as_ref() {
                Artifact::DaCertificate(certificate) => Some(certificate.header().chain().index()),
                _ => None,
            },
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    assert!(
        !certified.is_empty() && !certified.contains(&PRODUCER),
        "{certified:?}"
    );
    cluster.observe_finality(&others).await;
}

/// A validator recovers a certificate it missed before GST even when no peer sends it again. The
/// validator is cut off on every plane while the payment chain's producer certifies a block and its
/// peers place it, and the producer then builds nothing more. Once delivery recovers, the validator
/// recovers the certificate of the placed tip, although no later proposal carries it because the
/// chain stops advancing.
#[test_traced]
fn a_validator_recovers_the_certificate_of_a_placed_payment_tip() {
    // Let the payment producer advance while one validator misses its certificate.
    const PRODUCER: usize = PAYMENT_PRODUCER;
    const LAGGARD: usize = 0;
    let executor = DeterministicRunner::timed(Duration::from_secs(600));
    executor.start(|context| async move {
        let mut chain_limits = vec![PathLimits::new(2, 1); 6];
        chain_limits[PRODUCER] = PathLimits::new(0, 0);
        let mut cluster = Cluster::<Mock>::new(
            &context,
            ClusterOptions {
                chain_limits: Some(chain_limits),
                payments: true,
                ..ClusterOptions::new(97, 6)
            },
        )
        .await;
        let others = (0..6).filter(|node| *node != LAGGARD).collect::<Vec<_>>();
        let planes = [
            Plane::Data,
            Plane::Consensus,
            Plane::Certificates,
            Plane::Resolver,
        ];
        cluster.start_all().await;
        cluster.produce();
        let chain = [PRODUCER as u32];
        cluster
            .wait_finalized(&cluster.all_nodes(), &chain, 3, Duration::from_secs(120))
            .await;

        // Cut the laggard off while its peers certify and place what the producer builds next.
        for &node in &others {
            for plane in planes {
                cluster.block(plane, node, LAGGARD);
            }
        }
        let certified = |inspection: &Inspection<Sha256Digest>| {
            inspection.chain_progress()[PRODUCER].certified()
        };
        let behind = certified(
            &cluster
                .inspect(LAGGARD)
                .await
                .expect("laggard must be live"),
        );
        assert!(
            cluster
                .wait_until(
                    &others,
                    Duration::from_secs(240),
                    Duration::from_millis(100),
                    |inspection| { certified(inspection) > behind }
                )
                .await,
            "peers must certify the producer's next block without the laggard"
        );
        cluster.app(PRODUCER).pause_building();
        let mut placed = Height::new(u64::MAX);
        for &node in &others {
            let inspection = cluster.inspect(node).await.expect("peer must be live");
            placed = placed.min(certified(&inspection));
        }

        // Once delivery recovers, the laggard holds the certificate its peers placed.
        for &node in &others {
            for plane in planes {
                cluster.unblock(plane, node, LAGGARD);
            }
        }
        assert!(
            cluster
                .wait_until(
                    &[LAGGARD],
                    Duration::from_secs(240),
                    Duration::from_millis(100),
                    |inspection| { certified(inspection) >= placed }
                )
                .await,
            "the laggard must recover the certificate of the placed tip"
        );
    });
}

/// The pipeline window of chain 5 in [`finality_without_votes_at_the_producer`] without payment
/// chains. The chain finalizes up to this height with no certificates at all.
const UNCERTIFIED_WINDOW: u64 = 2;

/// Only a payment chain's producer assembles its certificates, from the DA votes sent to it alone.
/// A producer that receives no vote certifies nothing, and the chain places only certified blocks,
/// so it finalizes nothing.
#[test_group("slow")]
#[test_traced]
fn payment_chain_stalls_when_its_producer_receives_no_vote() {
    let executor = DeterministicRunner::timed(Duration::from_secs(300));
    executor.start(|context| async move {
        finality_without_votes_at_the_producer(&context, true, 0, Duration::from_secs(30)).await;
    });
}

/// Without payment chains only the producer recovers its certificates, so the same isolation
/// stalls the chain within its pipeline window.
#[test_group("slow")]
#[test_traced]
fn chain_without_payments_stalls_when_its_producer_receives_no_vote() {
    let executor = DeterministicRunner::timed(Duration::from_secs(300));
    executor.start(|context| async move {
        finality_without_votes_at_the_producer(
            &context,
            false,
            UNCERTIFIED_WINDOW,
            Duration::from_secs(15),
        )
        .await;
    });
}

/// A certified-only chain still certifies and finalizes at every node, although only its producer
/// recovers and publishes its certificates.
#[test_traced]
fn certified_only_chain_stays_live() {
    // Run the last chain with no proposal suffix or vote extensions.
    const CHAIN: u32 = 5;

    let executor = DeterministicRunner::timed(Duration::from_secs(300));
    executor.start(|context| async move {
        let mut chain_limits = vec![PathLimits::new(2, 1); 6];
        chain_limits[CHAIN as usize] = PathLimits::new(0, 0);
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                chain_limits: Some(chain_limits),
                ..ClusterOptions::new(95, 6)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.produce();
        let nodes = cluster.all_nodes();
        cluster
            .wait_finalized(&nodes, &[CHAIN], 4, Duration::from_secs(60))
            .await;

        // Without payment chains no producer forms receipts.
        assert_eq!(metric_total(&context.encode(), "receipts_total"), 0);
    });
}

/// The producer can collect an `n - f` receipt after publishing an `n - 2f` certificate.
/// Every node continues to finalize blocks on the payment chain.
#[test_traced]
fn a_payment_producer_forms_receipts() {
    // Check receipts on the payment chain assigned to the last validator.
    const CHAIN: u32 = 5;

    let executor = DeterministicRunner::timed(Duration::from_secs(300));
    executor.start(|context| async move {
        let mut chain_limits = vec![PathLimits::new(2, 1); 6];
        chain_limits[CHAIN as usize] = PathLimits::new(0, 0).with_pipeline_window(4).unwrap();
        let mut cluster = Cluster::<Mock>::new(
            &context,
            ClusterOptions {
                chain_limits: Some(chain_limits),
                payments: true,
                ..ClusterOptions::new(98, 6)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.produce();
        let nodes = cluster.all_nodes();
        cluster
            .wait_finalized(&nodes, &[CHAIN], 4, Duration::from_secs(60))
            .await;
        let receipts = metric_total(&context.encode(), "receipts_total");
        assert!(
            receipts >= 1,
            "the payment producer must form receipts, formed {receipts}"
        );
    });
}

#[test_traced]
fn stalled_producer_does_not_block_other_chains() {
    let executor = DeterministicRunner::timed(Duration::from_secs(600));
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(&context, ClusterOptions::new(92, 6)).await;
        let fixture = cluster.fixture();
        let bounds = Profile::new::<Suite>(
            fixture.config.clone(),
            Role::Validator(Participant::new(0)),
            Tuning {
                view_timeout: Duration::from_millis(500),
                production_interval: Duration::from_millis(100),
                view_retention: ViewDelta::new(16),
                ..Tuning::default()
            },
        )
        .expect("cluster profile must be valid");
        cluster.start_all().await;

        // Producer five never returns a body. The other producers, including every scheduled
        // leader when its turn arrives, must continue through multiple full leader rotations.
        cluster.produce_except(&[5]);
        let all = cluster.all_nodes();
        let starting_view = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        cluster
            .wait_finalized(&all, &[0, 1, 2, 3, 4], 3, Duration::from_secs(240))
            .await;
        cluster
            .wait_view(
                &all,
                View::new(starting_view.get() + 12),
                Duration::from_secs(24),
            )
            .await;

        for &node in &all {
            let inspection = cluster
                .inspect(node)
                .await
                .expect("engine must remain live");
            assert_profile_resource_bounds(&inspection, &bounds);
            let stalled = inspection
                .chain_progress()
                .iter()
                .find(|progress| progress.chain().get() == 5)
                .expect("stalled chain must be tracked");
            assert_eq!(stalled.known().get(), 0);
            assert_eq!(stalled.finalized().get(), 0);
        }
        assert_eq!(cluster.app(5).log().lock().built, 0);
        cluster.observe_finality(&all).await;
    });
}

/// One validator misses the producer header but receives its certificate. Both policies
/// must keep finalizing the unrelated chain under the same loss schedule.
#[test_traced]
fn certificate_first_delivery_preserves_other_chain_progress() {
    assert_eq!(Tuning::default().proposal_policy, ProposalPolicy::Endorsed);
    for policy in [ProposalPolicy::Endorsed, ProposalPolicy::TipAnchored] {
        DeterministicRunner::seeded(617).start(|context| async move {
            let mut cluster = Cluster::<Mock>::new_with_producers(
                &context,
                ClusterOptions {
                    extras: 1,
                    ..ClusterOptions::new(617, 6)
                },
                vec![Participant::new(0), Participant::new(1)],
            )
            .await;
            cluster.set_proposal_policy(policy);
            cluster.start_all().await;

            // Block the producer's data plane to the laggard, then relay only the certificate of
            // the block the other validators just certified.
            cluster.block(Plane::Data, 0, 5);
            cluster.set_directed_success_rate(2, 5, 0.75).await;
            cluster.app(0).permit_builds(1);
            let certified =
                |state: &Inspection<Sha256Digest>| state.chain_progress()[0].certified().get() >= 1;
            let timeout = Duration::from_secs(5);
            assert!(
                cluster
                    .wait_until(&[0], timeout, Duration::from_millis(10), certified)
                    .await
            );
            let fixture = cluster.fixture();
            let commitment = cluster.app(0).log().lock().builds[0].1;
            let certificate =
                fixture.da_certificate(fixture.transaction_header(ChainId::new(0), commitment));
            let (mut relay, _receiver) = cluster.tap(6, 0).await;
            let _ = relay.send(
                Recipients::One(cluster.identity(5)),
                Envelope::new(
                    fixture.config.epoch(),
                    DataMessage::DaCertificate(certificate),
                )
                .encode(),
                true,
            );
            let reached = cluster
                .wait_until(&[5], timeout, Duration::from_millis(10), certified)
                .await;
            assert!(reached, "{policy:?} must deliver the certificate");

            // The DA-vote watermark also advances on retirement. Check the actual application
            // calls to distinguish certification from prior validation.
            assert!(cluster.app(5).log().lock().verifications.is_empty());
            let start = context.current();
            cluster.app(1).permit_builds(4);
            cluster
                .wait_finalized(&cluster.all_nodes(), &[1], 4, Duration::from_secs(30))
                .await;
            let elapsed = context.current().duration_since(start).unwrap();
            tracing::info!(?policy, ?elapsed, "unrelated chain finalized four blocks");
        });
    }
}

#[test_group("slow")]
#[test_traced]
fn lossy_jittered_network_converges_after_healing() {
    let executor = DeterministicRunner::timed(Duration::from_secs(900));
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(&context, ClusterOptions::new(93, 6)).await;
        cluster.start_all().await;
        cluster.produce_every(5);

        let all = cluster.all_nodes();
        cluster
            .wait_finalized_all(1, Duration::from_secs(120))
            .await;

        // Messages are dropped and links have variable latency. Duplication, held delivery, and
        // reordering are left to other scenarios.
        cluster
            .set_network_conditions(Duration::from_millis(40), Duration::from_millis(35), 0.55)
            .await;
        cluster.produce_once();
        cluster
            .observe_finality_progress(&all, Duration::from_secs(5))
            .await;
        cluster.stop_producing();
        cluster.heal().await;

        cluster.produce_every(5);
        cluster
            .wait_finalized_all(2, Duration::from_secs(240))
            .await;
        cluster.observe_finality(&all).await;
    });
}

/// Returns whether `node` serves a proof for `view` that `accepts` approves within `rounds`
/// polls.
async fn wait_served(
    context: &impl commonware_runtime::Clock,
    cluster: &Cluster<Suite>,
    node: usize,
    view: View,
    rounds: usize,
    accepts: impl Fn(&ViewProof<Suite, Sha256Digest>) -> bool,
) -> bool {
    for _ in 0..rounds {
        if cluster
            .serve(node, view)
            .await
            .as_deref()
            .is_some_and(&accepts)
        {
            return true;
        }
        context.sleep(Duration::from_millis(25)).await;
    }
    false
}

#[test_traced]
fn duplicated_reordered_certificates_converge_after_healing() {
    let executor = DeterministicRunner::new(
        DeterministicConfig::new()
            .with_seed(3)
            .with_timeout(Some(Duration::from_secs(600))),
    );
    executor.start(|context| async move {
        // Replay certificates from an extra peer to the isolated validator.
        const EXTRA: usize = 6;
        const TARGET: usize = 5;
        const RETENTION: u64 = 16;
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                extras: 1,
                latency: Duration::from_millis(200),
                jitter: Duration::from_millis(150),
                view_retention: ViewDelta::new(RETENTION),
                ..ClusterOptions::new(3, 6)
            },
        )
        .await;

        cluster.start_all().await;
        cluster.produce_once();

        let all = cluster.all_nodes();
        let majority = [0usize, 1, 2, 3, 4];
        let minority = [TARGET];
        cluster
            .wait_finalized_all(1, Duration::from_secs(240))
            .await;
        cluster.stop_producing();

        // Isolate the target and fabricate V-QCs for later views. No vote for those has reached
        // it, so it cannot take the voters for equivocators.
        cluster.partition(&majority, &minority).await;
        let fixture = cluster.fixture();
        let epoch = fixture.config.epoch();
        let target_view = cluster
            .inspect(TARGET)
            .await
            .expect("target must remain live")
            .view()
            .get();
        let [earliest, earlier, later] =
            [2, 3, 4].map(|ahead| fixture.vqc(View::new(target_view + ahead)));
        let (mut sender, _receiver) = cluster.tap(EXTRA, 2).await;
        let recipient = Recipients::One(cluster.identity(TARGET));

        // The latest exit arrives first and twice. The target leaves its view through it, and the
        // ones before it change nothing.
        for certificate in [&later, &later, &earlier, &earliest] {
            let _ = sender.send(
                recipient.clone(),
                Envelope::new(epoch, CertificateMessage::Vqc(certificate.clone())).encode(),
                true,
            );
        }

        // The target serves the exit it left through, also after a crash.
        for restarted in [false, true] {
            if restarted {
                assert!(cluster.flush(TARGET), "target must remain live");
                context.sleep(Duration::from_millis(100)).await;
                cluster.crash(TARGET).await;
                cluster.restart(TARGET).await;
            }
            let served =
                wait_served(
                    &context,
                    &cluster,
                    TARGET,
                    later.view(),
                    400,
                    |proof| match proof {
                        ViewProof::Vqc(proof) => proof.as_ref() == &later,
                        ViewProof::Lqc(proof) => proof.view() >= later.view(),
                        ViewProof::Nullification(_) => false,
                    },
                )
                .await;
            assert!(
                served,
                "target must serve its exit (restarted: {restarted})"
            );
            let view = cluster
                .inspect(TARGET)
                .await
                .expect("target must remain live")
                .view();
            assert!(view > later.view(), "target must pass the latest exit");
        }
        cluster
            .observe_finality_progress(&all, Duration::from_secs(2))
            .await;

        // By now the others no longer hold what they signed in the fabricated views.
        let retired = View::new(later.view().get() + 2 * RETENTION);
        cluster
            .wait_view(&majority, retired, Duration::from_secs(300))
            .await;
        cluster.heal().await;
        cluster.produce_once();
        cluster
            .wait_finalized_all(2, Duration::from_secs(360))
            .await;
        cluster.observe_finality(&all).await;
    });
}

#[test_group("slow")]
#[test_traced]
fn validator_recovers_durable_state_within_retention_window() {
    let executor = DeterministicRunner::timed(Duration::from_secs(900));
    executor.start(|context| async move {
        // Restart the validator while its peers can still supply the missed views.
        const RETENTION: u64 = 16;

        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(RETENTION),
                ..ClusterOptions::new(94, 6)
            },
        )
        .await;

        let all = cluster.all_nodes();
        let peers = [0usize, 1, 2, 3, 4];
        cluster.start_all().await;
        cluster.produce_once();
        cluster
            .wait_produced(&[5], 1, Duration::from_secs(120))
            .await;
        cluster
            .wait_finalized_all(1, Duration::from_secs(240))
            .await;

        let before = cluster.inspect(5).await.expect("engine must remain live");
        let produced_before = before.produced_blocks();
        let finalized_height_before = before
            .chain_progress()
            .iter()
            .map(|progress| progress.finalized().get())
            .min()
            .expect("inspection must cover every producer chain");
        let crashed_view = before.view();
        let recovery_view = View::new(crashed_view.get() + 4);
        let application = cluster.app(5).log();
        let built_before = application.lock().built;

        // This is a real restart. The validator has already built and durably authorized a signed
        // producer block. Its full actor tree stops before peers advance within the retained view
        // horizon, and then the same storage partitions and application attachment reopen.
        cluster.crash(5).await;
        cluster
            .wait_view(&peers, recovery_view, Duration::from_secs(12))
            .await;
        for peer in peers {
            let view = cluster
                .inspect(peer)
                .await
                .expect("peer must remain live")
                .view();
            let advanced = view.get().saturating_sub(crashed_view.get());
            assert!(advanced > 0 && advanced < RETENTION);
        }

        // The restarted engine keeps its production state and application attachment.
        cluster.restart(5).await;
        assert!(Arc::ptr_eq(&application, &cluster.app(5).log()));
        let recovered = cluster
            .inspect(5)
            .await
            .expect("restarted engine must remain live");
        assert_eq!(recovered.produced_blocks(), produced_before);
        cluster.observe_finality(&all).await;
        cluster
            .wait_view(&all, recovery_view, Duration::from_secs(12))
            .await;

        // Production resumes on the recovered engine and finality advances.
        cluster.produce_once();
        cluster
            .wait_produced(&[5], produced_before + 1, Duration::from_secs(240))
            .await;
        cluster
            .wait_finalized_all(finalized_height_before + 1, Duration::from_secs(360))
            .await;
        assert!(application.lock().built > built_before);
        cluster.observe_finality(&all).await;
    });
}

#[test_traced]
fn all_validators_recover_durable_timeout_batch_before_certificate() {
    let executor = DeterministicRunner::timed(Duration::from_secs(300));
    executor.start(|context| async move {
        // Use a peer outside the committee to witness the validators' timeout publications.
        const NODES: usize = 6;
        const EXTRA: usize = NODES;
        let stalled = View::new(1);
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                extras: 1,
                ..ClusterOptions::new(103, NODES as u32)
            },
        )
        .await;
        let fixture = cluster.fixture();
        let offline = fixture.config.leader(stalled).get() as usize;
        let online = (0..NODES)
            .filter(|node| *node != offline)
            .collect::<Vec<_>>();

        // No peer can circulate a timeout share before the crash. The extra identity only
        // witnesses each engine's post-sync publication.
        cluster
            .set_network_conditions(Duration::from_millis(2), Duration::ZERO, 0.0)
            .await;
        let (_relay, mut egress) = cluster.tap(EXTRA, 1).await;
        for &node in &online {
            cluster.set_directed_success_rate(node, EXTRA, 1.0).await;
            cluster.start_one(node).await;
        }
        cluster.await_ready(&online).await;

        // Every online validator publishes a no-vote and a nullify for the stalled view, and never
        // a vote.
        let bounds = fixture
            .codec()
            .encoded_bounds::<Suite, Sha256Digest>()
            .expect("wire bounds must be valid");
        let wire = EnvelopeConfig {
            max_frame_bytes: bounds.max_consensus_frame_bytes(),
            epoch: fixture.config.epoch(),
            payload: fixture.codec(),
        };
        let mut novoters = BTreeSet::new();
        let mut nullifiers = BTreeSet::new();
        for _ in 0..1000 {
            let (sender, message) = select! {
                message = egress.recv() => message.expect("timeout publication must remain observable"),
                () = context.sleep(Duration::from_millis(10)) => {
                    if novoters.len() == online.len() && nullifiers.len() == online.len() {
                        break;
                    }
                    continue;
                },
            };
            let message =
                Envelope::<ConsensusMessage<Suite, Sha256Digest>>::decode_cfg(message, &wire)
                    .expect("engine must emit canonical consensus traffic")
                    .into_payload();
            match message {
                ConsensusMessage::NoVote(novote) if novote.round().view() == stalled => {
                    assert!(
                        fixture
                            .verifier
                            .verify_novote(&mut test_rng(), &novote, &Sequential)
                    );
                    novoters.insert(sender);
                }
                ConsensusMessage::Nullify(nullify) if nullify.round().view() == stalled => {
                    assert!(fixture.verifier.verify_nullify(
                        &mut test_rng(),
                        &nullify,
                        &Sequential
                    ));
                    nullifiers.insert(sender);
                }
                ConsensusMessage::Vote(vote) if vote.round().view() == stalled => {
                    panic!("a validator that durably chose novote in view 1 must not vote")
                }
                _ => {}
            }
            if novoters.len() == online.len() && nullifiers.len() == online.len() {
                break;
            }
        }
        assert_eq!(novoters.len(), online.len());
        assert_eq!(nullifiers.len(), online.len());

        // Each validator holds its durable timeout batch and no exit proof, then crashes.
        let mut generations = BTreeMap::new();
        for &node in &online {
            let inspection = cluster.inspect(node).await.expect("engine must remain live");
            assert_eq!(inspection.view(), stalled);
            assert_eq!(inspection.local_artifacts(), 2);
            assert!(inspection.pending_barrier().is_none());
            assert!(cluster.serve(node, stalled).await.is_none());
            generations.insert(node, inspection.generation());
        }
        for &node in &online {
            cluster.crash(node).await;
        }

        // Restart on a healthy network. Each recovered engine opens a new generation.
        cluster
            .set_network_conditions(Duration::from_millis(2), Duration::ZERO, 1.0)
            .await;
        for &node in &online {
            cluster.restart(node).await;
            let recovered = cluster.inspect(node).await.expect("engine must restart");
            assert_eq!(
                recovered.generation(),
                Generation::new(generations[&node].get() + 1)
            );
        }

        // The recovered timeout batches must exit view 1.
        let mut exited = false;
        for _ in 0..1000 {
            context.sleep(Duration::from_millis(10)).await;
            exited = true;
            for &node in &online {
                let inspection = cluster.inspect(node).await.expect("engine must remain live");
                exited &= inspection.view() > stalled;
            }
            if exited {
                break;
            }
        }
        if !exited {
            let mut stalled = Vec::new();
            for &node in &online {
                let inspection = cluster.inspect(node).await.expect("engine must remain live");
                stalled.push((
                    node,
                    inspection.view(),
                    inspection.cached_artifacts(),
                    inspection.pending_artifacts(),
                    inspection.waiting_artifacts(),
                    inspection.local_artifacts(),
                    inspection.outbox().len(),
                ));
            }
            panic!("recovered timeout batches must exit view 1: {stalled:?}");
        }

        // Every validator then serves an exit proof for view 1.
        for &node in &online {
            let mut retained = None;
            for _ in 0..100 {
                if let Some(proof) = cluster.serve(node, stalled).await {
                    retained = Some(proof);
                    break;
                }
                context.sleep(Duration::from_millis(10)).await;
            }
            match retained
                .expect("engine must retain evidence for the recovered view")
                .as_ref()
            {
                ViewProof::Nullification(proof) => {
                    assert_eq!(proof.view(), stalled);
                    assert!(fixture.verifier.verify_nullification(
                        &mut test_rng(),
                        proof,
                        &Sequential
                    ));
                }
                ViewProof::Vqc(proof) => assert_eq!(proof.view(), stalled),
                ViewProof::Lqc(proof) => assert!(proof.view() >= stalled),
            }
        }
    });
}

#[test_group("slow")]
#[test_traced]
fn validator_beyond_retention_resumes_from_covering_lqc_before_new_epoch_bootstrap() {
    let executor = DeterministicRunner::timed(Duration::from_secs(900));
    executor.start(|context| async move {
        // Keep one validator offline for longer than the view retention window.
        const NODES: usize = 6;
        const OFFLINE: usize = NODES - 1;
        const RETENTION: u64 = 4;

        // Let the online validators checkpoint while the missing validator falls behind.
        const CHECKPOINT_INTERVAL: u64 = 64;

        let peers = [0usize, 1, 2, 3, 4];

        let mut old = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(RETENTION),
                ..ClusterOptions::new(98, NODES as u32)
            },
        )
        .await;
        old.set_checkpoint_interval(NonZeroU64::new(CHECKPOINT_INTERVAL).unwrap());
        old.start_all().await;
        old.produce_once();
        old.wait_produced(&[OFFLINE], 1, Duration::from_secs(120))
            .await;
        old.wait_finalized_all(1, Duration::from_secs(240)).await;
        old.stop_producing();

        // Record the offline validator's durable progress before it crashes.
        let old_epoch = old.fixture().config.epoch();
        let old_identities = old.identities();
        let before = old.inspect(OFFLINE).await.expect("engine must remain live");
        let stopped_view = before.view();
        let stopped_finality_floor = before.finality_floor();
        let produced_before = before.produced_blocks();
        let finalized_height_before = before
            .chain_progress()
            .iter()
            .map(|progress| progress.finalized().get())
            .min()
            .expect("inspection must cover every producer chain");
        assert!(
            before
                .chain_progress()
                .iter()
                .all(|progress| progress.finalized().get() > 0)
        );
        assert!(produced_before > 0);
        let application = old.app(OFFLINE).log();
        let built_before = application.lock().built;

        // With n=6 and f=1, the remaining n - f validators can advance beyond the offline
        // validator's retained recovery horizon with no more than f validators faulty.
        old.crash(OFFLINE).await;
        let view = stopped_view;
        for peer in peers {
            assert!(
                wait_served(&context, &old, peer, view, 200, |proof| match proof {
                    ViewProof::Nullification(proof) => proof.view() == stopped_view,
                    ViewProof::Vqc(proof) => proof.view() == stopped_view,
                    ViewProof::Lqc(proof) => proof.view() >= stopped_view,
                })
                .await,
                "peer {peer} must initially serve the stopped view"
            );
        }

        let beyond_retention = View::new(stopped_view.get() + RETENTION + CHECKPOINT_INTERVAL);
        old.wait_view(&peers, beyond_retention, Duration::from_secs(24))
            .await;
        for peer in peers {
            let inspection = old.inspect(peer).await.expect("peer must remain live");
            assert!(inspection.retired_view() >= stopped_view);
        }

        for peer in peers {
            assert!(
                wait_served(&context, &old, peer, view, 400, |proof| {
                    matches!(proof, ViewProof::Lqc(proof) if proof.view() >= stopped_view)
                })
                .await,
                "peer {peer} must serve an L-QC covering the retired view"
            );
            old.block(Plane::Certificates, peer, OFFLINE);
        }

        // With direct certificates blocked, the restarted engine resumes from a covering L-QC.
        old.restart(OFFLINE).await;
        let recovered = old
            .inspect(OFFLINE)
            .await
            .expect("same-epoch engine must recover");
        assert_eq!(recovered.epoch(), old_epoch);
        assert!(recovered.view() >= stopped_view);
        assert_eq!(recovered.produced_blocks(), produced_before);
        assert!(recovered.generation() > before.generation());
        old.observe_finality(&[OFFLINE]).await;

        old.observe_finality_progress(&[OFFLINE], Duration::from_secs(2))
            .await;
        let resumed = old
            .inspect(OFFLINE)
            .await
            .expect("same-epoch engine must remain live");
        assert!(resumed.view() > stopped_view);
        assert!(
            resumed.finality_floor() > stopped_finality_floor,
            "the L-QC must advance the finality floor"
        );
        assert_eq!(resumed.produced_blocks(), produced_before);
        assert_eq!(application.lock().built, built_before);

        // Re-anchoring is useful only if the same engine can resume ordinary producer and leader
        // transitions. Exercise both paths before replacing the old epoch.
        old.produce_once();
        old.wait_produced(&[OFFLINE], produced_before + 1, Duration::from_secs(240))
            .await;
        old.wait_finalized_all(finalized_height_before + 1, Duration::from_secs(360))
            .await;
        assert!(application.lock().built > built_before);
        old.observe_finality(&old.all_nodes()).await;

        // Joining every old-epoch actor drops the old signing material. The public Engine has no
        // trusted import or used-key registry, so deployment must not reinterpret an empty prefix
        // as recovery under this key.
        old.crash(OFFLINE).await;
        for peer in peers {
            old.crash(peer).await;
        }
        drop(old);

        // A fresh committee in a new epoch starts from empty state.
        let mut new = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(RETENTION),
                ..ClusterOptions::new(99, NODES as u32)
            },
        )
        .await;
        let fixture = new.fixture();
        let new_epoch = fixture.config.epoch();
        assert_ne!(new_epoch, old_epoch);
        assert_ne!(new.identities(), old_identities);

        // A paused producer does not prevent an empty view from finalizing. Keep both
        // groups below quorum until every fresh engine's initial state is inspected.
        let all = new.all_nodes();
        let (left, right) = all.split_at(NODES / 2);
        new.partition(left, right).await;
        new.start_all().await;
        for &node in &all {
            let inspection = new
                .inspect(node)
                .await
                .expect("new engine must remain live");
            assert_eq!(inspection.epoch(), new_epoch);
            assert_eq!(inspection.finality_floor(), View::zero());
            assert_eq!(inspection.produced_blocks(), 0);
            assert!(
                inspection
                    .chain_progress()
                    .iter()
                    .all(|progress| progress.finalized() == Height::zero())
            );
        }

        new.heal().await;
        new.produce_once();
        new.wait_finalized_all(1, Duration::from_secs(240)).await;
        new.observe_finality(&all).await;
    });
}

#[test_traced]
fn resolver_recovers_exact_view_proof_after_rearmed_restart() {
    let executor = DeterministicRunner::timed(Duration::from_secs(600));
    executor.start(|context| async move {
        // An extra peer gives the server a proof the target must fetch after restarting.
        const SERVER: usize = 0;
        const TARGET: usize = 5;
        const EXTRA: usize = 6;
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                extras: 1,
                view_retention: ViewDelta::new(128),
                ..ClusterOptions::new(96, 6)
            },
        )
        .await;
        cluster.start_one(SERVER).await;
        cluster.start_one(TARGET).await;
        cluster.await_ready(&[SERVER, TARGET]).await;
        cluster.set_node_success_rate(TARGET, 0.0).await;
        cluster.block(Plane::Certificates, SERVER, TARGET);

        // The server retains a V-QC for the target's current view while the target hears nothing.
        let before = cluster
            .inspect(TARGET)
            .await
            .expect("engine must remain live");
        let crashed_view = before.view();
        let finality_floor_before = before.finality_floor();
        let key = crashed_view;
        let fixture = cluster.fixture();
        let epoch = fixture.config.epoch();
        let certificate = fixture.vqc(crashed_view);
        let (mut sender, _receiver) = cluster.tap(EXTRA, 2).await;
        let _ = sender.send(
            Recipients::One(cluster.identity(SERVER)),
            Envelope::new(epoch, CertificateMessage::Vqc(certificate.clone())).encode(),
            true,
        );
        assert!(
            wait_served(&context, &cluster, SERVER, key, 200, |proof| {
                matches!(proof, ViewProof::Vqc(proof) if proof.as_ref() == &certificate)
            })
            .await,
            "serving engine must retain the exact view proof"
        );

        // After a restart the target lacks the proof while delivery stays cut.
        cluster.crash(TARGET).await;
        cluster.restart(TARGET).await;
        assert_eq!(
            cluster
                .inspect(TARGET)
                .await
                .expect("restarted engine must remain live")
                .finality_floor(),
            finality_floor_before
        );
        assert!(cluster.serve(TARGET, key).await.is_none());
        for _ in 0..40 {
            context.sleep(Duration::from_millis(25)).await;
        }

        // Once healed, the target recovers the exact proof and leaves the view without moving its
        // finality floor.
        cluster.heal_node(TARGET).await;
        assert!(
            wait_served(&context, &cluster, TARGET, key, 800, |proof| {
                matches!(proof, ViewProof::Vqc(proof) if proof.as_ref() == &certificate)
            })
            .await,
            "restart must recover the exact requested view proof"
        );
        for _ in 0..400 {
            let recovered = cluster
                .inspect(TARGET)
                .await
                .expect("restarted engine must remain live");
            if recovered.view() > crashed_view {
                assert_eq!(recovered.finality_floor(), finality_floor_before);
                return;
            }
            context.sleep(Duration::from_millis(25)).await;
        }
        panic!("recovered exact view proof must advance the restarted engine");
    });
}

#[test_traced]
fn authenticated_flood_services_engine_control_and_every_da_chain() {
    let executor = DeterministicRunner::timed(Duration::from_secs(600));
    executor.start(|context| async move {
        // Run two validators and use a separate authenticated peer to flood the target.
        const SERVER: usize = 0;
        const TARGET: usize = 5;
        const EXTRA: usize = 6;

        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                extras: 1,
                view_retention: ViewDelta::new(64),
                ..ClusterOptions::new(100, 6)
            },
        )
        .await;
        for peer in 0..6 {
            if peer != TARGET {
                cluster.set_directed_success_rate(peer, TARGET, 0.0).await;
            }
        }
        cluster.start_one(TARGET).await;
        cluster.start_one(SERVER).await;
        cluster.await_ready(&[TARGET, SERVER]).await;

        let fixture = cluster.fixture();
        let epoch = fixture.config.epoch();
        let before = cluster.inspect(TARGET).await.expect("target must be live");

        // Flood the target with every remote chain's canonical blocks up to the pipeline depth.
        let (mut data, _) = cluster.tap(EXTRA, 0).await;
        let target = cluster.identity(TARGET);
        let mut flood = Vec::new();
        for chain_index in 0..5u32 {
            let chain = ChainId::new(chain_index);
            let producer = fixture.config.producer(chain).unwrap();
            let mut parent = fixture.config.genesis().tips()[chain_index as usize].digest();
            for height in 1..=fixture.config.codec_config().pipeline_depth() as u64 {
                let height = Height::new(height);
                let context = Context::new(epoch, chain, height, parent).unwrap();
                let payload = format!("mock payload {}", height.get());
                let body = MockApplication::block_digest(context, payload.as_bytes());
                let header =
                    TransactionBlockHeader::new(epoch, chain, height, parent, body).unwrap();
                parent = header.digest::<Sha256>();
                let block = fixture.signers[producer.get() as usize]
                    .sign_transaction_block(header)
                    .unwrap();
                flood.push(Envelope::new(epoch, DataMessage::Block(block)).encode());
            }
        }
        let flood_task = context
            .child("authenticated_flood")
            .spawn(move |context| async move {
                for _ in 0..200 {
                    for message in &flood {
                        let _ = data.send(Recipients::One(target.clone()), message.clone(), false);
                    }
                    context.sleep(Duration::from_millis(10)).await;
                }
            });

        // Under the flood the target must still produce, persist, validate every remote chain, and
        // service its view timer.
        let timeout_before = metric_total(&context.encode(), "voter_view_timeouts_total");
        cluster.produce();

        let mut serviced = false;
        for _ in 0..400 {
            let inspection = cluster.inspect(TARGET).await.expect("target must be live");
            let remote_chains_validated = inspection.chain_progress()[..5]
                .iter()
                .all(|chain| chain.known().get() >= 1);
            let timer_serviced =
                metric_total(&context.encode(), "voter_view_timeouts_total") > timeout_before;
            if inspection.produced_blocks() >= 1
                && inspection.cursor() > before.cursor()
                && remote_chains_validated
                && timer_serviced
            {
                serviced = true;
                break;
            }
            context.sleep(Duration::from_millis(10)).await;
        }
        assert!(serviced, "flood must not starve any engine service class");
        assert!(
            cluster.blocked_peers().await.is_empty(),
            "canonical authenticated traffic must not trigger peer blocking"
        );

        // Restore delivery and start the rest of the committee so every node finalizes.
        for peer in 0..6 {
            if peer != TARGET {
                cluster.set_directed_success_rate(peer, TARGET, 1.0).await;
            }
        }

        for node in 1..5 {
            cluster.start_one(node).await;
        }
        cluster.await_ready(&[1, 2, 3, 4]).await;
        flood_task.await.expect("bounded flood task must complete");

        cluster
            .wait_finalized_all(1, Duration::from_secs(240))
            .await;
        cluster.observe_finality(&cluster.all_nodes()).await;
    });
}

#[test_group("slow")]
#[test_traced]
fn finality_keeps_pace_with_production() {
    let executor = DeterministicRunner::timed(Duration::from_secs(900));
    executor.start(|context| async move {
        // Sample every node several times per window and compare successive windows.
        const NODES: usize = 6;
        const WINDOWS: usize = 5;
        const POLLS: usize = 10;

        // Model both link delay and a rate limit on each plane. A V-QC can end the view
        // immediately, so both limits affect how quickly finality can advance.
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                quota: Quota::per_second(
                    NonZeroU32::new(1024).expect("quota must be non-zero"),
                ),
                latency: Duration::from_millis(25),
                jitter: Duration::from_millis(25),
                production: Duration::from_millis(250),
                view_retention: ViewDelta::new(64),
                ..ClusterOptions::new(88, NODES as u32)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.produce_every(1);

        // A node that keeps producing while finality stalls looks alive from the outside. Its own
        // chain grows, its logs move, and nothing fails. Every window here therefore measures
        // finality progress, not liveness of the producers.
        let all = cluster.all_nodes();
        let mut previous_finality_floors = [0u64; NODES];
        let mut previous_progress = vec![BTreeMap::new(); NODES];
        for window in 0..WINDOWS {
            for _ in 0..POLLS {
                cluster.refresh();
                context.sleep(Duration::from_millis(100)).await;
            }
            for node in 0..NODES {
                let inspection = cluster
                    .inspect(node)
                    .await
                    .unwrap_or_else(|| panic!("engine {node} must still be running in window {window}"));
                let finality_floor = inspection.finality_floor().get();
                let progress = inspection
                    .chain_progress()
                    .iter()
                    .map(|progress| {
                        let chain = progress.chain().get();
                        (
                            chain,
                            (
                                progress.known().get(),
                                progress.certified().get(),
                                progress.finalized().get(),
                            ),
                        )
                    })
                    .collect::<BTreeMap<_, _>>();
                assert_eq!(
                    progress.len(),
                    NODES,
                    "node {node} must track every chain: {progress:?}"
                );
                if window == 0 {
                    previous_finality_floors[node] = finality_floor;
                    previous_progress[node] = progress;
                    continue;
                }

                assert!(
                    finality_floor > previous_finality_floors[node],
                    "node {node} must advance its finality floor in window {window}: floor={finality_floor} view={} produced={} resolutions={} progress={progress:?}",
                    inspection.view().get(),
                    inspection.produced_blocks(),
                    inspection.resolution_jobs(),
                );
                previous_finality_floors[node] = finality_floor;

                // Every producer chain must keep extending in every window, including chains whose
                // producer rarely leads.
                for (chain, (_, _, finalized)) in &progress {
                    let previous_finalized = previous_progress[node][chain].2;
                    assert!(
                        *finalized > previous_finalized,
                        "node {node} must finalize from chain {chain} in window {window}: previous={previous_finalized} current={finalized} view={} floor={finality_floor} progress={progress:?}",
                        inspection.view().get(),
                    );
                }
                previous_progress[node] = progress.clone();
                if window + 1 == WINDOWS {
                    assert!(
                        progress
                            .values()
                            .all(|(_, _, finalized)| *finalized >= 2),
                        "every chain at node {node} must keep extending: {progress:?}"
                    );
                }

                // Production cannot outrun its DA-certified frontier by more than the configured
                // pipeline depth. Measure this separately from finality so stalled finality
                // cannot hide behind continued producer progress.
                let (_, certified, _) = progress[&(node as u32)];
                let produced = inspection.produced_blocks();
                assert!(
                    produced.saturating_sub(certified) <= 2,
                    "node {node} must stay within the pipeline depth of its certified height, produced {produced} certified {certified}: view={} floor={finality_floor} progress={progress:?}",
                    inspection.view().get(),
                );
            }
            cluster.observe_finality(&all).await;
        }
    });
}

#[test_traced]
fn seed_swept_jittered_cluster_stays_live() {
    // Vary the runtime schedule as well as link delivery, with one committee across seeds, so the
    // sweep covers distinct completion orders.
    for seed in 0..8u64 {
        let executor = DeterministicRunner::new(
            DeterministicConfig::new()
                .with_seed(seed)
                .with_timeout(Some(Duration::from_secs(600))),
        );
        executor.start(|context| async move {
            let mut cluster = Cluster::<Suite>::new(
                &context,
                ClusterOptions {
                    latency: Duration::from_millis(200),
                    jitter: Duration::from_millis(150),
                    production: Duration::from_millis(100),
                    ..ClusterOptions::new(900, 6)
                },
            )
            .await;
            let fixture = cluster.fixture();
            let bounds = Profile::new::<Suite>(
                fixture.config.clone(),
                Role::Validator(Participant::new(0)),
                Tuning {
                    view_timeout: Duration::from_millis(500),
                    production_interval: Duration::from_millis(100),
                    view_retention: ViewDelta::new(16),
                    ..Tuning::default()
                },
            )
            .expect("cluster profile must be valid");
            cluster.start_all().await;
            cluster.produce();
            cluster
                .wait_finalized_all(2, Duration::from_secs(240))
                .await;
            let all = cluster.all_nodes();
            for &node in &all {
                let inspection = cluster
                    .inspect(node)
                    .await
                    .expect("engine must remain live");
                assert_profile_resource_bounds(&inspection, &bounds);
            }
            cluster.observe_finality(&all).await;
        });
    }
}

/// Starts a six-node cluster on suite `S` and waits until every node finalizes height one on
/// every chain.
fn cluster_smoke<S: Fixture>(seed: u64) {
    let executor = DeterministicRunner::timed(Duration::from_secs(600));
    executor.start(|context| async move {
        let mut cluster = Cluster::<S>::new(&context, ClusterOptions::new(seed, 6)).await;
        cluster.start_all().await;
        cluster.produce();
        cluster
            .wait_finalized_all(1, Duration::from_secs(120))
            .await;
    });
}

#[test_traced]
fn fn_dsa_512_cluster_smoke() {
    cluster_smoke::<FnDsa>(82);
}

#[test_traced]
fn fn_dsa_1024_cluster_smoke() {
    cluster_smoke::<FnDsa<FnDsa1024>>(83);
}

#[test_group("slow")]
#[test_traced]
fn larger_smoke_topology_reaches_finality() {
    let executor = DeterministicRunner::timed(Duration::from_secs(1200));
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(&context, ClusterOptions::new(84, 16)).await;
        cluster.start_all().await;
        cluster.produce_once();
        cluster
            .wait_finalized_all(1, Duration::from_secs(240))
            .await;
    });
}

/// Mailbox size tunes throughput only. The committee is large enough that its observation credits
/// exceed any mailbox here, and slow storage keeps the voters behind their peers.
#[test_traced]
fn a_small_mailbox_keeps_a_large_committee_live() {
    DeterministicRunner::timed(Duration::from_secs(300)).start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                mailbox_size: NonZeroUsize::MIN,
                ..ClusterOptions::new(904, 17)
            },
        )
        .await;
        cluster.set_storage_sync_interval(Duration::from_millis(20));
        cluster.start_all().await;
        cluster.produce();
        cluster.wait_finalized_all(1, Duration::from_secs(60)).await;
        cluster.crash(0).await;
        cluster.restart(0).await;
        cluster.wait_finalized_all(3, Duration::from_secs(60)).await;
    });
}

#[test_group("slow")]
#[test_traced]
fn three_sequential_committees_rotate() {
    let executor = DeterministicRunner::timed(Duration::from_secs(1800));
    executor.start(|context| async move {
        // Rotation is external. Each committee is one complete cluster that makes durable
        // progress on its own epoch label and partitions, and is then stopped by the deployment
        // before the next one starts.
        for epoch_index in 0..3u64 {
            let seed = 86 + epoch_index;
            let options = ClusterOptions::new(seed, 6);
            let mut cluster = Cluster::<Suite>::new(&context, options).await;
            cluster.start_all().await;
            cluster.produce();

            cluster
                .wait_finalized_all(1, Duration::from_secs(360))
                .await;

            for node in cluster.all_nodes() {
                cluster.crash(node).await;
            }
        }
    });
}

#[test_group("slow")]
#[test_traced]
fn node_with_hung_verifications_keeps_following_finality() {
    // Application verifications that never resolve, such as bodies the network no longer serves,
    // must not consume the node's ingress. The node must keep observing certificates, follow the
    // finality frontier past its stuck views, and retire the dead work.
    let executor = DeterministicRunner::timed(Duration::from_secs(1800));
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(16),
                ..ClusterOptions::new(4242, 6)
            },
        )
        .await;
        cluster.set_checkpoint_interval(NonZeroU64::new(32).expect("checkpoint interval must be non-zero"));
        cluster.start_all().await;
        cluster.produce_every(10);

        let all = cluster.all_nodes();
        cluster.wait_finalized_all(1, Duration::from_secs(60)).await;

        // Every future verification on node 5 hangs, like a block body the rest of the network has
        // already evicted. Chain 5 is node 5's own producer chain, so its production may stall.
        // Every other chain and node 5's followership must be unaffected.
        let _held = cluster.app(5).gate_verifications(512);

        // The cluster keeps finalizing, and node 5 must keep following views and the finality floor
        // on certificate evidence alone, through several of its own checkpoint cadences and past
        // its view-retention window.
        let held = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        let target = View::new(held.get() + 128);
        cluster
            .wait_view(&all, target, Duration::from_secs(96))
            .await;
        cluster
            .wait_finalized(
                &[0, 1, 2, 3, 4],
                &[0, 1, 2, 3, 4],
                3,
                Duration::from_secs(240),
            )
            .await;

        // The follower's finality floor must track the cluster, not its oldest
        // unresolved verification.
        let floor = cluster
            .inspect(5)
            .await
            .expect("engine must remain live")
            .finality_floor();
        assert!(
            floor.get() + 64 >= target.get(),
            "node 5 finality floor {floor} must stay within 64 views of the cluster at view {target}"
        );
    });
}

#[test_group("slow")]
#[test_traced]
fn late_first_start_catches_up_beyond_retention() {
    // A validator that starts for the first time long after the committee has
    // advanced past its retention window must catch up on L-QC evidence alone.
    let executor = DeterministicRunner::timed(Duration::from_secs(1800));
    executor.start(|context| async move {
        let producers = (0..4).map(Participant::new).collect::<Vec<_>>();
        let mut cluster = Cluster::<Suite>::new_with_producers(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(16),
                ..ClusterOptions::new(4260, 7)
            },
            producers,
        )
        .await;
        cluster.set_checkpoint_interval(
            NonZeroU64::new(32).expect("checkpoint interval must be non-zero"),
        );
        for index in 0..6 {
            cluster.start_one(index).await;
        }
        cluster.produce_every(10);

        let running = [0usize, 1, 2, 3, 4, 5];
        let chains = cluster.all_chains();
        cluster
            .wait_finalized(&running, &chains, 1, Duration::from_secs(60))
            .await;
        let held = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        cluster
            .wait_view(
                &running,
                View::new(held.get() + 128),
                Duration::from_secs(96),
            )
            .await;

        // Node 6 starts fresh into a committee whose views 0..128 are long retired.
        cluster.start_one(6).await;
        let all = cluster.all_nodes();
        let target = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        cluster
            .wait_view(&all, target, Duration::from_secs(96))
            .await;
        cluster
            .wait_finalized_all(3, Duration::from_secs(240))
            .await;
    });
}

#[test_group("slow")]
#[test_traced]
fn early_crash_long_gap_restart_catches_up() {
    // A validator that crashes at its earliest views and restarts only after the
    // committee has advanced far past retention must rejoin on L-QC evidence.
    let executor = DeterministicRunner::timed(Duration::from_secs(1800));
    executor.start(|context| async move {
        let producers = (0..4).map(Participant::new).collect::<Vec<_>>();
        let mut cluster = Cluster::<Suite>::new_with_producers(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(16),
                ..ClusterOptions::new(4261, 7)
            },
            producers,
        )
        .await;
        cluster.set_checkpoint_interval(
            NonZeroU64::new(32).expect("checkpoint interval must be non-zero"),
        );
        cluster.start_all().await;
        cluster.produce_every(10);

        let all = cluster.all_nodes();
        cluster.wait_finalized_all(1, Duration::from_secs(60)).await;
        cluster.crash(6).await;

        let rest = [0usize, 1, 2, 3, 4, 5];
        let held = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        cluster
            .wait_view(&rest, View::new(held.get() + 128), Duration::from_secs(96))
            .await;

        cluster.restart(6).await;
        let target = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        cluster
            .wait_view(&all, target, Duration::from_secs(96))
            .await;
        cluster
            .wait_finalized_all(3, Duration::from_secs(240))
            .await;
    });
}

#[test_group("slow")]
#[test_traced]
fn stranded_follower_with_hung_verifications_rejoins() {
    // A validator falls behind with verifications that never finish. Once the network heals,
    // newer certificates must let it catch up while those jobs are still pending.
    let executor = DeterministicRunner::timed(Duration::from_secs(1800));
    executor.start(|context| async move {
        let producers = (0..4).map(Participant::new).collect::<Vec<_>>();
        let mut cluster = Cluster::<Suite>::new_with_producers(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(16),
                ..ClusterOptions::new(4262, 7)
            },
            producers,
        )
        .await;
        cluster.set_checkpoint_interval(
            NonZeroU64::new(32).expect("checkpoint interval must be non-zero"),
        );
        cluster.start_all().await;
        cluster.produce_every(10);

        let all = cluster.all_nodes();
        let majority = [0usize, 1, 2, 3, 4, 5];
        cluster.wait_finalized_all(1, Duration::from_secs(60)).await;

        // Node 6 falls silent mid-flight with hung verifications, like a node whose peers evicted
        // the bodies it still waits on.
        let _held = cluster.app(6).gate_verifications(512);
        cluster.partition(&majority, &[6]).await;
        let held = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        cluster
            .wait_view(
                &majority,
                View::new(held.get() + 128),
                Duration::from_secs(96),
            )
            .await;

        cluster.heal().await;
        let target = cluster
            .inspect(0)
            .await
            .expect("engine must remain live")
            .view();
        cluster
            .wait_view(&all, target, Duration::from_secs(96))
            .await;
        cluster
            .wait_finalized_all(3, Duration::from_secs(240))
            .await;
    });
}

// Bound the upper percentiles of local build time and the time from observing a remote block
// to signing its DA vote. Both profiles use the same limits, with room for scheduling delay.
const BUILD_P95_LIMIT: Duration = Duration::from_millis(5);
const BUILD_P99_LIMIT: Duration = Duration::from_millis(5);
const DA_VOTE_P95_LIMIT: Duration = Duration::from_millis(60);
const DA_VOTE_P99_LIMIT: Duration = Duration::from_millis(60);

#[test]
fn engine_profile_latency_stays_within_gates() {
    for storage_delay in [false, true] {
        let report = run_engine_profile(storage_delay).report;
        assert_eq!(report.blocks, ENGINE_NODES as u64 * ENGINE_BLOCKS_PER_CHAIN);
        assert!(report.views >= ENGINE_VIEW_ADVANCE);
        assert!(report.workload_views >= ENGINE_VIEW_ADVANCE);
        assert!(report.build_samples >= 100);
        assert!(report.da_vote_samples >= 50);
        assert!(
            report.build_p95 <= BUILD_P95_LIMIT,
            "build p95 must stay within its gate: {report:?}"
        );
        assert!(
            report.build_p99 <= BUILD_P99_LIMIT,
            "build p99 must stay within its gate: {report:?}"
        );
        assert!(
            report.da_vote_p95 <= DA_VOTE_P95_LIMIT,
            "DA-vote p95 must stay within its gate: {report:?}"
        );
        assert!(
            report.da_vote_p99 <= DA_VOTE_P99_LIMIT,
            "DA-vote p99 must stay within its gate: {report:?}"
        );
    }
}

/// With every leader on the minority side, the majority nullifies each view and retires its
/// messages on exit. When the network heals, the minority catches up and finality resumes.
#[test_traced]
fn nullified_views_retire_own_messages_and_heal() {
    /// Views the majority nullifies while partitioned, within the retention window.
    const GAP: u64 = 30;

    /// Most outstanding publications a majority node may hold after the gap. Without retirement
    /// on nullification, each nullified view leaves its messages queued and the outbox exceeds
    /// the gap.
    const MAX_OUTBOX: usize = 10;

    let executor = DeterministicRunner::timed(Duration::from_secs(900));
    executor.start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(64),
                // Only the minority leads, so the majority sees no proposal while partitioned.
                leaders: Some(
                    LeaderSchedule::from_order(
                        [4u32, 5, 4, 5, 4, 5].map(Participant::new).to_vec(),
                        6,
                    )
                    .unwrap(),
                ),
                ..ClusterOptions::new(83, 6)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.produce_every(10);
        cluster.wait_finalized_all(1, Duration::from_secs(60)).await;

        // The majority forms nullifications (2f + 1 = 3) while the minority cannot exit its view.
        let majority = [0usize, 1, 2, 3];
        let minority = [4usize, 5];
        cluster.partition(&majority, &minority).await;
        let start = cluster.inspect(0).await.unwrap().view();
        cluster
            .wait_view(
                &majority,
                View::new(start.get() + GAP),
                Duration::from_secs(600),
            )
            .await;
        let mut finalized = 0;
        for node in cluster.all_nodes() {
            let inspection = cluster.inspect(node).await.unwrap();
            if majority.contains(&node) {
                assert!(
                    inspection.outbox_len() <= MAX_OUTBOX,
                    "node {node} must hold at most {MAX_OUTBOX} publications after {GAP} nullified views, holds {}",
                    inspection.outbox_len()
                );
            }
            for progress in inspection.chain_progress() {
                finalized = finalized.max(progress.finalized().get());
            }
        }

        cluster.heal().await;
        cluster
            .wait_finalized_all(finalized + 1, Duration::from_secs(300))
            .await;
        cluster.observe_finality(&cluster.all_nodes()).await;
    });
}

/// One validator is away for longer than its peers retain exits while another abstains for good,
/// so no L-QC forms without the first. It rejoins through a later V-QC and finality resumes.
#[test_traced]
fn a_validator_away_past_retention_restores_finality() {
    const AWAY: usize = 5;
    const ABSTAINER: usize = 4;
    const RETENTION: u64 = 16;

    DeterministicRunner::timed(Duration::from_secs(900)).start(|context| async move {
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(RETENTION),
                leaders: Some(
                    LeaderSchedule::from_order(
                        [0u32, 1, 2, 3, 0, 1].map(Participant::new).to_vec(),
                        6,
                    )
                    .unwrap(),
                ),
                ..ClusterOptions::new(84, 6)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.produce_every(10);
        cluster.wait_finalized_all(1, Duration::from_secs(60)).await;

        // The abstainer never sees a proposal, so it novotes in every view. The four voters and
        // its novote still make a V-QC.
        for from in (0..6).filter(|from| *from != ABSTAINER) {
            cluster.block(Plane::Consensus, from, ABSTAINER);
        }
        cluster.partition(&[0, 1, 2, 3, ABSTAINER], &[AWAY]).await;
        let start = cluster.inspect(AWAY).await.unwrap().view();
        cluster
            .wait_view(
                &[0, 1, 2, 3],
                View::new(start.get() + 3 * RETENTION),
                Duration::from_secs(300),
            )
            .await;
        assert_eq!(cluster.inspect(AWAY).await.unwrap().view(), start);

        cluster.heal().await;
        let floor = cluster.inspect(0).await.unwrap().finality_floor();
        for _ in 0..600 {
            if cluster.inspect(0).await.unwrap().finality_floor().get() > floor.get() + RETENTION {
                return;
            }
            context.sleep(Duration::from_millis(100)).await;
        }
        panic!("finality must return with one abstainer");
    });
}

/// Views each validator retains in [`a_nullified_gap_does_not_strand_the_committee`].
const RETENTION: u64 = 4;

/// One validator is silent for good and another is cut off while the rest nullify its view and
/// `ahead` more. The next leader then has four votes, one message short of a V-QC, and too few
/// opponents for a nullification. Only the returning validator can move the committee, and its
/// peers may have retired the exit of its view.
#[rstest]
#[test_traced]
fn a_nullified_gap_does_not_strand_the_committee(
    #[values(RETENTION - 1, RETENTION, RETENTION + 1, 3 * RETENTION + 1)] ahead: u64,
    #[values(false, true)] restart: bool,
) {
    const LEADER: usize = 0;
    const SILENT: usize = 4;
    const AWAY: usize = 5;
    const VOTERS: [usize; 4] = [0, 1, 2, 3];
    const CUT: View = View::new(2);

    DeterministicRunner::timed(Duration::from_secs(900)).start(|context| async move {
        // The leader is active, so a view without its proposal lasts a full timeout. The silent
        // validator leads the last view before the committee stalls.
        let last = View::new(CUT.get() + ahead);
        let stalled = last.next();
        let mut leaders = [Participant::from_usize(LEADER); 6];
        leaders[last.get() as usize % leaders.len()] = Participant::from_usize(SILENT);
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(RETENTION),
                leaders: Some(LeaderSchedule::from_order(leaders.to_vec(), 6).unwrap()),
                ..ClusterOptions::new(85, 6)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.crash(SILENT).await;

        // No proposal arrives until the voters reach `stalled`.
        for to in 1..6 {
            cluster.block(Plane::Consensus, LEADER, to);
        }
        while cluster.inspect(AWAY).await.unwrap().view() < CUT {
            context.sleep(Duration::from_millis(1)).await;
        }
        let links = [
            Plane::Data,
            Plane::Consensus,
            Plane::Certificates,
            Plane::Resolver,
        ]
        .into_iter()
        .flat_map(|plane| VOTERS.map(|voter| (plane, voter)))
        .flat_map(|(plane, voter)| [(plane, voter, AWAY), (plane, AWAY, voter)])
        .collect::<Vec<_>>();
        for (plane, from, to) in &links {
            cluster.block(*plane, *from, *to);
        }
        cluster
            .wait_view(&VOTERS, last, Duration::from_secs(300))
            .await;
        for to in 1..5 {
            cluster.unblock(Plane::Consensus, LEADER, to);
        }
        context.sleep(Duration::from_secs(20)).await;
        for node in VOTERS {
            assert_eq!(cluster.inspect(node).await.unwrap().view(), stalled);
        }
        assert_eq!(cluster.inspect(AWAY).await.unwrap().view(), CUT);
        if restart {
            cluster.crash(AWAY).await;
            cluster.restart(AWAY).await;
        }

        for (plane, from, to) in links {
            cluster.unblock(plane, from, to);
        }
        let deadline = context.current() + Duration::from_secs(300);
        while cluster.inspect(AWAY).await.unwrap().finality_floor() <= stalled {
            assert!(context.current() < deadline, "finality must return");
            context.sleep(Duration::from_millis(100)).await;
        }
    });
}

/// The faulty validator is silent, so finality needs a vote of every other one. All of them leave a
/// run of nullified views longer than they retain, and then each but the next leader misses the
/// exits of a few views, one after another. A leader that builds below the whole run must still get
/// every vote.
#[test_traced]
fn validators_that_skipped_views_still_prove_the_run_before_them() {
    const LEADER: usize = 0;
    const SILENT: usize = 4;
    const HONEST: [usize; 5] = [0, 1, 2, 3, 5];

    DeterministicRunner::timed(Duration::from_secs(900)).start(|context| async move {
        // The silent validator leads every view but the first of each rotation.
        let mut leaders = [Participant::from_usize(SILENT); 6];
        leaders[0] = Participant::from_usize(LEADER);
        let mut cluster = Cluster::<Suite>::new(
            &context,
            ClusterOptions {
                view_retention: ViewDelta::new(RETENTION),
                leaders: Some(LeaderSchedule::from_order(leaders.to_vec(), 6).unwrap()),
                ..ClusterOptions::new(86, 6)
            },
        )
        .await;
        cluster.start_all().await;
        cluster.crash(SILENT).await;

        // No proposal arrives until every view so far has retired its exit.
        for to in 1..6 {
            cluster.block(Plane::Consensus, LEADER, to);
        }
        let timeout = Duration::from_secs(300);
        let mut view = View::new(RETENTION + 4);
        cluster.wait_view(&HONEST, view, timeout).await;
        let floor = cluster.inspect(LEADER).await.unwrap().finality_floor();
        assert!(floor <= View::new(1));
        for away in HONEST.into_iter().filter(|node| *node != LEADER) {
            let others = HONEST.into_iter().filter(|node| *node != away);
            let others = others.collect::<Vec<_>>();
            let links = [
                Plane::Data,
                Plane::Consensus,
                Plane::Certificates,
                Plane::Resolver,
            ]
            .into_iter()
            .flat_map(|plane| others.iter().map(move |other| (plane, *other)))
            .flat_map(|(plane, other)| [(plane, other, away), (plane, away, other)])
            .collect::<Vec<_>>();
            for (plane, from, to) in &links {
                cluster.block(*plane, *from, *to);
            }
            view = view.saturating_add(ViewDelta::new(2));
            cluster.wait_view(&others, view, timeout).await;
            for (plane, from, to) in links {
                // The leader's proposals stay blocked.
                if !(matches!(plane, Plane::Consensus) && from == LEADER) {
                    cluster.unblock(plane, from, to);
                }
            }
            view = view.next();
            cluster.wait_view(&HONEST, view, timeout).await;
        }
        assert_eq!(
            cluster.inspect(LEADER).await.unwrap().finality_floor(),
            floor
        );

        for to in 1..6 {
            cluster.unblock(Plane::Consensus, LEADER, to);
        }
        let deadline = context.current() + timeout;
        while cluster.inspect(LEADER).await.unwrap().finality_floor() <= view {
            assert!(context.current() < deadline, "finality must return");
            context.sleep(Duration::from_millis(100)).await;
        }
    });
}
