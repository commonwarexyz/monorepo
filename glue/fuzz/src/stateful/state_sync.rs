//! The state-sync driver: a late joiner over the cluster of correct nodes.
//!
//! Three correct identities start at genesis; the fourth starts only after
//! they have finalized a tape-selected number of heights, and requests peer
//! state sync. Its probe collects a finalized floor from the running nodes,
//! its database set syncs from their resolvers through the real p2p sync
//! source, and the stateful actor hands the synced set over to marshal-driven
//! processing. The restart schedule may crash any node, the joiner included,
//! so a sync can be interrupted and resumed from its persisted floor, and a
//! joiner restarted after completing its sync must recover through marshal
//! rather than sync again.
//!
//! The chain, database-state, and verdict invariants apply as in the restart
//! driver: a joiner that hands off wrong state shows up as a database-state
//! disagreement at the first height it applies. I10 holds the joiner to a
//! single sync with a durable, monotone completion. Pruning on the serving
//! nodes is fuzz-controlled, so the joiner may find the operations its
//! targets need already pruned; a sync that then stalls is a healthy timeout,
//! not a failure.

use super::{
    JOINER_CRASH_STEP, NUM_IDENTITIES, RUN_TIMEOUT,
    backend::Any,
    input::{PruneControls, StatefulStateSyncFuzzInput},
    invariants::EngineObservations,
    marshal::Standard,
    runner::{self, CorrectEngine, NodeConfig, Outcome, RunReport},
    stack::round_robin,
    yielding_sync,
};
use commonware_consensus::types::View;
use commonware_glue::stateful::db::SyncEngineConfig;
use commonware_macros::select;
use commonware_runtime::{Clock, Runner as _, deterministic};
use commonware_utils::{FuzzRng, NZUsize};
use futures::future::join_all;
use std::time::Duration;

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-state-sync";

/// The engine index of the late joiner.
const JOINER: usize = NUM_IDENTITIES as usize - 1;

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_state_sync(input: StatefulStateSyncFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    runner::report(&raw_bytes, || run_stateful_state_sync(input));
}

/// Run one late-joiner schedule and return what it measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_state_sync(input: StatefulStateSyncFuzzInput) -> RunReport {
    let entropy = input.raw_bytes.clone();
    let config = deterministic::Config::new().with_rng(FuzzRng::new(entropy.clone()));
    // Restarts may interrupt the joiner, so every sync waits and a crash can
    // land in one.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    deterministic::Runner::new(config).start(|context| run(context, input, entropy))
}

async fn run(
    mut context: deterministic::Context,
    input: StatefulStateSyncFuzzInput,
    entropy: Vec<u8>,
) -> RunReport {
    let cluster = runner::setup::<Any, Standard>(&mut context).await;
    let elector = round_robin(input.term_length);
    let prune = input.prune.map(PruneControls::config);
    let sync = SyncEngineConfig {
        fetch_batch_size: input.sync_batch,
        apply_batch_size: input.sync_batch,
        max_outstanding_requests: NZUsize!(4),
    };
    let serving = NodeConfig {
        sync,
        ..NodeConfig::new(elector.clone(), prune)
    };
    let joining = NodeConfig {
        sync,
        state_sync: true,
        ..NodeConfig::new(elector, prune)
    };

    let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
        .map(|_| EngineObservations::new())
        .collect();

    // The serving nodes start at genesis.
    let mut correct = Vec::with_capacity(observations.len());
    for (index, node) in observations.iter().enumerate().take(JOINER) {
        correct.push(
            CorrectEngine::<Any, Standard, _>::start(
                &context,
                &cluster,
                index,
                serving.clone(),
                node.clone(),
            )
            .await,
        );
    }

    // The joiner starts once the serving nodes have applied the heights it
    // must catch up on, then the restart schedule runs over every node, and
    // the run ends when every node, the joiner included, has applied the
    // required heights. The joiner counts only heights it applied itself,
    // above its sync.
    let mut restart_rng = FuzzRng::new(entropy);
    let events = runner::restart_schedule(&mut restart_rng, input.restarts, observations.len());
    let outcome = {
        let run = async {
            let mut ahead = runner::waiters(
                &context,
                &correct[..1],
                usize::from(input.join_after),
                View::zero(),
            );
            ahead.remove(0).await.expect("waiter must not be aborted");
            correct.push(
                CorrectEngine::<Any, Standard, _>::start(
                    &context,
                    &cluster,
                    JOINER,
                    joining,
                    observations[JOINER].clone(),
                )
                .await,
            );
            let waiters = runner::waiters(
                &context,
                &correct,
                usize::from(input.required_heights),
                View::zero(),
            );
            if let Some(steps) = input.joiner_crash {
                joiner_crash(
                    &context,
                    &observations[JOINER],
                    steps,
                    usize::from(input.required_heights),
                )
                .await;
                runner::restart_observed(&context, &cluster, &mut correct[JOINER]).await;
            }
            runner::paced_restarts(&context, &cluster, &mut correct, &observations, events).await;
            join_all(waiters).await;
        };
        select! {
            _ = context.sleep(RUN_TIMEOUT) => Outcome::Timeout,
            _ = run => Outcome::Suffix,
        }
    };

    runner::measure(
        TARGET,
        outcome,
        &correct,
        &observations,
        &cluster.genesis,
        prune,
    )
}

/// The stage of the joiner's lifecycle its crash meets, from its input's
/// `joiner_crash` steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinerStage {
    /// During its sync: this long after it starts.
    Syncing(Duration),
    /// At its handoff: its first applied height.
    HandedOff,
    /// After it has applied this many heights, at most one fewer than it
    /// must apply in the run, so the crash comes before the run's goal.
    Applied(usize),
}

/// Steps below this crash the joiner during its sync.
const HANDOFF_STEPS: u8 = 14;

/// Steps from this on crash the joiner after heights it applied past its
/// handoff.
const APPLIED_STEPS: u8 = 28;

/// Steps of the [`JoinerStage::Applied`] range per extra height.
const STEPS_PER_APPLIED_HEIGHT: u8 = 4;

/// The longest the joiner's crash waits for its handoff or its heights: a
/// joiner that has not reached them by then crashes where it is.
const JOINER_STAGE_FALLBACK: Duration = Duration::from_secs(3);

impl JoinerStage {
    /// The stage of `steps`: the first [`HANDOFF_STEPS`] crash during the sync,
    /// `steps` [`JOINER_CRASH_STEP`]s after the joiner starts; up to
    /// [`APPLIED_STEPS`] at the handoff; and the rest after two to five
    /// applied heights.
    fn of(steps: u8) -> Self {
        if steps < HANDOFF_STEPS {
            Self::Syncing(JOINER_CRASH_STEP * u32::from(steps))
        } else if steps < APPLIED_STEPS {
            Self::HandedOff
        } else {
            Self::Applied(2 + usize::from((steps - APPLIED_STEPS) / STEPS_PER_APPLIED_HEIGHT))
        }
    }
}

/// Waits until the joiner, which must apply `required` heights in the run,
/// reaches the stage of `steps` ([`JoinerStage::of`]), or
/// [`JOINER_STAGE_FALLBACK`] when it has not. A run that requires one height
/// has no applied height before its goal, so a post-sync stage crashes the
/// joiner at once, during its sync.
async fn joiner_crash(
    context: &deterministic::Context,
    joiner: &EngineObservations,
    steps: u8,
    required: usize,
) {
    let applied = match JoinerStage::of(steps) {
        JoinerStage::Syncing(after) => return context.sleep(after).await,
        JoinerStage::HandedOff => 1,
        // No applied height comes before a one-height goal: zero heights crash
        // the joiner at once.
        JoinerStage::Applied(heights) => heights.min(required.saturating_sub(1)),
    };
    runner::wait_for_progress(context, JOINER_STAGE_FALLBACK, || {
        joiner.applied_since_start() >= applied
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::MAX_JOINER_CRASH_STEPS;
    use commonware_consensus::types::TermLength;
    use commonware_utils::{NZU32, NZU64};

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn input(
        required_heights: u8,
        join_after: u8,
        sync_batch: u64,
        restarts: u8,
        prune: Option<PruneControls>,
        seed: u8,
    ) -> StatefulStateSyncFuzzInput {
        StatefulStateSyncFuzzInput {
            required_heights,
            term_length: TermLength::new(NZU32!(1)),
            join_after,
            sync_batch: NZU64!(sync_batch),
            joiner_crash: None,
            restarts,
            prune,
            raw_bytes: tape(seed),
        }
    }

    /// Runs one fixed input and asserts the checks were not vacuous: the
    /// joiner synced and then applied heights on its own.
    fn synced(input: StatefulStateSyncFuzzInput) -> RunReport {
        let report = run_stateful_state_sync(input);
        println!("{report}");
        assert!(
            report.measured(),
            "run measured nothing and must not be counted as passing: {report}"
        );
        assert!(
            report.counts.synced_nodes == 1,
            "the joiner did not sync and apply on its own: {report}"
        );
        report
    }

    #[test]
    fn late_joiner_syncs_and_hands_off() {
        synced(input(3, 4, 16, 0, None, 0));
    }

    /// The smallest batches make the joiner chase the serving nodes' tip
    /// while it syncs.
    #[test]
    fn slow_sync_chases_the_tip() {
        synced(input(3, 6, 1, 0, None, 1));
    }

    /// Restarts, the joiner's included, hold the invariants; a joiner
    /// restarted after completing its sync recovers through marshal (I10).
    #[test]
    fn restarts_around_the_sync_hold_invariants() {
        let report = synced(input(4, 3, 2, 3, None, 2));
        assert!(report.counts.restarts > 0, "{report}");
        assert!(report.counts.live_restarts > 0, "{report}");
    }

    /// A joiner crashed while its sync is in flight resumes it from the
    /// persisted floor on restart (I10), and still hands off cleanly.
    #[test]
    fn interrupted_sync_resumes() {
        let mut input = input(3, 4, 1, 0, None, 7);
        input.joiner_crash = Some(10);
        let report = synced(input);
        assert_eq!(
            report.counts.sync_starts, 2,
            "the joiner did not resume an interrupted sync: {report}"
        );
    }

    /// A joiner crashed after its sync completed recovers through marshal
    /// rather than syncing again (I10). Step 35 crashes it once it has
    /// applied two heights of its own, one fewer than it must apply,
    /// whatever its batch size.
    #[test]
    fn restart_after_completion_recovers_through_marshal() {
        let mut input = input(3, 4, 8, 0, None, 7);
        input.joiner_crash = Some(35);
        let report = synced(input);
        assert_eq!(report.counts.sync_starts, 1, "{report}");
        assert_eq!(report.counts.restarts, 1, "{report}");
    }

    /// A joiner crashed at its handoff, once it has applied its first
    /// height, with state from the start it crashed in, crashes before its
    /// sync completion is durable, so it resumes the sync (I10) and the run
    /// still converges.
    #[test]
    fn restart_at_the_handoff_resumes_the_sync() {
        for sync_batch in [1, 8] {
            let mut input = input(3, 4, sync_batch, 0, None, 7);
            input.joiner_crash = Some(HANDOFF_STEPS);
            let report = synced(input);
            assert_eq!(report.counts.sync_starts, 2, "{report}");
            assert_eq!(
                (report.counts.restarts, report.counts.live_restarts),
                (1, 1),
                "{report}"
            );
        }
    }

    /// The joiner's crash steps split into its three stages, from the same
    /// byte: during the sync, at the handoff, and after two to five heights.
    #[test]
    fn joiner_crash_steps_cover_every_stage() {
        assert_eq!(JoinerStage::of(0), JoinerStage::Syncing(Duration::ZERO));
        assert_eq!(
            JoinerStage::of(HANDOFF_STEPS - 1),
            JoinerStage::Syncing(JOINER_CRASH_STEP * u32::from(HANDOFF_STEPS - 1))
        );
        assert_eq!(JoinerStage::of(HANDOFF_STEPS), JoinerStage::HandedOff);
        assert_eq!(JoinerStage::of(APPLIED_STEPS - 1), JoinerStage::HandedOff);
        assert_eq!(JoinerStage::of(APPLIED_STEPS), JoinerStage::Applied(2));
        assert_eq!(
            JoinerStage::of(MAX_JOINER_CRASH_STEPS),
            JoinerStage::Applied(5)
        );
    }

    /// A post-sync stage of a run that requires one height crashes the joiner
    /// at once, before the goal; with more heights required it waits.
    #[test]
    fn a_one_height_goal_crashes_the_joiner_before_it() {
        deterministic::Runner::default().start(|context| async move {
            let joiner = EngineObservations::new();
            let begun = context.current();
            joiner_crash(&context, &joiner, APPLIED_STEPS, 1).await;
            assert_eq!(context.current(), begun);
            joiner_crash(&context, &joiner, MAX_JOINER_CRASH_STEPS, 2).await;
            assert_eq!(
                context.current().duration_since(begun).unwrap(),
                JOINER_STAGE_FALLBACK
            );
        });
        let mut one = input(1, 4, 8, 0, None, 7);
        one.joiner_crash = Some(APPLIED_STEPS);
        let report = synced(one);
        assert_eq!(report.counts.restarts, 1, "{report}");
    }

    /// A joiner that never applies a height is crashed at the stage's
    /// fallback, so the run still ends.
    #[test]
    fn a_stalled_joiner_stage_ends_at_its_fallback() {
        deterministic::Runner::default().start(|context| async move {
            let joiner = EngineObservations::new();
            let begun = context.current();
            joiner_crash(&context, &joiner, APPLIED_STEPS, 5).await;
            assert_eq!(
                context.current().duration_since(begun).unwrap(),
                JOINER_STAGE_FALLBACK
            );
        });
    }

    /// Serving nodes that prune still let the joiner sync when they retain
    /// enough history.
    #[test]
    fn syncing_from_pruning_nodes_holds_invariants() {
        synced(input(
            3,
            4,
            4,
            1,
            Some(PruneControls {
                maintenance_interval: 2,
                retained_marshal_blocks: 4,
                retained_qmdb_blocks: 4,
            }),
            3,
        ));
    }

    /// I6: a replayed input fails, or passes, identically.
    #[test]
    fn replay_is_reproducible() {
        let first = run_stateful_state_sync(input(3, 3, 2, 2, None, 5));
        let second = run_stateful_state_sync(input(3, 3, 2, 2, None, 5));
        assert_eq!(first, second, "replaying an input changed what it measured");
    }

    /// Every fixed input of this module measures what it is pinned to
    /// measure.
    #[test]
    fn fixed_inputs_measure_as_pinned() {
        let crashed = |joiner_crash, sync_batch| StatefulStateSyncFuzzInput {
            joiner_crash: Some(joiner_crash),
            ..input(3, 4, sync_batch, 0, None, 7)
        };
        let measured: Vec<String> = [
            input(3, 4, 16, 0, None, 0),
            input(3, 6, 1, 0, None, 1),
            input(4, 3, 2, 3, None, 2),
            crashed(10, 1),
            crashed(35, 8),
            input(
                3,
                4,
                4,
                1,
                Some(PruneControls {
                    maintenance_interval: 2,
                    retained_marshal_blocks: 4,
                    retained_qmdb_blocks: 4,
                }),
                3,
            ),
            input(3, 3, 2, 2, None, 5),
        ]
        .into_iter()
        .map(|input| runner::pins::cluster(&run_stateful_state_sync(input)))
        .collect();
        runner::pins::assert_pinned(
            &measured,
            &[
                "suffix 4 9 0 16 13 24 0 1 1 0",
                "suffix 4 11 0 22 15 32 0 1 1 0",
                "suffix 4 15 0 31 19 46 0 2 1 3",
                "suffix 4 15 0 31 19 45 0 2 1 1",
                "suffix 4 12 0 23 17 34 0 1 1 1",
                "suffix 4 10 0 21 14 31 0 1 1 1",
                "suffix 4 16 0 38 25 54 0 1 1 2",
            ],
        );
    }

    /// Every node, the joiner included, reads its applied state back (I14)
    /// at every application. `any` and `current` record the oldest retained
    /// location at every application, so I9 checks each application of a
    /// correct node once: as many read-backs as I9 checks means every
    /// application was read back.
    #[test]
    fn the_applied_state_is_read_back() {
        let report = synced(input(3, 4, 16, 0, None, 0));
        assert!(report.counts.synced_nodes > 0, "{report}");
        let checks = report.counts.fold_checks.expect("any keeps keyed state");
        assert_eq!(checks, report.counts.retention_checks, "{report}");
        assert!(report.counts.fold_keys >= 9 * checks, "{report}");
    }

    /// A live control of I10: the joiner, restarted after its sync
    /// completed, records that it chose peer state sync again.
    #[test]
    fn a_second_sync_after_completion_fails_single_sync() {
        use crate::stateful::backend::plant;
        let mut input = input(3, 4, 8, 0, None, 7);
        input.joiner_crash = Some(35);
        let _planted = plant::report(plant::Reported::SyncedAgain);
        let message = runner::failure(|| run_stateful_state_sync(input));
        assert!(
            message.starts_with("I10 violated: engine3 chose peer state sync at event ")
                && message.contains(" with a durable sync height of "),
            "{message}"
        );
    }

    /// A live control of I10: the joiner, crashed while its sync is in
    /// flight, records that it resumed the sync from below its floor.
    #[test]
    fn a_resumed_sync_below_its_floor_fails_single_sync() {
        use crate::stateful::backend::plant;
        let mut input = input(3, 4, 1, 0, None, 7);
        input.joiner_crash = Some(10);
        let _planted = plant::report(plant::Reported::FloorBelow);
        let message = runner::failure(|| run_stateful_state_sync(input));
        assert_eq!(
            message,
            "I10 violated: engine3 moved its sync floor backward at event 1: Round { epoch: \
             Epoch(0), view: View(5) } then Round { epoch: Epoch(0), view: View(0) }"
        );
    }

    /// A live control of I12 in a cluster: the first payload a database
    /// resolver hands to the network, while the joiner fetches, is measured
    /// one byte over its limit.
    #[test]
    fn a_resolver_payload_measured_over_its_limit_fails_payload_limits() {
        use crate::stateful::backend::plant;
        let _planted = plant::report(plant::Reported::PayloadOver);
        let message = runner::failure(|| run_stateful_state_sync(input(3, 4, 16, 0, None, 0)));
        assert!(
            message.starts_with("I12 violated: the database resolver of "),
            "{message}"
        );
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(1, 1, 1, 0, None, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }
}
