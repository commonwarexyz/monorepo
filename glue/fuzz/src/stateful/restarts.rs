//! The restart driver: four correct identities, no byzantine behaviour.
//!
//! Every identity runs one engine of the correct application, the network is
//! whole for the whole run, and the only fault is environmental: correct
//! identities are crashed and restarted on a schedule drawn from the tape, each
//! restart paced by its victim's progress ([`runner::paced_restarts`]). A
//! restart retains the node's storage, so the rebuilt engine reconciles its
//! database set against marshal's processed anchor and comes back with an empty
//! pending map, forcing lazy recovery on its next proposal or verification.
//!
//! Because every node here is correct, the invariants are checked over all four.
//! Every node runs the standard marshal.

use super::{
    NUM_IDENTITIES, RUN_TIMEOUT,
    backend::{Any, Backend},
    input::{PruneControls, StatefulRestartsFuzzInput},
    invariants::EngineObservations,
    marshal::Standard,
    runner::{self, CorrectEngine, NodeConfig, Outcome, RunReport},
    stack::round_robin,
    yielding_sync,
};
use commonware_consensus::types::View;
use commonware_macros::select;
use commonware_runtime::{Clock, Runner as _, deterministic};
use commonware_utils::FuzzRng;
use futures::future::join_all;

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-restarts";

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_restarts(input: StatefulRestartsFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    runner::report(&raw_bytes, || run_stateful_restarts(input));
}

/// Run one restart schedule and return what it measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_restarts(input: StatefulRestartsFuzzInput) -> RunReport {
    execute::<Any>(TARGET, input)
}

/// Run one restart schedule over the cluster of four correct nodes, every one
/// of them managing a database of backend `B`.
///
/// The database-adapter driver shares this with the restart driver: only the
/// backend differs, and with it the database factory, the valid workload, and
/// the commitment conversion. A run is fully determined by its input bytes.
pub(super) fn execute<B: Backend>(
    target: &'static str,
    input: StatefulRestartsFuzzInput,
) -> RunReport {
    let entropy = input.raw_bytes.clone();
    let config = deterministic::Config::new().with_rng(FuzzRng::new(entropy.clone()));
    // Every engine restarts, so its syncs wait and a crash can land in one.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    deterministic::Runner::new(config).start(|context| run::<B>(context, target, input, entropy))
}

async fn run<B: Backend>(
    mut context: deterministic::Context,
    target: &'static str,
    input: StatefulRestartsFuzzInput,
    entropy: Vec<u8>,
) -> RunReport {
    let cluster = runner::setup::<B, Standard>(&mut context).await;
    let elector = round_robin(input.term_length);
    let prune = input.prune.map(PruneControls::config);

    let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
        .map(|_| EngineObservations::new())
        .collect();
    let mut correct = Vec::with_capacity(observations.len());
    for (index, node) in observations.iter().enumerate() {
        correct.push(
            CorrectEngine::<B, Standard, _>::start(
                &context,
                &cluster,
                index,
                NodeConfig::new(elector.clone(), prune),
                node.clone(),
            )
            .await,
        );
    }

    // The clogs of a clogged run start at its first applied height.
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    super::net_faults::open_on_progress(&context, &observations);

    // The scheduler runs the events one at a time, so at most one correct
    // identity is ever down.
    let mut restart_rng = FuzzRng::new(entropy);
    let events = runner::restart_schedule(&mut restart_rng, input.restarts, correct.len());

    // Nothing is scripted per view here, so every applied height counts.
    let waiters = runner::waiters(
        &context,
        &correct,
        usize::from(input.required_heights),
        View::zero(),
    );
    let outcome = {
        let run = async {
            runner::paced_restarts(&context, &cluster, &mut correct, &observations, events).await;
            join_all(waiters).await;
        };
        select! {
            _ = context.sleep(RUN_TIMEOUT) => Outcome::Timeout,
            _ = run => Outcome::Suffix,
        }
    };

    runner::measure(
        target,
        outcome,
        &correct,
        &observations,
        &cluster.genesis,
        prune,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::types::TermLength;
    use commonware_utils::NZU32;

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Prune every height, retaining nothing beyond the acknowledgement
    /// window, so pruning runs as early and as often as the actor allows.
    const AGGRESSIVE_PRUNE: PruneControls = PruneControls {
        maintenance_interval: 1,
        retained_marshal_blocks: 0,
        retained_qmdb_blocks: 0,
    };

    fn input(
        required_heights: u8,
        term_length: u32,
        restarts: u8,
        seed: u8,
    ) -> StatefulRestartsFuzzInput {
        StatefulRestartsFuzzInput {
            required_heights,
            term_length: TermLength::new(NZU32!(term_length)),
            restarts,
            prune: Some(AGGRESSIVE_PRUNE),
            raw_bytes: tape(seed),
        }
    }

    /// Runs one fixed input and asserts the checks were not vacuous.
    fn measured(input: StatefulRestartsFuzzInput) -> RunReport {
        let report = run_stateful_restarts(input);
        println!("{report}");
        assert!(
            report.measured(),
            "run measured nothing and must not be counted as passing: {report}"
        );
        assert!(
            report.counts.restarts > 0,
            "restart schedule executed nothing: {report}"
        );
        assert!(
            report.counts.live_restarts > 0,
            "no restart met a node with state from its start: {report}"
        );
        report
    }

    /// All four identities are correct, so all four are compared.
    #[test]
    fn every_identity_is_checked() {
        assert_eq!(
            measured(input(2, 1, 1, 0)).counts.correct_nodes,
            NUM_IDENTITIES as usize
        );
    }

    #[test]
    fn repeated_restarts_hold_invariants() {
        measured(input(3, 1, 3, 5));
    }

    #[test]
    fn long_terms_hold_invariants() {
        measured(input(2, 4, 2, 9));
    }

    #[test]
    fn deeper_suffix_holds_invariants() {
        measured(input(6, 2, 2, 13));
    }

    /// Pruning visibly runs under the aggressive configuration and stays
    /// inside the retention window across restarts (I9).
    #[test]
    fn pruning_runs_within_the_retention_window() {
        let report = measured(input(8, 1, 2, 17));
        assert!(
            report.counts.prunes > 0,
            "pruning never ran under the aggressive configuration: {report}"
        );
    }

    /// A run with pruning disabled checks retention against an unbounded
    /// window and observes no prune.
    #[test]
    fn disabled_pruning_retains_everything() {
        let mut input = input(4, 1, 1, 19);
        input.prune = None;
        let report = measured(input);
        assert_eq!(report.counts.prunes, 0, "{report}");
        assert!(report.counts.retention_checks > 0, "{report}");
    }

    /// I6: a replayed input fails, or passes, identically.
    #[test]
    fn replay_is_reproducible() {
        let first = run_stateful_restarts(input(3, 2, 2, 21));
        let second = run_stateful_restarts(input(3, 2, 2, 21));
        assert_eq!(first, second, "replaying an input changed what it measured");
    }

    /// Every fixed input of this module measures what it is pinned to
    /// measure.
    #[test]
    fn fixed_inputs_measure_as_pinned() {
        let mut unpruned = input(4, 1, 1, 19);
        unpruned.prune = None;
        let measured: Vec<String> = [
            input(2, 1, 1, 0),
            input(3, 1, 3, 5),
            input(2, 4, 2, 9),
            input(6, 2, 2, 13),
            input(8, 1, 2, 17),
            unpruned,
            input(3, 2, 2, 21),
        ]
        .into_iter()
        .map(|input| runner::pins::cluster(&run_stateful_restarts(input)))
        .collect();
        runner::pins::assert_pinned(
            &measured,
            &[
                "suffix 4 6 0 12 13 18 3 0 0 1",
                "suffix 4 17 0 45 31 63 45 0 0 3",
                "suffix 4 12 0 26 20 37 20 0 0 2",
                "suffix 4 10 0 25 19 35 16 0 0 2",
                "suffix 4 10 0 26 18 38 19 0 0 2",
                "suffix 4 7 0 16 15 23 0 0 0 1",
                "suffix 4 11 0 23 16 35 18 0 0 2",
            ],
        );
    }

    /// Every application on every node reads the applied state back (I14),
    /// at least the counter, the accounts, the pool slots and the height key of
    /// the applied height. `any` and `current` record the oldest retained
    /// location at every application, so I9 checks each application of a
    /// correct node once: as many read-backs as I9 checks means every
    /// application was read back.
    #[test]
    fn the_applied_state_is_read_back() {
        let report = measured(input(2, 1, 1, 0));
        let checks = report.counts.fold_checks.expect("any keeps keyed state");
        assert_eq!(checks, report.counts.retention_checks, "{report}");
        assert!(report.counts.fold_keys >= 9 * checks, "{report}");
    }

    /// Runs `input`, which must fail I14 at a correct engine that applied
    /// height 2 and read `departure`.
    fn assert_fold_fails(input: StatefulRestartsFuzzInput, departure: &str) {
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_stateful_restarts(input)
        }))
        .expect_err("the run must fail I14");
        let message = payload
            .downcast_ref::<String>()
            .expect("I14 fails with a formatted message");
        assert!(message.starts_with("I14 violated: engine"), "{message}");
        assert!(
            message.ends_with(&format!(" applied height 2 but {departure}")),
            "{message}"
        );
    }

    /// A negative control of I14: the shared workload writes the counter one
    /// above its value at height 2 on every node. The correct nodes agree, so
    /// I1-I3, which are checked first, pass, and the read-back fails.
    #[test]
    fn a_counter_wrong_on_every_node_fails_the_fold() {
        use crate::stateful::backend::plant;
        let _planted = plant::arm(plant::Workload::CounterAbove(2));
        assert_fold_fails(input(2, 1, 1, 0), "the counter key held 3, expected 2");
    }

    /// A negative control of I14: the shared workload skips the height key of
    /// height 2 on every node.
    #[test]
    fn a_height_key_missing_on_every_node_fails_the_fold() {
        use crate::stateful::backend::plant;
        let _planted = plant::arm(plant::Workload::SkipHeightKey(2));
        assert_fold_fails(
            input(2, 1, 1, 0),
            "the height key of 2 held nothing, expected 2",
        );
    }

    /// A negative control of I14 at the observation boundary: the counter the
    /// first engine to apply height 2 reads is perturbed after the read,
    /// with the check itself unchanged.
    #[test]
    fn a_counter_perturbed_where_it_is_read_fails_the_fold() {
        use crate::stateful::backend::plant;
        let _planted = plant::observe(plant::Observed::ValueAbove(2));
        assert_fold_fails(input(2, 1, 1, 0), "the counter key held 3, expected 2");
    }

    /// Runs `input`, which passes unplanted, with `planted` in what the
    /// engines report, and returns the message it fails with. The checks run
    /// in a fixed order, so a message that names the planted invariant shows
    /// that no check before it fired.
    fn reported_failure(
        input: StatefulRestartsFuzzInput,
        planted: crate::stateful::backend::plant::Reported,
    ) -> String {
        let _planted = crate::stateful::backend::plant::report(planted);
        runner::failure(|| run_stateful_restarts(input))
    }

    /// A live control of I1: one engine records the block delivered at
    /// height 2 with a forked parent.
    #[test]
    fn a_block_forked_on_one_engine_fails_the_chain() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::ForkedBlock(2));
        assert!(
            message.starts_with(
                "I1 violated: engine3 delivered a chain with a broken parent link: height 1 "
            ),
            "{message}"
        );
    }

    /// A live control of I2: one engine records the root of height 2 with
    /// one bit flipped, after Stateful validated its sync targets. The chain
    /// is untouched, so I1 passes.
    #[test]
    fn a_root_forked_on_one_engine_fails_state_agreement() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::ForkedRoot(2));
        assert!(
            message.starts_with(
                "I2 violated: correct nodes committed different database state at height 2: \
                 engine0 committed "
            ),
            "{message}"
        );
    }

    /// A live control of I3: one engine records its first acceptance as a
    /// rejection, of a block the other correct engines accepted.
    #[test]
    fn a_verdict_flipped_on_one_engine_fails_verdict_agreement() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::Rejected);
        assert!(
            message.starts_with("I3 violated: correct nodes disagreed on block ")
                && message.ends_with(": accepted by {1, 2, 3} but rejected by {0}"),
            "{message}"
        );
    }

    /// A live control of I9: one engine reports retaining operations only
    /// from past the prune floor of height 2, which no prune can reach.
    #[test]
    fn a_premature_prune_on_one_engine_fails_retention() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(2, 1, 1, 0), Reported::PrematurePrune(2));
        assert_eq!(
            message,
            "I9 violated: engine3 retains operations only from location 10 after applying \
             height 2, but pruning may reach at most location 0 (the floor of height 0, 2 \
             heights behind, or the floor it synced to)"
        );
    }

    /// A live control of the lower bound of I13: an engine restarted after
    /// processing heights recovers no marshal processed height.
    #[test]
    fn a_processed_height_lost_across_a_restart_fails_the_bracket() {
        use crate::stateful::backend::plant::Reported;
        let message = reported_failure(input(3, 1, 3, 5), Reported::LostProcessed);
        assert_eq!(
            message,
            "I13 violated: engine1 started at event 8 from sync height Some(0) and marshal \
             processed height None, below its durable height Some(1)"
        );
    }

    /// A live control of the upper bound of I13: an engine restarted after
    /// processing heights recovers a processed height above any it applied.
    #[test]
    fn a_processed_height_inflated_across_a_restart_fails_the_bracket() {
        use crate::stateful::backend::plant::{self, Reported};
        let message = reported_failure(input(2, 1, 1, 0), Reported::InflatedProcessed);
        assert_eq!(
            message,
            format!(
                "I13 violated: engine1 started at event 4 from sync height Some(0) and marshal \
                 processed height Some({}), above its in-flight height 1",
                plant::INFLATION
            )
        );
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(1, 1, 1, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }
}
