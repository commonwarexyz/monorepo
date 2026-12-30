//! The database-adapter driver: the restart cluster over every QMDB adapter
//! class the glue `Stateful` actor supports.
//!
//! The structured input selects one adapter class; the rest of the run is the
//! restart driver: four correct identities over the real stack, a bounded
//! crash/restart schedule with storage retained, and the same chain,
//! database-state, verdict, panic, and reproducibility predicates, under the
//! storage fault plan the tape draws ([`StorageIoPlan::draw`]), which is off
//! in half the inputs and in the empty one, and the engine settings it draws
//! ([`ClusterSettings::draw`]). The selection is dispatched
//! statically here, so each backend runs its own monomorphized stateful actor
//! and adapter; consensus above them is shared, since the block type does not
//! vary with the backend.

use super::{
    backend::{Any, Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard},
    input::{DatabaseKind, StatefulDbRestartsFuzzInput},
    knobs::ClusterSettings,
    reach, restarts,
    runner::{self, RunReport},
    storage_io::StorageIoPlan,
};

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-db-restarts";

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_restarts_db(input: StatefulDbRestartsFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {} {}",
        input.pipeline(),
        StorageIoPlan::draw(&raw_bytes),
        ClusterSettings::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_db_restarts(input));
}

/// Run one restart schedule over the selected database backend and return
/// what it measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_db_restarts(input: StatefulDbRestartsFuzzInput) -> RunReport {
    let plan = StorageIoPlan::draw(&input.raw_bytes);
    run_with_plan(input, plan)
}

/// [`run_stateful_db_restarts`] under the storage fault plan `plan` in place
/// of the one the tape draws.
pub(super) fn run_with_plan(input: StatefulDbRestartsFuzzInput, plan: StorageIoPlan) -> RunReport {
    let (database, controls) = input.into_controls();
    match database {
        DatabaseKind::Any => restarts::execute_with_plan::<Any>(TARGET, controls, plan),
        DatabaseKind::Current => restarts::execute_with_plan::<Current>(TARGET, controls, plan),
        DatabaseKind::ImmutableStandard => {
            restarts::execute_with_plan::<ImmutableStandard>(TARGET, controls, plan)
        }
        DatabaseKind::ImmutableCompact => {
            restarts::execute_with_plan::<ImmutableCompact>(TARGET, controls, plan)
        }
        DatabaseKind::KeylessStandard => {
            restarts::execute_with_plan::<KeylessStandard>(TARGET, controls, plan)
        }
        DatabaseKind::KeylessCompact => {
            restarts::execute_with_plan::<KeylessCompact>(TARGET, controls, plan)
        }
    }
}

/// Records what [`run_stateful_db_restarts`] decides for `input` before its
/// runtime starts ([`restarts::record_planned`]). Nothing starts.
pub(super) fn record_planned(input: StatefulDbRestartsFuzzInput) {
    let plan = StorageIoPlan::draw(&input.raw_bytes);
    record_planned_with_plan(input, plan);
}

/// [`record_planned`] under the storage fault plan `plan` in place of the one
/// the tape draws, as [`run_with_plan`] runs it.
pub(super) fn record_planned_with_plan(input: StatefulDbRestartsFuzzInput, plan: StorageIoPlan) {
    let (database, controls) = input.into_controls();
    restarts::record_planned(reach::database(database), &controls, plan);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        NUM_IDENTITIES, QMDB_PAGE_SIZE,
        backend::{Backend, operation_log_partition},
        input::PruneControls,
        knobs,
        liveness::LivenessOutcome,
        stack,
        storage_io::{self, CandidateKind, seams, seams::Summary},
    };
    use commonware_consensus::types::TermLength;
    use commonware_macros::test_group;
    use commonware_utils::NZU32;
    use std::collections::BTreeSet;

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn input(
        database: DatabaseKind,
        required_heights: u8,
        term_length: u32,
        restarts: u8,
        seed: u8,
    ) -> StatefulDbRestartsFuzzInput {
        StatefulDbRestartsFuzzInput {
            database,
            required_heights,
            term_length: TermLength::new(NZU32!(term_length)),
            restarts,
            prune: Some(PruneControls {
                maintenance_interval: 1,
                retained_marshal_blocks: 1,
                retained_qmdb_blocks: 0,
            }),
            raw_bytes: tape(seed),
        }
    }

    /// Runs one fixed input and asserts the checks were not vacuous: at least
    /// one restart executed and every comparison count is non-zero.
    fn measured(input: StatefulDbRestartsFuzzInput) -> RunReport {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let database = input.database;
        let report = run_stateful_db_restarts(input);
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
        assert_eq!(report.counts.correct_nodes, NUM_IDENTITIES as usize);
        assert_eq!(report.target, "glue-stateful-db-restarts");
        assert_eq!(report.database, label(database));
        report
    }

    /// The label each adapter reports under.
    const fn label(database: DatabaseKind) -> &'static str {
        match database {
            DatabaseKind::Any => "any",
            DatabaseKind::Current => "current",
            DatabaseKind::ImmutableStandard => "immutable-standard",
            DatabaseKind::ImmutableCompact => "immutable-compact",
            DatabaseKind::KeylessStandard => "keyless-standard",
            DatabaseKind::KeylessCompact => "keyless-compact",
        }
    }

    /// One measured restart run for every database backend.
    #[test]
    fn every_backend_survives_restarts() {
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            measured(input(database, 3, 1, 2, index as u8));
        }
    }

    /// The `any` backend behind the boundary measures exactly what the
    /// restart target measures for the same controls under an off storage
    /// plan, both pruned and unpruned (including pipeline configuration and
    /// I16 liveness).
    #[test]
    fn any_matches_the_restart_target() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let pruned = input(DatabaseKind::Any, 3, 2, 2, 21);
        let unpruned = StatefulDbRestartsFuzzInput {
            prune: None,
            ..pruned.clone()
        };
        for controls in [pruned, unpruned] {
            let unpruned_case = controls.prune.is_none();
            let direct = crate::stateful::run_stateful_restarts(controls.clone().into_controls().1);
            let dispatched = run_with_plan(controls, StorageIoPlan::OFF);
            assert_eq!(
                direct,
                RunReport {
                    target: direct.target,
                    ..dispatched
                },
                "database-adapter `any` run diverged from restart target",
            );
            if unpruned_case {
                assert!(
                    matches!(direct.liveness, LivenessOutcome::Checked { watched: 4, .. }),
                    "{direct}",
                );
            }
        }
    }

    /// `current` runs the keyed workload against its canonical root while the
    /// stateful actor checks its operations sync target; both must hold across
    /// restarts and lazy recovery.
    #[test]
    fn current_holds_canonical_state_across_restarts() {
        measured(input(DatabaseKind::Current, 4, 2, 3, 5));
    }

    /// Every adapter runs a restart schedule on the hosts of an off storage
    /// plan, where each restart crashes its victim's host.
    #[test]
    fn every_backend_survives_host_crashes_smoke() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            run_with_plan(
                input(database, 3, 1, 3, 60 + index as u8),
                StorageIoPlan::OFF,
            );
        }
    }

    /// A live control of the crash barrier on the hosts of an off storage
    /// plan: the run passes with the barrier, and a restart that crashes its
    /// victim's host without resetting the victim's peer sets fails the
    /// rejoin's check.
    #[test]
    fn a_host_crash_without_the_barrier_fails_the_rejoin() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let control = || input(DatabaseKind::Any, 3, 1, 2, 0);
        let _ = run_with_plan(control(), StorageIoPlan::OFF);
        let _unguarded = crate::stateful::hosts::seams::skip_barrier();
        let message = runner::failure(|| run_with_plan(control(), StorageIoPlan::OFF));
        assert!(
            message.starts_with(crate::stateful::hosts::BARRIER_BROKEN),
            "{message}"
        );
    }

    /// A live control of I13 on the hosts of an off storage plan: the run
    /// passes unplanted, and fails once an engine restarted on its host after
    /// processing heights recovers no marshal processed height.
    #[test]
    fn a_processed_height_lost_across_a_host_crash_fails_the_bracket() {
        use crate::stateful::backend::plant::{self, Reported};
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let control = || input(DatabaseKind::Current, 3, 1, 3, 5);
        let _ = run_with_plan(control(), StorageIoPlan::OFF);
        let _planted = plant::report(Reported::LostProcessed);
        let message = runner::failure(|| run_with_plan(control(), StorageIoPlan::OFF));
        assert!(message.starts_with("I13 violated"), "{message}");
    }

    /// Forks and restarts over the immutable adapters, whose workload never
    /// writes a key twice.
    #[test]
    fn immutable_forks_and_restarts_hold_invariants() {
        measured(input(DatabaseKind::ImmutableStandard, 5, 3, 3, 9));
        measured(input(DatabaseKind::ImmutableCompact, 5, 3, 3, 13));
    }

    /// Forks and restarts over the keyless adapters.
    #[test_group("slow")]
    #[test]
    fn keyless_forks_and_restarts_hold_invariants() {
        measured(input(DatabaseKind::KeylessStandard, 5, 3, 3, 17));
        measured(input(DatabaseKind::KeylessCompact, 5, 3, 3, 23));
    }

    /// I6: a replayed input fails, or passes, identically, for every backend.
    #[test_group("slow")]
    #[test]
    fn replay_is_reproducible() {
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            let first = run_stateful_db_restarts(input(database, 2, 2, 1, 40 + index as u8));
            let second = run_stateful_db_restarts(input(database, 2, 2, 1, 40 + index as u8));
            assert_eq!(first, second, "replaying an input changed what it measured");
        }
    }

    /// Every adapter reads its state back at every application (I14); the
    /// compact ones read no key or write. The adapters that keep history
    /// record the oldest retained location at every application, so I9
    /// checks each application of a correct node once: as many read-backs as
    /// I9 checks means every application was read back.
    #[test]
    fn every_backend_reads_back_its_state() {
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            let report = measured(input(database, 3, 1, 2, index as u8));
            match database {
                DatabaseKind::Any | DatabaseKind::Current => {
                    let checks = report.counts.fold_checks.expect("keyed state");
                    assert_eq!(checks, report.counts.retention_checks, "{report}");
                    assert!(report.counts.fold_keys >= 9 * checks, "{report}");
                }
                DatabaseKind::ImmutableStandard | DatabaseKind::KeylessStandard => {
                    let checks = report.counts.fold_checks.expect("append-only history");
                    assert!(checks > 0, "{report}");
                    assert_eq!(checks, report.counts.retention_checks, "{report}");
                    assert!(report.counts.fold_keys >= checks, "{report}");
                }
                DatabaseKind::ImmutableCompact | DatabaseKind::KeylessCompact => {
                    let checks = report.counts.fold_checks.expect("compact log");
                    assert!(checks > 0, "{report}");
                    assert_eq!(report.counts.fold_keys, 0, "{report}");
                }
            }
        }
    }

    /// Runs `input`, which must fail I14 at a correct engine that applied
    /// `height`, with a message whose departure satisfies `departure`.
    fn assert_fold_fails(
        input: StatefulDbRestartsFuzzInput,
        height: u64,
        departure: impl Fn(&str) -> bool,
    ) {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_stateful_db_restarts(input)
        }))
        .expect_err("the run must fail I14");
        let message = payload
            .downcast_ref::<String>()
            .expect("I14 fails with a formatted message");
        assert!(message.starts_with("I14 violated: engine"), "{message}");
        let (_, found) = message
            .split_once(&format!(" applied height {height} but "))
            .unwrap_or_else(|| panic!("not at height {height}: {message}"));
        assert!(departure(found), "{message}");
    }

    /// Negative controls of I14 in the keyed workload: on every node, a
    /// transfer debited without its credit, a pool key kept past its delete,
    /// and a pool key never re-inserted. The correct nodes agree, so I1-I3,
    /// which are checked first, pass, and the read-back fails with the
    /// departure each fault makes.
    #[test]
    fn a_keyed_workload_wrong_on_every_node_fails_the_fold() {
        use crate::stateful::backend::plant;
        for (planted, database, departure) in [
            (
                plant::Workload::DebitOnly(2),
                DatabaseKind::Any,
                "the accounts held 3999997 together, expected 4000000",
            ),
            (
                plant::Workload::KeepPooled(4),
                DatabaseKind::Current,
                "the key of pool slot 0 held 1, expected nothing",
            ),
            (
                plant::Workload::SkipReinsert(7),
                DatabaseKind::Current,
                "the key of pool slot 0 held nothing, expected 7",
            ),
        ] {
            let _planted = plant::arm(planted);
            assert_fold_fails(input(database, 8, 1, 1, 0), planted.height(), |found| {
                found == departure
            });
        }
    }

    /// Negative controls of I14 in the append-only workloads: on every node,
    /// one value written one above the correct one; and, at the observation
    /// boundary, one value read back one above what the database returned.
    #[test]
    fn an_append_only_workload_wrong_on_every_node_fails_the_fold() {
        use crate::stateful::backend::plant;
        for database in [
            DatabaseKind::ImmutableStandard,
            DatabaseKind::KeylessStandard,
        ] {
            let _planted = plant::arm(plant::Workload::ValueAbove(2));
            // The input draws the branch key, so the write carries its tag.
            assert_fold_fails(input(database, 3, 1, 1, 0), 2, |found| {
                found.starts_with("the write of height 2 held 4") && found.ends_with(", expected 3")
            });
        }
        let _planted = plant::observe(plant::Observed::ValueAbove(2));
        assert_fold_fails(
            input(DatabaseKind::KeylessStandard, 3, 1, 1, 0),
            2,
            |found| found == "the write of height 1 held 3, expected 2",
        );
    }

    /// A negative control of I14 at the observation boundary: the root the
    /// first engine to sweep height 4 checks its proofs against has one byte
    /// flipped, with the check itself unchanged; every adapter that keeps
    /// history fails its proof.
    #[test]
    fn a_root_corrupted_where_proofs_are_checked_fails_the_fold() {
        use crate::stateful::backend::plant;
        for database in [
            DatabaseKind::Any,
            DatabaseKind::Current,
            DatabaseKind::ImmutableStandard,
            DatabaseKind::KeylessStandard,
        ] {
            let _planted = plant::observe(plant::Observed::RootCorrupted(4));
            assert_fold_fails(input(database, 5, 1, 1, 0), 4, |found| {
                found.starts_with("the proof failed: ")
                    && found.ends_with("did not verify against the root")
            });
        }
    }

    /// A negative control of I14 at the observation boundary of the compact
    /// adapters: the root the first engine to apply height 4 compares with
    /// its block's committed root has one byte flipped, with the check
    /// itself unchanged; every compact adapter fails on its root, and passes
    /// the same input unplanted.
    #[test]
    fn a_root_corrupted_where_a_compact_root_is_checked_fails_the_fold() {
        use crate::stateful::backend::plant;
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        for database in [DatabaseKind::ImmutableCompact, DatabaseKind::KeylessCompact] {
            let honest = run_stateful_db_restarts(input(database, 5, 1, 1, 0));
            assert!(
                honest.counts.fold_checks.is_some_and(|checks| checks > 0),
                "{honest}"
            );
            let _planted = plant::observe(plant::Observed::RootCorrupted(4));
            let message = crate::stateful::runner::failure(|| {
                run_stateful_db_restarts(input(database, 5, 1, 1, 0))
            });
            assert!(message.starts_with("I14 violated: "), "{message}");
            assert!(
                message.contains(" but the database's root is "),
                "{message}"
            );
        }
    }

    /// The input of the stop-window tests: unpruned, so the run checks I16.
    fn checked_input() -> StatefulDbRestartsFuzzInput {
        StatefulDbRestartsFuzzInput {
            prune: None,
            ..input(DatabaseKind::Any, 3, 1, 2, 5)
        }
    }

    /// A plan of `mode` selector, `class` selector, victim 2, rate 100% and
    /// trigger step `step`.
    fn storage(mode: u8, class: u8, step: u8) -> StorageIoPlan {
        StorageIoPlan::from_bytes([mode | class << 3 | 2 << 6, 6 | step << 3])
    }

    /// Runs `input` under `plan` and returns what it measured and what the
    /// plan did.
    fn planned(input: StatefulDbRestartsFuzzInput, plan: StorageIoPlan) -> (RunReport, Summary) {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let report = run_with_plan(input, plan);
        let summary = seams::last().expect("a planned run records what its plan did");
        assert_eq!(summary.plan, plan);
        (report, summary)
    }

    /// Runs `input` under `plan` with `plant`, which must fail the run with a
    /// message starting with `prefix`, and returns the message.
    fn planted_failure(
        input: StatefulDbRestartsFuzzInput,
        plan: StorageIoPlan,
        plant: seams::Plant,
        prefix: &str,
    ) -> String {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = seams::plant(plant);
        let message = runner::failure(|| run_with_plan(input, plan));
        assert!(message.starts_with(prefix), "{message}");
        message
    }

    /// Every partition a victim's engine uses is one of its partitions
    /// (`stack::partitions`), all named by the victim's prefix, for every
    /// backend.
    /// The plan is armed for every operation at a rate of zero, so nothing
    /// fails.
    #[test]
    fn the_victim_partitions_list_every_partition_its_engine_uses() {
        let armed = StorageIoPlan {
            rate: 0,
            ..storage(4, 7, 0)
        };
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            let (report, summary) = planned(input(database, 3, 1, 2, index as u8), armed);
            assert!(report.measured(), "{report}");
            assert_eq!(summary.injected_total, 0);
            let listed: BTreeSet<String> = match database {
                DatabaseKind::Any => stack::partitions::<Any>("engine-2"),
                DatabaseKind::Current => stack::partitions::<Current>("engine-2"),
                DatabaseKind::ImmutableStandard => {
                    stack::partitions::<ImmutableStandard>("engine-2")
                }
                DatabaseKind::ImmutableCompact => stack::partitions::<ImmutableCompact>("engine-2"),
                DatabaseKind::KeylessStandard => stack::partitions::<KeylessStandard>("engine-2"),
                DatabaseKind::KeylessCompact => stack::partitions::<KeylessCompact>("engine-2"),
            }
            .into_iter()
            .map(|partition| partition.name)
            .collect();
            // Every engine opens its voter journal, so an empty record is a
            // broken recording, not a pass.
            assert!(
                summary.partitions.iter().any(|p| p == "engine-2-simplex"),
                "{database:?}: {:?}",
                summary.partitions
            );
            for partition in &summary.partitions {
                assert!(listed.contains(partition), "{database:?}: {partition}");
            }
            for partition in &listed {
                assert!(
                    partition.starts_with("engine-2-"),
                    "{database:?}: {partition}"
                );
            }
        }
    }

    /// A planted control of the stop check: the I/O error plan's failure is
    /// swallowed, so the victim runs on, and the run fails only on it.
    #[test]
    fn a_swallowed_live_failure_fails_the_run() {
        planted_failure(
            input(DatabaseKind::Any, 3, 1, 2, 5),
            storage(4, 7, 0),
            seams::Plant::SwallowLiveFailure,
            storage_io::LIVE_FAILURE_SWALLOWED,
        );
    }

    /// A planted control of the restart stop check: the restart plan's
    /// failure is swallowed, so the restarted victim runs on.
    #[test]
    fn a_swallowed_restart_failure_fails_the_run() {
        planted_failure(
            input(DatabaseKind::Any, 3, 1, 2, 5),
            storage(7, 0, 0),
            seams::Plant::SwallowRestartFailure,
            storage_io::RESTART_FAILURE_SWALLOWED,
        );
    }

    /// A planted control of the stray-panic check: a task outside the victim
    /// panics at the first event boundary.
    #[test]
    fn a_stray_panic_fails_the_run() {
        planted_failure(
            input(DatabaseKind::Any, 3, 1, 2, 5),
            storage(6, 0, 0),
            seams::Plant::StrayPanic,
            storage_io::STRAY_PANIC,
        );
    }

    /// A planted control of the stray-panic check after a delivered failure:
    /// a task of the victim panics on an unrelated assertion at the first
    /// event boundary after the I/O error plan's failure reached it, which
    /// excuses only a panic that carries its error.
    #[test]
    fn an_unrelated_victim_panic_after_a_live_failure_fails_the_run() {
        let message = planted_failure(
            input(DatabaseKind::Any, 3, 1, 2, 5),
            storage(4, 7, 0),
            seams::Plant::UnrelatedVictimPanic,
            storage_io::STRAY_PANIC,
        );
        assert!(message.contains(seams::UNRELATED_ASSERTION), "{message}");
    }

    /// Runs `plant`, a failed sync drawn before GST that reaches the victim
    /// later and stops it at once, and asserts the run passed with the victim
    /// left out of I16 from GST, stopped on the failure and down, and the
    /// failure reaching it more than [`storage_io::STOP_WINDOW`] after its
    /// draw.
    fn assert_late_delivery_stops_the_victim(plant: seams::Plant) {
        let _planted = seams::plant(plant);
        let (report, summary) = planned(checked_input(), storage(4, 7, 0));
        assert!(report.measured(), "{report}");
        assert!(
            matches!(report.liveness, LivenessOutcome::Checked { watched: 3, .. }),
            "{report}"
        );
        assert_eq!(summary.injected_total, 1, "{summary:?}");
        assert!(summary.pending && summary.spent, "{summary:?}");
        assert_eq!(summary.down, Some(2), "{summary:?}");
        let held = seams::take_held().expect("the planted sync was polled");
        assert!(held > storage_io::STOP_WINDOW, "{held:?}");
    }

    /// The stop window opens when the failure reaches the victim's code. A
    /// sync failed [`seams::PAST_WINDOW`] before GST reaches the database
    /// resolver only after GST, which panics on it at once: the victim is
    /// left out of I16 from GST, the window is judged at the end of the run,
    /// and the victim stays down. Counted from the draw, the window closes
    /// at GST with the victim running.
    #[test]
    fn a_failure_that_reaches_the_victim_after_gst_stops_it_in_time() {
        assert_late_delivery_stops_the_victim(seams::Plant::DeliverAfterGst);
    }

    /// A failure undelivered at GST that reaches a task the database
    /// resolver spawns after GST, which panics on it while the engine's root
    /// task runs on, stops the victim: the driver crashes it at the end of
    /// the run, and it stays down.
    #[test]
    fn a_task_panic_on_a_failure_that_reaches_the_victim_after_gst_stops_it() {
        assert_late_delivery_stops_the_victim(seams::Plant::ChildPanicsAfterGst);
    }

    /// A failure undelivered at GST that reaches the database resolver
    /// right before the driver judges the storage faults at the end of the
    /// run, which panics on it
    /// at once, is judged at the end of the run like one delivered after
    /// GST.
    #[test]
    fn a_failure_that_reaches_the_victim_at_the_end_stops_it_in_time() {
        assert_late_delivery_stops_the_victim(seams::Plant::DeliverAtEnd);
    }

    /// A planted control of the end-of-run judgment: the failure reaches the
    /// database resolver right before the driver judges the storage faults
    /// at the end of the run,
    /// and the resolver serves on.
    #[test]
    fn a_victim_that_runs_on_after_a_failure_reached_it_at_the_end_fails_the_run() {
        planted_failure(
            checked_input(),
            storage(4, 7, 0),
            seams::Plant::RunOnAtEnd,
            storage_io::LIVE_FAILURE_SWALLOWED,
        );
    }

    /// A planted control of the stop check after GST: the failure reaches the
    /// database resolver after GST, and the resolver serves on.
    #[test]
    fn a_victim_that_runs_on_after_a_failure_reached_it_after_gst_fails_the_run() {
        planted_failure(
            checked_input(),
            storage(4, 7, 0),
            seams::Plant::RunOnAfterGst,
            storage_io::LIVE_FAILURE_SWALLOWED,
        );
    }

    /// A failure drawn before GST that no code received when the driver
    /// judges the storage faults at the end of the run owes no stop: the run
    /// passes with the victim left out of I16 from GST and the plan not
    /// spent. The driver crashes the victim then, so the database resolver,
    /// which would poll the handle right after and panic on it, never does.
    #[test]
    fn a_failure_that_never_reaches_the_victim_owes_no_stop() {
        let _planted = seams::plant(seams::Plant::NeverDeliver);
        let (report, summary) = planned(checked_input(), storage(4, 7, 0));
        assert!(report.measured(), "{report}");
        assert!(
            matches!(report.liveness, LivenessOutcome::Checked { watched: 3, .. }),
            "{report}"
        );
        assert_eq!(summary.injected_total, 1, "{summary:?}");
        assert!(summary.pending && !summary.spent, "{summary:?}");
        assert_eq!(summary.down, Some(2), "{summary:?}");
        assert_eq!(seams::take_held(), None, "the failed sync was polled");
    }

    /// A panic the hook did not let unwind after the driver's storage
    /// judgment at the end of the run fails the run: the driver judges the
    /// engines once more after its last await.
    #[test]
    fn a_stray_panic_after_the_final_storage_judgment_fails_the_run() {
        planted_failure(
            checked_input(),
            storage(4, 7, 0),
            seams::Plant::StrayAfterEnd,
            storage_io::STRAY_PANIC,
        );
    }

    /// I17 covers the events of the driver's storage judgment at the end of
    /// the run: a task of the victim emits a forbidden processor event while
    /// the driver waits for the victim to stop on a failure that reached it
    /// right before, and then stops it in time.
    #[test]
    fn a_forbidden_event_in_the_final_stop_window_fails_i17() {
        planted_failure(
            checked_input(),
            storage(4, 7, 0),
            seams::Plant::ForbiddenEventAtEnd,
            "I17 violated",
        );
    }

    /// I20 covers the blocks of the driver's storage judgment at the end of
    /// the run: one correct identity blocks another while the driver waits
    /// for the victim to stop on a failure that reached it right before.
    #[test]
    fn a_block_in_the_final_stop_window_fails_i20() {
        planted_failure(
            checked_input(),
            storage(4, 7, 0),
            seams::Plant::BlockAtEnd,
            "I20 violated",
        );
    }

    /// The first panic the hook accepts from a task of the victim is its
    /// engine's stop: a task the database resolver spawns panics on the
    /// failure while the engine's root task runs on, and the driver crashes
    /// and restarts the victim at GST. Waiting for the root task to end, the
    /// window closes with the victim running.
    #[test]
    fn a_task_panic_on_a_failure_stops_the_victim() {
        let _planted = seams::plant(seams::Plant::ChildPanics);
        let (report, summary) = planned(checked_input(), storage(4, 7, 0));
        assert!(report.measured(), "{report}");
        assert!(
            matches!(report.liveness, LivenessOutcome::Checked { watched: 4, .. }),
            "{report}"
        );
        assert_eq!(summary.injected_total, 1, "{summary:?}");
        assert!(!summary.pending && summary.spent, "{summary:?}");
        assert_eq!(summary.down, None, "{summary:?}");
    }

    /// A planted control of the window's start: a task the database resolver
    /// spawns panics on the failure 2 s after it received it, before the
    /// engines are judged at GST, which is past the window.
    #[test]
    fn a_task_panic_past_the_window_fails_the_run() {
        planted_failure(
            checked_input(),
            storage(4, 7, 0),
            seams::Plant::ChildPanicsLate,
            storage_io::LIVE_FAILURE_SWALLOWED,
        );
    }

    /// A planted control of the stray-panic check during the stop window: a
    /// task the database resolver spawns receives the failure and then
    /// panics on an unrelated assertion inside the window, and the victim
    /// runs on; the stray panic fails the run, not the missing stop.
    #[test]
    fn an_unrelated_task_panic_in_the_stop_window_fails_the_run() {
        planted_failure(
            checked_input(),
            storage(4, 7, 0),
            seams::Plant::ChildPanicsUnrelated,
            storage_io::STRAY_PANIC,
        );
    }

    /// A planted control of the task-panic stop: a task the database resolver
    /// spawns receives the failure and returns, and the victim runs on.
    #[test]
    fn a_victim_that_runs_on_after_a_task_received_a_failure_fails_the_run() {
        planted_failure(
            checked_input(),
            storage(4, 7, 0),
            seams::Plant::ChildRunsOn,
            storage_io::LIVE_FAILURE_SWALLOWED,
        );
    }

    /// A planted control of the stray-panic check on a flipped blob: a flip
    /// confined to a planted blob of three pages restarts the victim on
    /// corrupted storage, so the control needs no live blob of two pages, and
    /// a task of the victim panics on an unrelated assertion at the next
    /// event boundary, which the flip excuses only with a corruption error.
    #[test]
    fn an_unrelated_victim_panic_on_a_flipped_blob_fails_the_run() {
        let _planted = seams::plant_flip_blob();
        let message = planted_failure(
            input(DatabaseKind::Any, 3, 1, 2, 5),
            storage(6, 0, 0),
            seams::Plant::UnrelatedVictimPanic,
            storage_io::STRAY_PANIC,
        );
        assert!(message.contains(seams::UNRELATED_ASSERTION), "{message}");
    }

    /// A flip plan at the first restart whose flip the seam draws from the
    /// victim's voter journal, one section of which it makes longer than a
    /// page: the replay after the flip passes the judge, and the run passes
    /// and repeats.
    #[test]
    fn a_flip_in_the_voter_journal_passes_and_repeats() {
        let _journal = seams::flip_journal();
        let run = || planned(input(DatabaseKind::Any, 3, 1, 2, 5), storage(6, 0, 0));
        assert_eq!(run(), run());
    }

    /// The control of the judged flip on the same run: when the read before
    /// the flip holds a record of a section the flip did not change, which the
    /// replay after it lacks, the run fails.
    #[test]
    fn a_lost_record_of_an_unflipped_journal_section_fails_the_run() {
        let _journal = seams::flip_journal();
        planted_failure(
            input(DatabaseKind::Any, 3, 1, 2, 5),
            storage(6, 0, 0),
            seams::Plant::FlipLosesUnflippedRecord,
            storage_io::FLIP_DIVERGED,
        );
    }

    /// A flip plan at the last of three restarts of a multi-height unpruned
    /// run, on the `any` and `current` backends: each run measures what it
    /// checks.
    #[test]
    fn a_flip_plan_on_a_multi_height_run_smoke() {
        for database in [DatabaseKind::Any, DatabaseKind::Current] {
            let unpruned = StatefulDbRestartsFuzzInput {
                prune: None,
                ..input(database, 6, 1, 3, 7)
            };
            let (report, summary) = planned(unpruned, storage(6, 0, 2));
            println!("{report} {summary:?}");
            assert!(report.measured(), "{report}");
        }
    }

    /// The partition of the operation log of the victim's database.
    fn operation_log(database: DatabaseKind) -> String {
        fn of<B: Backend>() -> String {
            operation_log_partition::<B>("engine-2")
        }
        match database {
            DatabaseKind::Any => of::<Any>(),
            DatabaseKind::Current => of::<Current>(),
            DatabaseKind::ImmutableStandard => of::<ImmutableStandard>(),
            DatabaseKind::ImmutableCompact => of::<ImmutableCompact>(),
            DatabaseKind::KeylessStandard => of::<KeylessStandard>(),
            DatabaseKind::KeylessCompact => of::<KeylessCompact>(),
        }
    }

    /// A flip confined to multi-page blobs of the victim's operation log, at
    /// the last of three restarts of an unpruned run, on every backend: it
    /// lands in a non-final page of [`QMDB_PAGE_SIZE`] of a closed blob of the
    /// log, the victim restarts on it, and the run passes every check: the
    /// victim stops on the flipped page and stays down, or runs on with
    /// records the checks of every node accept, and the other three nodes are
    /// held to I16.
    #[test]
    fn a_flip_in_the_operation_log_restarts_the_victim_on_every_backend() {
        let physical = storage_io::physical_page_size(QMDB_PAGE_SIZE);
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            let log = operation_log(database);
            let _confined = seams::confine(log.clone());
            let _multi_page = seams::confine_kind(storage_io::FLIP_MULTI_PAGE);
            let unpruned = StatefulDbRestartsFuzzInput {
                prune: None,
                ..input(database, 6, 1, 3, index as u8)
            };
            let (report, summary) = planned(unpruned, storage(6, 0, 2));
            println!("{report} {summary:?}");
            let flip = summary
                .flipped
                .expect("the operation log has a blob of two pages");
            assert_eq!(flip.partition, log, "{database:?}");
            assert_eq!(
                flip.kind,
                CandidateKind::MultiPage { physical },
                "{database:?}: {flip:?}"
            );
            assert_eq!(flip.len % physical, 0, "{database:?}: {flip:?}");
            assert!(
                flip.offset < (flip.len - 1) / physical * physical,
                "{database:?}: {flip:?}"
            );
            assert_eq!(summary.metadata_flip_starts, 0, "{database:?}");
            assert!(report.measured(), "{report}");
            assert!(
                matches!(report.liveness, LivenessOutcome::Checked { watched: 3, .. }),
                "{report}"
            );
        }
    }

    /// Runs a flip plan at the last of three restarts of an unpruned run on
    /// every backend, with the flip confined to blobs of the kind labelled
    /// `label`: the flip lands in such a blob, only a metadata flip marks the
    /// victim's next start, the run passes every check, and the other three
    /// nodes are held to I16. Returns each run's flip.
    fn assert_confined_flips_pass(label: &'static str) -> Vec<storage_io::Flip> {
        let _kind = seams::confine_kind(label);
        let mut flips = Vec::new();
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            let unpruned = StatefulDbRestartsFuzzInput {
                prune: None,
                ..input(database, 6, 1, 3, index as u8)
            };
            let (report, summary) = planned(unpruned, storage(6, 0, 2));
            println!("{report} {summary:?}");
            let flip = summary
                .flipped
                .expect("the victim holds a blob of the kind");
            assert_eq!(flip.kind.label(), label, "{database:?}: {flip:?}");
            assert!(flip.offset < flip.len, "{database:?}: {flip:?}");
            assert_eq!(
                summary.metadata_flip_starts,
                usize::from(flip.kind == CandidateKind::Metadata),
                "{database:?}: {flip:?}"
            );
            assert!(report.measured(), "{report}");
            assert!(
                matches!(report.liveness, LivenessOutcome::Checked { watched: 3, .. }),
                "{report}"
            );
            flips.push(flip);
        }
        flips
    }

    /// A flip confined to copies of the victim's metadata stores, on every
    /// backend: the store's open falls back to its other copy, the victim
    /// restarts on it with that start marked for I13, and the run passes
    /// every check.
    #[test]
    fn a_flip_in_a_metadata_copy_restarts_the_victim_on_every_backend() {
        for flip in assert_confined_flips_pass(storage_io::FLIP_METADATA) {
            assert_eq!(flip.kind, CandidateKind::Metadata, "{flip:?}");
        }
    }

    /// A flip confined to the victim's blobs of one page or less, on every
    /// backend: it lands in the blob's only page, which recovery may truncate,
    /// and the run passes every check: a flip in the voter journal keeps the
    /// victim down after its judged replay, and any other restarts it.
    #[test]
    fn a_flip_in_a_single_page_blob_passes_on_every_backend() {
        for flip in assert_confined_flips_pass(storage_io::FLIP_SINGLE_PAGE) {
            assert_eq!(flip.kind, CandidateKind::SinglePage, "{flip:?}");
        }
    }

    /// Every mode of a plan over every backend: every run measures what it
    /// checks, and a replayed run does the same (I6).
    #[test_group("slow")]
    #[test]
    fn every_mode_over_every_backend_smoke_and_replays() {
        let modes = [storage(4, 7, 0), storage(7, 0, 1), storage(6, 0, 1)];
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            for (mode, plan) in modes.into_iter().enumerate() {
                let input = input(database, 4, 1, 2, (index * 3 + mode) as u8);
                let (report, summary) = planned(input.clone(), plan);
                println!("{report} {summary:?}");
                assert!(report.measured(), "{report}");
                if mode == index % modes.len() {
                    assert_eq!(planned(input, plan), (report, summary), "{database:?}");
                }
            }
        }
    }

    /// I/O error plans on reads, at three rates, over every backend that
    /// reads its state back: each run measures what it checks. A read the
    /// engine's execution or the read-back of I14 meets stops the victim
    /// like any other.
    #[test_group("slow")]
    #[test]
    fn an_io_error_plan_on_reads_smoke() {
        let backends = [
            DatabaseKind::Any,
            DatabaseKind::Current,
            DatabaseKind::ImmutableStandard,
            DatabaseKind::KeylessStandard,
        ];
        for (index, database) in backends.into_iter().enumerate() {
            for rate in [0, 3, 6] {
                let plan = StorageIoPlan::from_bytes([4 | 2 << 6, rate]);
                let input = input(database, 4, 1, 2, (index * 3) as u8 + rate);
                let (report, summary) = planned(input, plan);
                println!("{report} {summary:?}");
                assert!(report.measured(), "{report}");
            }
        }
    }

    /// I/O error plans on reads confined to the database's partitions, at
    /// three rates, over every backend that reads its state back: a read
    /// failure the engine's execution or the read-back of I14 meets stops the
    /// victim, and each run measures what it checks.
    #[test_group("slow")]
    #[test]
    fn an_io_error_plan_on_database_reads_smoke() {
        let _confined = seams::confine("-qmdb-");
        let backends = [
            DatabaseKind::Any,
            DatabaseKind::Current,
            DatabaseKind::ImmutableStandard,
            DatabaseKind::KeylessStandard,
        ];
        for (index, database) in backends.into_iter().enumerate() {
            for rate in [0, 3, 6] {
                let plan = StorageIoPlan::from_bytes([4 | 2 << 6, rate]);
                let input = input(database, 4, 1, 2, (index * 3) as u8 + rate);
                let (report, summary) = planned(input, plan);
                println!("{report} {summary:?}");
                assert!(report.measured(), "{report}");
            }
        }
    }

    /// Failures at a restart confined to the database's partitions, over
    /// every backend: the faulty incarnation records its start before its
    /// database fails, and the driver waits for the clean one that replaces
    /// it. Each run measures what it checks.
    #[test]
    fn a_failure_at_a_restart_in_the_database_smoke() {
        let _confined = seams::confine("-qmdb-");
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            let (report, summary) =
                planned(input(database, 3, 1, 2, index as u8), storage(7, 0, 0));
            println!("{report} {summary:?}");
            assert!(report.measured(), "{report}");
        }
    }

    /// A planted control of the engine's supervision: at the victim's faulty
    /// restart its database resolver's task meets the only storage failure
    /// and ends, as on a failed serve, so the victim's engine must end within
    /// the stop window too and the run passes. A run whose resolver read did
    /// not fail tested nothing and fails as blind.
    #[test]
    fn a_resolver_stopped_by_a_storage_failure_stops_its_engine() {
        let _planted = seams::fail_resolver();
        let (report, summary) = planned(input(DatabaseKind::Any, 3, 1, 2, 5), storage(7, 0, 0));
        assert!(report.measured(), "{report}");
        assert!(
            summary.injected_total > 0,
            "blind: the resolver's read never failed"
        );
    }

    /// An aggressive view retention, 2 views in Simplex and marshal, on
    /// pruned runs over `any` and `current` that restart one identity, which
    /// leaves a quorum that never crashes and so would check I16: the run
    /// checks safety only, every safety check passes, and a replay measures
    /// the same (I6).
    #[test]
    fn a_tight_view_retention_on_pruned_restarts_checks_safety_only() {
        use crate::stateful::{
            knobs::{EngineKnobs, GlueKnob, HeteroPlan, Pick},
            liveness::LivenessSkip,
        };
        use commonware_consensus::types::ViewDelta;
        let knobs = EngineKnobs::DEFAULT.with(GlueKnob::ViewRetention, Pick::Aggressive(1));
        assert_eq!(knobs.view_retention(), ViewDelta::new(2));
        let _knobs = knobs::force(ClusterSettings::new(knobs, HeteroPlan::DEFAULT));
        for database in [DatabaseKind::Any, DatabaseKind::Current] {
            let pruned = input(database, 4, 1, 1, 3);
            assert!(pruned.prune.is_some());
            let report = run_with_plan(pruned.clone(), StorageIoPlan::OFF);
            println!("{report}");
            assert_eq!(
                report.liveness,
                LivenessOutcome::Skipped(LivenessSkip::AggressiveKnobs),
                "{report}"
            );
            assert_eq!(report, run_with_plan(pruned, StorageIoPlan::OFF));
        }
    }

    /// Mixed per-node lookaheads and handoff decisions over stretched
    /// liveness-safe timers ([`ClusterSettings::MIXED`]) on an unpruned run
    /// with restarts: every safety check passes and a replay measures the
    /// same (I6). Its liveness outcome is printed, not asserted.
    #[test]
    fn mixed_node_settings_smoke_and_replay() {
        let _knobs = knobs::force(ClusterSettings::MIXED);
        let unpruned = StatefulDbRestartsFuzzInput {
            prune: None,
            ..input(DatabaseKind::Any, 3, 3, 2, 11)
        };
        let report = run_with_plan(unpruned.clone(), StorageIoPlan::OFF);
        println!("{report}");
        assert_eq!(report, run_with_plan(unpruned, StorageIoPlan::OFF));
    }

    /// A planted-fault control of I16 under stretched windows, on a
    /// liveness-safe run whose settings stretch its window to 200 percent
    /// ([`ClusterSettings::SLOW`]): the run measures and checks I16 over all
    /// four nodes, and with a node isolated at GST it fails with
    /// `I16 violated:`, not at the runtime deadline, whose panic names no
    /// invariant.
    #[test]
    fn a_stall_under_stretched_windows_fails_i16_before_the_runtime_deadline() {
        use crate::stateful::backend::plant::{self, Reported};
        assert_eq!(ClusterSettings::SLOW.window_scale().pct(), 200);
        let _knobs = knobs::force(ClusterSettings::SLOW);
        let unpruned = StatefulDbRestartsFuzzInput {
            prune: None,
            ..input(DatabaseKind::Any, 2, 1, 1, 0)
        };
        let healthy = run_with_plan(unpruned.clone(), StorageIoPlan::OFF);
        assert!(healthy.measured(), "{healthy}");
        assert!(
            matches!(
                healthy.liveness,
                LivenessOutcome::Checked { watched: 4, .. }
            ),
            "{healthy}"
        );
        let _planted = plant::report(Reported::StallAfterGst(0));
        let message = runner::failure(|| run_with_plan(unpruned, StorageIoPlan::OFF));
        assert!(message.starts_with("I16 violated:"), "{message}");
    }

    /// The decoder records what a run records, oracle labels aside, under a
    /// plan of each storage mode: off, I/O errors, a bit flip and I/O errors
    /// on restart.
    #[test]
    fn the_decoder_records_what_a_run_records_under_each_storage_plan() {
        let plans = [
            StorageIoPlan::OFF,
            storage(4, 6, 1),
            storage(6, 0, 1),
            storage(7, 0, 1),
        ];
        for plan in plans {
            let planned = input(DatabaseKind::Current, 3, 2, 2, 7);
            let decoded = reach::plan_labels(|| record_planned_with_plan(planned.clone(), plan));
            let executed = reach::plan_labels(|| {
                run_with_plan(planned, plan);
            });
            assert_eq!(
                decoded.contains_key(reach::labels::fault::STORAGE_IO_ACTIVE),
                plan != StorageIoPlan::OFF,
                "{plan}"
            );
            assert_eq!(decoded, executed, "{plan}");
        }
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(DatabaseKind::KeylessCompact, 1, 1, 1, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("database: KeylessCompact"));
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }
}
