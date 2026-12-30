//! Reach labels of the stateful drivers: what a run decides before its
//! runtime starts, and the oracles the run reached.
//!
//! Each driver records its labels on this thread. The reach audit lists 13
//! targets, every stateful target but the committee target. The cluster
//! driver of an audited target records the plan of a run ([`Plan::record`])
//! once its controls, its restart schedule, its storage fault plan and its
//! heal mode are drawn, and the oracles ([`record_oracles`]) once its
//! end-of-run checks pass. The committee driver (`cluster_n7`), which has no
//! audit entry, records only the oracles here. The database-sync and probe
//! drivers, which have no liveness verdict, record their driver (and the
//! database-sync driver its set) before the run, and the safety label once
//! their checks pass ([`record_measured`]). The reach audit
//! (`crate::reach_audit`) reads them through decoders that draw the same plan
//! from the same helpers without starting the runtime.
//!
//! A label that the consensus fuzz packages also record keeps their string,
//! so one audit reads both. This module depends on no consensus fuzz package
//! (R16).

use super::{
    backend::Backend,
    input::DatabaseKind,
    liveness::{self, HealMode, LivenessOutcome},
    stack::PipelineConfig,
    storage_io::{StorageIoMode, StorageIoPlan},
};
use commonware_consensus::{Handoff, types::TermLength};
use std::{cell::RefCell, collections::BTreeMap};

/// The label strings.
pub(crate) mod labels {
    /// The oracles a run reached, with the strings of the consensus fuzz
    /// packages.
    pub(crate) mod oracle {
        /// The end-of-run safety checks ran and passed.
        pub(crate) const SAFETY_MEASURED: &str = "oracle_safety_measured";
        /// The post-GST progress check (I16) ran and passed.
        pub(crate) const LIVENESS_CHECKED: &str = "oracle_liveness_checked";
        /// The run checked safety only: it reports why it skipped I16.
        pub(crate) const LIVENESS_SAFETY_ONLY: &str = "oracle_liveness_safety_only";
    }

    /// The pipeline of a run, with the strings of the consensus fuzz
    /// packages.
    pub(crate) mod mode {
        /// The honest applications wait for each handoff.
        pub(crate) const HANDOFF_WAIT: &str = "mode_handoff_wait";
        /// The honest applications stage a block for each handoff.
        pub(crate) const HANDOFF_STAGE: &str = "mode_handoff_stage";
        /// The honest applications vote early for each handoff.
        pub(crate) const HANDOFF_VOTE: &str = "mode_handoff_vote";
        /// A single-view leader term.
        pub(crate) const TERM_1: &str = "mode_term_1";
        /// A leader term of more than one view.
        pub(crate) const TERM_MULTI: &str = "mode_term_multi";
    }

    /// The network and storage faults of a run, with the strings of the
    /// consensus fuzz packages.
    pub(crate) mod fault {
        /// A clog plan with at least one clog is armed.
        pub(crate) const CLOG_ACTIVE: &str = "fault_clog_active";
        /// A slow plan that slows a link is armed.
        pub(crate) const SLOW_ACTIVE: &str = "fault_slow_active";
        /// A storage fault plan is in force on a victim.
        pub(crate) const STORAGE_IO_ACTIVE: &str = "fault_storage_io_active";
        /// The storage fault plan flips a bit in a closed blob.
        pub(crate) const STORAGE_IO_BITFLIP: &str = "fault_storage_io_bitflip";
    }

    /// The labels of the Glue stateful drivers alone.
    pub(crate) mod glue {
        /// The `any` database backend.
        pub(crate) const BACKEND_ANY: &str = "glue_backend_any";
        /// The `current` database backend.
        pub(crate) const BACKEND_CURRENT: &str = "glue_backend_current";
        /// The journaled immutable database backend.
        pub(crate) const BACKEND_IMMUTABLE_STANDARD: &str = "glue_backend_immutable_standard";
        /// The compact immutable database backend.
        pub(crate) const BACKEND_IMMUTABLE_COMPACT: &str = "glue_backend_immutable_compact";
        /// The journaled keyless database backend.
        pub(crate) const BACKEND_KEYLESS_STANDARD: &str = "glue_backend_keyless_standard";
        /// The compact keyless database backend.
        pub(crate) const BACKEND_KEYLESS_COMPACT: &str = "glue_backend_keyless_compact";
        /// No periodic pruning.
        pub(crate) const PRUNE_OFF: &str = "glue_prune_off";
        /// Periodic pruning.
        pub(crate) const PRUNE_ON: &str = "glue_prune_on";
        /// Periodic pruning that makes the run safety-only
        /// ([`super::super::Prune::SafetyOnly`]).
        pub(crate) const PRUNE_SAFETY_ONLY: &str = "glue_prune_safety_only";
        /// No node restarts.
        pub(crate) const RESTARTS_NONE: &str = "glue_restarts_none";
        /// At least one node restarts.
        pub(crate) const RESTARTS_ACTIVE: &str = "glue_restarts_active";
        /// The run crashes the whole runtime (the whole-cluster torn-crash
        /// driver); each crash draws at runtime whether it tears the
        /// unsynced writes.
        pub(crate) const TORN_CRASH_ACTIVE: &str = "glue_torn_crash_active";
        /// The heal mode of the run checks progress ([`HealMode::Progress`]).
        ///
        /// [`HealMode::Progress`]: crate::stateful::liveness::HealMode::Progress
        pub(crate) const HEAL_PROGRESS: &str = "glue_heal_progress";
        /// The heal mode of the run checks safety only
        /// ([`HealMode::SafetyOnly`]).
        ///
        /// [`HealMode::SafetyOnly`]: crate::stateful::liveness::HealMode::SafetyOnly
        pub(crate) const HEAL_SAFETY_ONLY: &str = "glue_heal_safety_only";
        /// The restart driver, over one backend or the one the input selects.
        pub(crate) const DRIVER_RESTARTS: &str = "glue_driver_restarts";
        /// The whole-cluster torn-crash driver.
        pub(crate) const DRIVER_TORN_CRASH: &str = "glue_driver_torn_crash";
        /// The late-joiner driver.
        pub(crate) const DRIVER_STATE_SYNC: &str = "glue_driver_state_sync";
        /// The multi-epoch driver.
        pub(crate) const DRIVER_MULTI_EPOCH: &str = "glue_driver_multi_epoch";
        /// The Twins driver.
        pub(crate) const DRIVER_TWINS: &str = "glue_driver_twins";
        /// The rollback driver.
        pub(crate) const DRIVER_ROLLBACK: &str = "glue_driver_rollback";
        /// The database-sync driver.
        pub(crate) const DRIVER_DB_SYNC: &str = "glue_driver_db_sync";
        /// The marshal probe driver.
        pub(crate) const DRIVER_PROBE: &str = "glue_driver_probe";
        /// A database-sync run over an `any` database beside a compact
        /// immutable one.
        pub(crate) const SET_PAIR: &str = "glue_set_pair";
        /// A database-sync run over a `current` database beside a journaled
        /// and a compact keyless one.
        pub(crate) const SET_TRIPLE: &str = "glue_set_triple";
    }
}

use labels::{fault, glue, mode, oracle};

thread_local! {
    static COUNTS: RefCell<BTreeMap<&'static str, u64>> = const { RefCell::new(BTreeMap::new()) };
}

/// Counts one run that reached `label` on this thread.
pub(crate) fn record(label: &'static str) {
    COUNTS.with_borrow_mut(|counts| {
        let count = counts.entry(label).or_insert(0);
        *count = count.saturating_add(1);
    });
}

/// Clears the counts of this thread.
pub(crate) fn reset() {
    COUNTS.with_borrow_mut(BTreeMap::clear);
}

/// The counts of this thread.
pub(crate) fn snapshot() -> BTreeMap<&'static str, u64> {
    COUNTS.with_borrow(Clone::clone)
}

/// The label of the database backend `B`.
pub(super) fn backend<B: Backend>() -> &'static str {
    match B::NAME {
        "any" => glue::BACKEND_ANY,
        "current" => glue::BACKEND_CURRENT,
        "immutable-standard" => glue::BACKEND_IMMUTABLE_STANDARD,
        "immutable-compact" => glue::BACKEND_IMMUTABLE_COMPACT,
        "keyless-standard" => glue::BACKEND_KEYLESS_STANDARD,
        "keyless-compact" => glue::BACKEND_KEYLESS_COMPACT,
        name => unreachable!("backend {name} has no label"),
    }
}

/// The label of the backend a database target dispatches `kind` to: the
/// label [`backend`] gives that backend.
pub(super) const fn database(kind: DatabaseKind) -> &'static str {
    match kind {
        DatabaseKind::Any => glue::BACKEND_ANY,
        DatabaseKind::Current => glue::BACKEND_CURRENT,
        DatabaseKind::ImmutableStandard => glue::BACKEND_IMMUTABLE_STANDARD,
        DatabaseKind::ImmutableCompact => glue::BACKEND_IMMUTABLE_COMPACT,
        DatabaseKind::KeylessStandard => glue::BACKEND_KEYLESS_STANDARD,
        DatabaseKind::KeylessCompact => glue::BACKEND_KEYLESS_COMPACT,
    }
}

/// The pruning of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Prune {
    /// No periodic pruning.
    Off,
    /// Periodic pruning under which the run keeps its progress check.
    On,
    /// Periodic pruning that alone makes the run safety-only.
    SafetyOnly,
}

impl Prune {
    /// The pruning of a run that prunes when `enabled`, arms a clog or a slow
    /// link when `net_any`, and has `vulnerable` identities that can fall
    /// behind its prune floor: [`Self::SafetyOnly`] exactly when
    /// [`liveness::classify_prune_mode`] makes the run safety-only without
    /// faults that persist past GST.
    pub(super) const fn of(enabled: bool, net_any: bool, vulnerable: usize) -> Self {
        if !enabled {
            Self::Off
        } else if matches!(
            liveness::classify_prune_mode(false, net_any, true, vulnerable),
            HealMode::Progress
        ) {
            Self::On
        } else {
            Self::SafetyOnly
        }
    }
}

/// What a cluster run decides before its runtime starts.
pub(super) struct Plan {
    /// The driver's label ([`glue`]).
    pub(super) driver: &'static str,
    /// The backend's label ([`backend`], [`database`]).
    pub(super) backend: &'static str,
    /// The pipeline of the correct nodes.
    pub(super) pipeline: PipelineConfig,
    /// The leader term.
    pub(super) term_length: TermLength,
    /// The pruning.
    pub(super) prune: Prune,
    /// The node restarts of the run, a crash of the whole runtime and a late
    /// joiner's crash included.
    pub(super) restarts: usize,
    /// Whether the run crashes the whole runtime (the whole-cluster torn-crash
    /// driver); each crash draws at runtime whether it tears the unsynced
    /// writes.
    pub(super) torn: bool,
    /// The storage fault plan in force.
    pub(super) storage: StorageIoPlan,
    /// The heal mode.
    pub(super) mode: HealMode,
}

impl Plan {
    /// Records the labels of the plan.
    pub(super) fn record(&self) {
        record(self.driver);
        record(self.backend);
        record(match self.pipeline.handoff {
            Handoff::Wait => mode::HANDOFF_WAIT,
            Handoff::Stage(()) => mode::HANDOFF_STAGE,
            Handoff::Vote(()) => mode::HANDOFF_VOTE,
        });
        record(if self.term_length.get() == 1 {
            mode::TERM_1
        } else {
            mode::TERM_MULTI
        });
        match self.prune {
            Prune::Off => record(glue::PRUNE_OFF),
            Prune::On => record(glue::PRUNE_ON),
            Prune::SafetyOnly => {
                record(glue::PRUNE_ON);
                record(glue::PRUNE_SAFETY_ONLY);
            }
        }
        record(if self.restarts == 0 {
            glue::RESTARTS_NONE
        } else {
            glue::RESTARTS_ACTIVE
        });
        if self.torn {
            record(glue::TORN_CRASH_ACTIVE);
        }
        if !self.storage.is_mild() {
            record(fault::STORAGE_IO_ACTIVE);
            if self.storage.mode == StorageIoMode::Bitflip {
                record(fault::STORAGE_IO_BITFLIP);
            }
        }
        record(match self.mode {
            HealMode::Progress => glue::HEAL_PROGRESS,
            HealMode::SafetyOnly(_) => glue::HEAL_SAFETY_ONLY,
        });
    }
}

/// Records the oracles of a run whose end-of-run safety checks passed and
/// whose post-GST verdict is `liveness`: the safety label when the checks
/// compared something (`measured`, [`Counts::measured`]), and the verdict's
/// class, as a checked verdict passed I16 and a skipped one checked safety
/// only. A run that measured nothing executed its cells and witnesses none.
///
/// [`Counts::measured`]: super::invariants::Counts::measured
pub(super) fn record_oracles(measured: bool, liveness: &LivenessOutcome) {
    record_measured(measured);
    record(match liveness {
        LivenessOutcome::Checked { .. } => oracle::LIVENESS_CHECKED,
        LivenessOutcome::Skipped(_) => oracle::LIVENESS_SAFETY_ONLY,
    });
}

/// Records the safety label of a run whose end-of-run checks passed, when
/// they compared something (`measured`). A run of a driver without a
/// liveness verdict records no other oracle label.
pub(super) fn record_measured(measured: bool) {
    if measured {
        record(oracle::SAFETY_MEASURED);
    }
}

/// The labels `f` records on a cleared recorder, but the oracle labels, which
/// only a run records: what the run of a decoder or an entry decides before
/// its runtime starts.
#[cfg(test)]
pub(crate) fn plan_labels(f: impl FnOnce()) -> BTreeMap<&'static str, u64> {
    reset();
    f();
    let oracles = [
        oracle::SAFETY_MEASURED,
        oracle::LIVENESS_CHECKED,
        oracle::LIVENESS_SAFETY_ONLY,
    ];
    let labels = snapshot()
        .into_iter()
        .filter(|(label, _)| !oracles.contains(label))
        .collect();
    reset();
    labels
}

/// The decoders of the reach audit: each records what its target's entry
/// decides for a decoded input before the runtime starts, through the
/// driver's own helpers. Nothing starts.
#[cfg(feature = "stateful-all")]
pub(crate) mod decode {
    use super::super::{
        StatefulDbRestartsClogFuzzInput, StatefulDbRestartsFuzzInput, StatefulDbSyncFuzzInput,
        StatefulMultiEpochClogFuzzInput, StatefulProbeFuzzInput, StatefulRestartsFuzzInput,
        StatefulRollbackDbFuzzInput, StatefulStateSyncFuzzInput, StatefulTwinsDbFuzzInput,
        StatefulTwinsFuzzInput, backend::Any, cluster_torn_crash, db_restarts, db_sync,
        multi_epoch, net_faults, probe, restarts, rollback, state_sync, storage_io::StorageIoPlan,
        twins,
    };

    /// The restart target: the `any` backend, with no storage fault plan.
    pub(crate) fn restarts(input: StatefulRestartsFuzzInput) {
        restarts::record_planned(super::backend::<Any>(), &input, StorageIoPlan::OFF);
    }

    /// The database-adapter restart target.
    pub(crate) fn restarts_db(input: StatefulDbRestartsFuzzInput) {
        db_restarts::record_planned(input);
    }

    /// The clogged database-adapter restart target.
    pub(crate) fn restarts_db_clog(input: StatefulDbRestartsClogFuzzInput) {
        net_faults::record_planned(input);
    }

    /// The whole-cluster torn-crash target.
    pub(crate) fn torn_crash_db(input: StatefulDbRestartsFuzzInput) {
        cluster_torn_crash::record_planned(&input);
    }

    /// The rollback target.
    pub(crate) fn rollback_db(input: StatefulRollbackDbFuzzInput) {
        rollback::record_planned(&input);
    }

    /// The late-joiner target.
    pub(crate) fn state_sync(input: StatefulStateSyncFuzzInput) {
        state_sync::record_planned(&input);
    }

    /// The multi-epoch target.
    pub(crate) fn multi_epoch(input: StatefulMultiEpochClogFuzzInput) {
        multi_epoch::record_planned(input);
    }

    /// A Twins target over the `any` backend, under either marshal.
    pub(crate) fn twins(input: StatefulTwinsFuzzInput) {
        twins::record_planned(super::backend::<Any>(), &input);
    }

    /// A Twins target over the backend the input selects, under either
    /// marshal.
    pub(crate) fn twins_db(input: StatefulTwinsDbFuzzInput) {
        twins::record_planned(super::database(input.database), &input.twins);
    }

    /// The database-sync target.
    pub(crate) fn db_sync(input: StatefulDbSyncFuzzInput) {
        db_sync::record_planned(&input);
    }

    /// The marshal probe target.
    pub(crate) fn probe(input: StatefulProbeFuzzInput) {
        probe::record_planned(&input);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{liveness::LivenessSkip, storage_io::Ops};
    use commonware_consensus::types::ViewDelta;
    use commonware_utils::NZU32;
    use std::time::Duration;

    /// Each database kind's label is the label of the backend its target
    /// dispatches it to, and the six are distinct.
    #[cfg(any(
        feature = "stateful-cert-mock-restarts-db",
        feature = "stateful-cert-mock-rollback-db",
        feature = "stateful-db-sync"
    ))]
    #[test]
    fn every_database_kind_takes_its_backend_label() {
        use crate::stateful::backend::{
            Any, Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard,
        };
        let labels = [
            (DatabaseKind::Any, backend::<Any>()),
            (DatabaseKind::Current, backend::<Current>()),
            (
                DatabaseKind::ImmutableStandard,
                backend::<ImmutableStandard>(),
            ),
            (
                DatabaseKind::ImmutableCompact,
                backend::<ImmutableCompact>(),
            ),
            (DatabaseKind::KeylessStandard, backend::<KeylessStandard>()),
            (DatabaseKind::KeylessCompact, backend::<KeylessCompact>()),
        ];
        assert_eq!(labels.len(), DatabaseKind::ALL.len());
        for (kind, label) in labels {
            assert_eq!(database(kind), label, "{kind:?}");
        }
        let distinct: std::collections::BTreeSet<_> =
            DatabaseKind::ALL.into_iter().map(database).collect();
        assert_eq!(distinct.len(), DatabaseKind::ALL.len());
    }

    /// Pruning is safety-only exactly when the prune rule of
    /// `classify_prune_mode` alone makes the run safety-only: with a clog or
    /// slow link, or with more than one vulnerable identity.
    #[test]
    fn the_prune_class_follows_the_prune_rule() {
        for net_any in [false, true] {
            for vulnerable in 0..=4 {
                assert_eq!(Prune::of(false, net_any, vulnerable), Prune::Off);
                let expected = if net_any || vulnerable > 1 {
                    Prune::SafetyOnly
                } else {
                    Prune::On
                };
                assert_eq!(
                    Prune::of(true, net_any, vulnerable),
                    expected,
                    "net_any={net_any} vulnerable={vulnerable}"
                );
            }
        }
    }

    /// A plan records one value of each of its fields, and the oracles record
    /// the safety label of a measured run and the verdict's class; a driver
    /// without a verdict records the safety label alone.
    #[test]
    fn a_plan_records_one_label_per_field() {
        let plan = |prune, restarts, torn, storage, mode| Plan {
            driver: glue::DRIVER_RESTARTS,
            backend: glue::BACKEND_CURRENT,
            pipeline: PipelineConfig {
                handoff: Handoff::Stage(()),
                optimistic_views: ViewDelta::zero(),
                branch_key: false,
            },
            term_length: TermLength::new(NZU32!(2)),
            prune,
            restarts,
            torn,
            storage,
            mode,
        };
        let flip = StorageIoPlan {
            mode: StorageIoMode::Bitflip,
            ops: Ops::NONE,
            rate: 0,
            victim_select: 0,
            trigger_step: 0,
            bit: 1,
        };
        let recorded = |plan: Plan| {
            reset();
            plan.record();
            let counts = snapshot();
            reset();
            counts.into_keys().collect::<Vec<_>>()
        };
        let mut quiet = vec![
            glue::DRIVER_RESTARTS,
            glue::BACKEND_CURRENT,
            mode::HANDOFF_STAGE,
            mode::TERM_MULTI,
            glue::PRUNE_OFF,
            glue::RESTARTS_NONE,
            glue::HEAL_PROGRESS,
        ];
        quiet.sort_unstable();
        assert_eq!(
            recorded(plan(
                Prune::Off,
                0,
                false,
                StorageIoPlan::OFF,
                HealMode::Progress
            )),
            quiet
        );
        let mut faulted = vec![
            glue::DRIVER_RESTARTS,
            glue::BACKEND_CURRENT,
            mode::HANDOFF_STAGE,
            mode::TERM_MULTI,
            glue::PRUNE_ON,
            glue::PRUNE_SAFETY_ONLY,
            glue::RESTARTS_ACTIVE,
            glue::TORN_CRASH_ACTIVE,
            fault::STORAGE_IO_ACTIVE,
            fault::STORAGE_IO_BITFLIP,
            glue::HEAL_SAFETY_ONLY,
        ];
        faulted.sort_unstable();
        assert_eq!(
            recorded(plan(
                Prune::SafetyOnly,
                2,
                true,
                flip,
                HealMode::SafetyOnly(LivenessSkip::PruneEnabled)
            )),
            faulted
        );

        let checked = LivenessOutcome::Checked {
            watched: 4,
            target: 3,
            elapsed: Duration::ZERO,
            excluded: None,
        };
        let skipped = LivenessOutcome::Skipped(LivenessSkip::AggressiveKnobs);
        let oracles = |measured, liveness: &LivenessOutcome| {
            reset();
            record_oracles(measured, liveness);
            snapshot().into_keys().collect::<Vec<_>>()
        };
        assert_eq!(
            oracles(true, &checked),
            [oracle::LIVENESS_CHECKED, oracle::SAFETY_MEASURED]
        );
        assert_eq!(
            oracles(true, &skipped),
            [oracle::LIVENESS_SAFETY_ONLY, oracle::SAFETY_MEASURED]
        );
        assert_eq!(oracles(false, &checked), [oracle::LIVENESS_CHECKED]);
        assert_eq!(oracles(false, &skipped), [oracle::LIVENESS_SAFETY_ONLY]);
        let measured = |measured| {
            reset();
            record_measured(measured);
            snapshot().into_keys().collect::<Vec<_>>()
        };
        assert_eq!(measured(true), [oracle::SAFETY_MEASURED]);
        assert_eq!(measured(false), Vec::<&str>::new());
        reset();
    }
}
