//! The targets of the Glue `reach_audit` tool (`examples/glue_reach_audit.rs`,
//! [`commonware_consensus_fuzz_core::reach::audit`]): the required labels of
//! each stateful target, the decoder that records the labels its driver
//! records before the run, and the entry that runs it. It lists 13 targets,
//! every stateful target but the committee target
//! (`stateful_cert_mock_cluster_n7`), which has no entry here: its run records
//! only its oracles on the Glue recorder (`stateful::reach`).
//!
//! The stateful drivers count their labels on their own thread-local recorder
//! (`stateful::reach`), with no consensus fuzz package below them. Each
//! decoder and entry here clears it, runs, and adds what it counted to the
//! counts of [`commonware_consensus_fuzz_core::reach`], which the tool reads.
//!
//! A decoded input goes through what its entry does before its runtime
//! starts: the clogs and slow links of a clogged target armed as its entry
//! arms them, the storage fault plan of a database-adapter, late-joiner,
//! multi-epoch or Twins target, whose victim takes over a restart event, and
//! the restart schedule, the engine settings and the heal mode of its driver.
//! The driver's own recorder then records them. A run records its oracles
//! once its end-of-run checks pass. The database-sync and probe targets run
//! no consensus cluster: they record their driver (and the database-sync
//! target its set) and, with no liveness verdict, only the safety label.
//!
//! The database-adapter restart, clogged, torn-crash and rollback targets and
//! the restart target carry a joint profile ([`JOINTS`]): a run of one
//! witnesses the cells of the Glue mode space ([`GLUE_MODES`]) it took, with
//! its oracles.

use crate::{
    seed_gen::{
        DB_RESTARTS_CLOG_PREFIX, DB_RESTARTS_PREFIX, DB_SYNC_PREFIX, MULTI_EPOCH_PREFIX,
        PROBE_PREFIX, RESTARTS_PREFIX, ROLLBACK_PREFIX, STATE_SYNC_PREFIX, TWINS_DB_PREFIX,
        TWINS_PREFIX,
    },
    stateful::{
        self, fuzz_stateful_cert_mock_multi_epoch, fuzz_stateful_cert_mock_restarts,
        fuzz_stateful_cert_mock_restarts_db, fuzz_stateful_cert_mock_restarts_db_clog,
        fuzz_stateful_cert_mock_rollback_db, fuzz_stateful_cert_mock_state_sync,
        fuzz_stateful_cert_mock_torn_crash_db, fuzz_stateful_cert_mock_twins,
        fuzz_stateful_cert_mock_twins_coding, fuzz_stateful_cert_mock_twins_coding_db,
        fuzz_stateful_cert_mock_twins_db, fuzz_stateful_db_sync, fuzz_stateful_probe,
        reach::{
            decode,
            labels::{fault, glue, mode, oracle},
        },
    },
};
use commonware_consensus_fuzz_core::reach::{
    self, AxisValue, Exclusion, JointAxis, JointProfile, RequiredProfile,
    audit::{Joint, Target},
    decode_input,
};

/// Runs `f` on a cleared Glue recorder, then adds what it counted to the
/// counts of [`reach`], and clears it again.
pub(crate) fn bridged(f: impl FnOnce()) {
    stateful::reach::reset();
    f();
    for (label, count) in stateful::reach::snapshot() {
        for _ in 0..count {
            reach::record(label);
        }
    }
    stateful::reach::reset();
}

/// Decodes `data` as the target's entry does and, when it accepts the bytes,
/// runs `f` on the input on a bridged recorder ([`bridged`]).
fn audited<'a, T: arbitrary::Arbitrary<'a>>(data: &'a [u8], f: impl FnOnce(T)) {
    if let Some(input) = decode_input::<T>(data) {
        bridged(|| f(input));
    }
}

/// The labels every cluster driver records for each run: its pipeline and
/// its heal mode.
macro_rules! cluster_labels {
    ($($label:expr),* $(,)?) => {
        &[
            $($label,)*
            mode::HANDOFF_WAIT,
            mode::HANDOFF_STAGE,
            mode::HANDOFF_VOTE,
            mode::TERM_1,
            mode::TERM_MULTI,
            glue::HEAL_PROGRESS,
            glue::HEAL_SAFETY_ONLY,
        ]
    };
}

/// The six backend labels.
macro_rules! backends {
    ($($label:expr),* $(,)?) => {
        cluster_labels!(
            glue::BACKEND_ANY,
            glue::BACKEND_CURRENT,
            glue::BACKEND_IMMUTABLE_STANDARD,
            glue::BACKEND_IMMUTABLE_COMPACT,
            glue::BACKEND_KEYLESS_STANDARD,
            glue::BACKEND_KEYLESS_COMPACT,
            $($label,)*
        )
    };
}

/// The decode-time labels of the restart target.
const RESTARTS_DECODE: &[&str] = cluster_labels!(
    glue::DRIVER_RESTARTS,
    glue::BACKEND_ANY,
    glue::PRUNE_OFF,
    glue::PRUNE_ON,
    glue::PRUNE_SAFETY_ONLY,
    glue::RESTARTS_ACTIVE,
);

/// The decode-time labels of the database-adapter restart target.
const DB_RESTARTS_DECODE: &[&str] = backends!(
    glue::DRIVER_RESTARTS,
    glue::PRUNE_OFF,
    glue::PRUNE_ON,
    glue::PRUNE_SAFETY_ONLY,
    glue::RESTARTS_ACTIVE,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
);

/// [`DB_RESTARTS_DECODE`] and the clogs and slow links of the clogged target.
const DB_CLOG_DECODE: &[&str] = backends!(
    glue::DRIVER_RESTARTS,
    glue::PRUNE_OFF,
    glue::PRUNE_ON,
    glue::PRUNE_SAFETY_ONLY,
    glue::RESTARTS_ACTIVE,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
);

/// The decode-time labels of the torn-crash target, whose pruned runs are
/// safety-only.
const TORN_CRASH_DECODE: &[&str] = backends!(
    glue::DRIVER_TORN_CRASH,
    glue::PRUNE_OFF,
    glue::PRUNE_ON,
    glue::PRUNE_SAFETY_ONLY,
    glue::RESTARTS_ACTIVE,
    glue::TORN_CRASH_ACTIVE,
);

/// The decode-time labels of the rollback target, whose leader may crash and
/// whose pruning keeps its progress check.
const ROLLBACK_DECODE: &[&str] = backends!(
    glue::DRIVER_ROLLBACK,
    glue::PRUNE_OFF,
    glue::PRUNE_ON,
    glue::RESTARTS_NONE,
    glue::RESTARTS_ACTIVE,
);

/// The decode-time labels of the late-joiner target.
const STATE_SYNC_DECODE: &[&str] = cluster_labels!(
    glue::DRIVER_STATE_SYNC,
    glue::BACKEND_ANY,
    glue::PRUNE_OFF,
    glue::PRUNE_ON,
    glue::PRUNE_SAFETY_ONLY,
    glue::RESTARTS_NONE,
    glue::RESTARTS_ACTIVE,
);

/// The decode-time labels of the multi-epoch target.
const MULTI_EPOCH_DECODE: &[&str] = cluster_labels!(
    glue::DRIVER_MULTI_EPOCH,
    glue::BACKEND_ANY,
    glue::PRUNE_OFF,
    glue::PRUNE_ON,
    glue::PRUNE_SAFETY_ONLY,
    glue::RESTARTS_NONE,
    glue::RESTARTS_ACTIVE,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
);

/// The decode-time labels of the Twins targets over the `any` backend.
const TWINS_DECODE: &[&str] = cluster_labels!(
    glue::DRIVER_TWINS,
    glue::BACKEND_ANY,
    glue::PRUNE_OFF,
    glue::RESTARTS_NONE,
);

/// The decode-time labels of the Twins targets over a selected backend.
const TWINS_DB_DECODE: &[&str] =
    backends!(glue::DRIVER_TWINS, glue::PRUNE_OFF, glue::RESTARTS_NONE);

/// The decode-time labels of the database-sync target: the backend of each
/// single database and each shape of a set of more.
const DB_SYNC_DECODE: &[&str] = &[
    glue::DRIVER_DB_SYNC,
    glue::BACKEND_ANY,
    glue::BACKEND_CURRENT,
    glue::BACKEND_IMMUTABLE_STANDARD,
    glue::BACKEND_IMMUTABLE_COMPACT,
    glue::BACKEND_KEYLESS_STANDARD,
    glue::BACKEND_KEYLESS_COMPACT,
    glue::SET_PAIR,
    glue::SET_TRIPLE,
];

/// The decode-time labels of the marshal probe target.
const PROBE_DECODE: &[&str] = &[glue::DRIVER_PROBE];

/// The runtime labels of every cluster target: its end-of-run safety checks
/// and both liveness verdicts.
const CLUSTER_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    oracle::LIVENESS_SAFETY_ONLY,
];

/// The runtime label of a target without a liveness verdict: its end-of-run
/// checks compared something.
const MEASURED_EXECUTE: &[&str] = &[oracle::SAFETY_MEASURED];

/// A value that holds when a run reached every label of `all`.
const fn when(name: &'static str, all: &'static [&'static str]) -> AxisValue {
    AxisValue {
        name,
        all,
        any: &[],
        none: &[],
        safety_only: false,
    }
}

pub const BACKEND_ANY: AxisValue = when("backend_any", &[glue::BACKEND_ANY]);
pub const BACKEND_CURRENT: AxisValue = when("backend_current", &[glue::BACKEND_CURRENT]);
pub const BACKEND_IMMUTABLE_STANDARD: AxisValue = when(
    "backend_immutable_standard",
    &[glue::BACKEND_IMMUTABLE_STANDARD],
);
pub const BACKEND_IMMUTABLE_COMPACT: AxisValue = when(
    "backend_immutable_compact",
    &[glue::BACKEND_IMMUTABLE_COMPACT],
);
pub const BACKEND_KEYLESS_STANDARD: AxisValue = when(
    "backend_keyless_standard",
    &[glue::BACKEND_KEYLESS_STANDARD],
);
pub const BACKEND_KEYLESS_COMPACT: AxisValue =
    when("backend_keyless_compact", &[glue::BACKEND_KEYLESS_COMPACT]);
/// Node restarts, and no storage fault, crash of the whole runtime, clog or
/// slow link.
pub const RESTARTS_CLEAN: AxisValue = AxisValue {
    none: &[
        fault::STORAGE_IO_ACTIVE,
        glue::TORN_CRASH_ACTIVE,
        fault::CLOG_ACTIVE,
        fault::SLOW_ACTIVE,
    ],
    ..when("restarts_clean", &[glue::RESTARTS_ACTIVE])
};
/// A storage fault plan in force on a victim.
pub const STORAGE_IO: AxisValue = when("storage_io", &[fault::STORAGE_IO_ACTIVE]);
/// Crashes of the whole runtime, each of which draws at runtime whether it
/// tears the unsynced writes.
pub const TORN_CRASH: AxisValue = when("torn_crash", &[glue::TORN_CRASH_ACTIVE]);
/// A clog or a slow link.
pub const CLOG_OR_SLOW: AxisValue = AxisValue {
    name: "clog_or_slow",
    all: &[],
    any: &[fault::CLOG_ACTIVE, fault::SLOW_ACTIVE],
    none: &[],
    safety_only: false,
};
pub const PRUNE_OFF: AxisValue = when("prune_off", &[glue::PRUNE_OFF]);
/// Pruning under which the run keeps its progress check.
pub const PRUNE_ON: AxisValue = AxisValue {
    none: &[glue::PRUNE_SAFETY_ONLY],
    ..when("prune_on", &[glue::PRUNE_ON])
};
/// Pruning that makes the run safety-only: with a clog or slow link, or with
/// more than one identity that can fall behind the prune floor.
pub const PRUNE_SAFETY_ONLY: AxisValue = AxisValue {
    safety_only: true,
    ..when("prune_safety_only", &[glue::PRUNE_SAFETY_ONLY])
};

const PRUNED_NETWORK: &str = "pruning with a clog or slow link checks safety only";
const PRUNED_TORN: &str = "every identity crashes with the runtime, so pruning checks safety only";

const fn exclusion(first: &AxisValue, second: &AxisValue, reason: &'static str) -> Exclusion {
    Exclusion {
        first: first.name,
        second: second.name,
        reason,
    }
}

/// The pairs that pruning with a progress check cannot take.
const GLUE_EXCLUSIONS: &[Exclusion] = &[
    exclusion(&PRUNE_ON, &CLOG_OR_SLOW, PRUNED_NETWORK),
    exclusion(&PRUNE_ON, &TORN_CRASH, PRUNED_TORN),
];

/// A witness of a cell of liveness-checked values ran the end-of-run safety
/// checks and passed the post-GST progress check (I16).
const WITNESS: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];

/// A witness of a cell with a safety-only value ([`PRUNE_SAFETY_ONLY`]) ran
/// the end-of-run safety checks under a safety-only heal.
const SAFETY_ONLY_WITNESS: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_SAFETY_ONLY];

/// The runs of each cell by liveness verdict.
const SHOWN: &[&str] = &[oracle::LIVENESS_CHECKED, oracle::LIVENESS_SAFETY_ONLY];

const BACKEND: JointAxis = JointAxis {
    name: "backend",
    values: &[
        BACKEND_ANY,
        BACKEND_CURRENT,
        BACKEND_IMMUTABLE_STANDARD,
        BACKEND_IMMUTABLE_COMPACT,
        BACKEND_KEYLESS_STANDARD,
        BACKEND_KEYLESS_COMPACT,
    ],
};
const PRUNE: JointAxis = JointAxis {
    name: "prune",
    values: &[PRUNE_OFF, PRUNE_ON, PRUNE_SAFETY_ONLY],
};

/// A profile of the Glue mode space over `axes`, without the pairs
/// `excluded`.
const fn glue_profile(
    name: &'static str,
    axes: &'static [JointAxis],
    excluded: &'static [Exclusion],
) -> JointProfile {
    JointProfile {
        name,
        axes,
        excluded,
        extra: &[],
        oracle: WITNESS,
        safety_only_oracle: SAFETY_ONLY_WITNESS,
        shown: SHOWN,
    }
}

/// The pruning of a target whose pruned runs are all safety-only.
const PRUNE_SAFETY_ONLY_OR_OFF: JointAxis = JointAxis {
    name: "prune",
    values: &[PRUNE_OFF, PRUNE_SAFETY_ONLY],
};

/// The Glue mode space: the six database backends, node restarts with no
/// other fault, a storage fault plan, crashes of the whole runtime (each of
/// which draws at runtime whether it tears the unsynced writes) and clogs or
/// slow links, and pruning off, on with a
/// progress check, and safety-only. Pruning with a clog or slow link, or with
/// crashes of the whole runtime, is safety-only (`classify_prune_mode`), so
/// those cells take safety-only witnesses and every other cell a run that
/// passed its progress check.
pub static GLUE_MODES: JointProfile = glue_profile(
    "glue_modes",
    &[
        BACKEND,
        JointAxis {
            name: "fault",
            values: &[RESTARTS_CLEAN, STORAGE_IO, TORN_CRASH, CLOG_OR_SLOW],
        },
        PRUNE,
    ],
    GLUE_EXCLUSIONS,
);

/// The cells of [`GLUE_MODES`] of the database-adapter restart target: node
/// restarts with and without a storage fault plan.
pub static DB_RESTARTS_MODES: JointProfile = glue_profile(
    "glue_modes_db_restarts",
    &[
        BACKEND,
        JointAxis {
            name: "fault",
            values: &[RESTARTS_CLEAN, STORAGE_IO],
        },
        PRUNE,
    ],
    &[],
);

/// The cells of [`GLUE_MODES`] of the clogged database-adapter restart
/// target: clogs or slow links. Its plan slot arms a slow link on all but a
/// vanishing share of inputs, so its pruned runs are safety-only.
pub static DB_CLOG_MODES: JointProfile = glue_profile(
    "glue_modes_db_clog",
    &[
        BACKEND,
        JointAxis {
            name: "fault",
            values: &[CLOG_OR_SLOW],
        },
        PRUNE_SAFETY_ONLY_OR_OFF,
    ],
    &[],
);

/// The cells of [`GLUE_MODES`] of the torn-crash target, whose pruned runs
/// are safety-only.
pub static TORN_CRASH_MODES: JointProfile = glue_profile(
    "glue_modes_torn_crash",
    &[
        BACKEND,
        JointAxis {
            name: "fault",
            values: &[TORN_CRASH],
        },
        PRUNE_SAFETY_ONLY_OR_OFF,
    ],
    &[],
);

/// The cells of [`GLUE_MODES`] of the restart target: node restarts over the
/// `any` backend.
pub static RESTARTS_MODES: JointProfile = glue_profile(
    "glue_modes_restarts",
    &[
        JointAxis {
            name: "backend",
            values: &[BACKEND_ANY],
        },
        JointAxis {
            name: "fault",
            values: &[RESTARTS_CLEAN],
        },
        PRUNE,
    ],
    &[],
);

/// The backends and the pruning of the rollback target, whose pruning keeps
/// its progress check.
pub static ROLLBACK_MODES: JointProfile = glue_profile(
    "glue_modes_rollback",
    &[
        BACKEND,
        JointAxis {
            name: "prune",
            values: &[PRUNE_OFF, PRUNE_ON],
        },
    ],
    &[],
);

/// The joint profile of each target that has one, for `--joint`.
pub const JOINTS: [Joint; 5] = [
    Joint {
        target: "stateful_cert_mock_restarts_db",
        profile: &DB_RESTARTS_MODES,
    },
    Joint {
        target: "stateful_cert_mock_restarts_db_clog",
        profile: &DB_CLOG_MODES,
    },
    Joint {
        target: "stateful_cert_mock_torn_crash_db",
        profile: &TORN_CRASH_MODES,
    },
    Joint {
        target: "stateful_cert_mock_restarts",
        profile: &RESTARTS_MODES,
    },
    Joint {
        target: "stateful_cert_mock_rollback_db",
        profile: &ROLLBACK_MODES,
    },
];

/// A cluster target of the tool: `name`, the prefix its decoder reads, its
/// required labels, its liveness floor, its decoder and its entry.
const fn target(
    name: &'static str,
    prefix_len: usize,
    decode_required: &'static [&'static str],
    min_liveness_checked_pct: Option<u8>,
    decode: fn(&[u8]),
    execute: fn(&[u8]),
) -> Target {
    Target {
        profile: RequiredProfile {
            target: name,
            prefix_len: Some(prefix_len),
            decode_required,
            execute_required: CLUSTER_EXECUTE,
            min_liveness_checked_pct,
        },
        decode,
        execute,
    }
}

/// A target without a liveness verdict: [`target`] with no liveness floor,
/// whose runs record only the safety label ([`MEASURED_EXECUTE`]).
const fn measured(
    name: &'static str,
    prefix_len: usize,
    decode_required: &'static [&'static str],
    decode: fn(&[u8]),
    execute: fn(&[u8]),
) -> Target {
    let mut target = target(name, prefix_len, decode_required, None, decode, execute);
    target.profile.execute_required = MEASURED_EXECUTE;
    target
}

/// Every stateful target the Glue `reach_audit` tool knows.
pub const TARGETS: [Target; 13] = [
    target(
        "stateful_cert_mock_multi_epoch",
        MULTI_EPOCH_PREFIX,
        MULTI_EPOCH_DECODE,
        Some(10),
        |data| audited(data, decode::multi_epoch),
        |data| audited(data, fuzz_stateful_cert_mock_multi_epoch),
    ),
    target(
        "stateful_cert_mock_restarts_db_clog",
        DB_RESTARTS_CLOG_PREFIX,
        DB_CLOG_DECODE,
        Some(15),
        |data| audited(data, decode::restarts_db_clog),
        |data| audited(data, fuzz_stateful_cert_mock_restarts_db_clog),
    ),
    target(
        "stateful_cert_mock_restarts_db",
        DB_RESTARTS_PREFIX,
        DB_RESTARTS_DECODE,
        Some(45),
        |data| audited(data, decode::restarts_db),
        |data| audited(data, fuzz_stateful_cert_mock_restarts_db),
    ),
    target(
        "stateful_cert_mock_torn_crash_db",
        DB_RESTARTS_PREFIX,
        TORN_CRASH_DECODE,
        Some(20),
        |data| audited(data, decode::torn_crash_db),
        |data| audited(data, fuzz_stateful_cert_mock_torn_crash_db),
    ),
    target(
        "stateful_cert_mock_restarts",
        RESTARTS_PREFIX,
        RESTARTS_DECODE,
        Some(30),
        |data| audited(data, decode::restarts),
        |data| audited(data, fuzz_stateful_cert_mock_restarts),
    ),
    target(
        "stateful_cert_mock_rollback_db",
        ROLLBACK_PREFIX,
        ROLLBACK_DECODE,
        Some(65),
        |data| audited(data, decode::rollback_db),
        |data| audited(data, fuzz_stateful_cert_mock_rollback_db),
    ),
    target(
        "stateful_cert_mock_state_sync",
        STATE_SYNC_PREFIX,
        STATE_SYNC_DECODE,
        Some(40),
        |data| audited(data, decode::state_sync),
        |data| audited(data, fuzz_stateful_cert_mock_state_sync),
    ),
    target(
        "stateful_cert_mock_twins_coding_db",
        TWINS_DB_PREFIX,
        TWINS_DB_DECODE,
        Some(20),
        |data| audited(data, decode::twins_db),
        |data| audited(data, fuzz_stateful_cert_mock_twins_coding_db),
    ),
    target(
        "stateful_cert_mock_twins_coding",
        TWINS_PREFIX,
        TWINS_DECODE,
        Some(15),
        |data| audited(data, decode::twins),
        |data| audited(data, fuzz_stateful_cert_mock_twins_coding),
    ),
    target(
        "stateful_cert_mock_twins_db",
        TWINS_DB_PREFIX,
        TWINS_DB_DECODE,
        Some(15),
        |data| audited(data, decode::twins_db),
        |data| audited(data, fuzz_stateful_cert_mock_twins_db),
    ),
    target(
        "stateful_cert_mock_twins",
        TWINS_PREFIX,
        TWINS_DECODE,
        Some(15),
        |data| audited(data, decode::twins),
        |data| audited(data, fuzz_stateful_cert_mock_twins),
    ),
    measured(
        "stateful_db_sync",
        DB_SYNC_PREFIX,
        DB_SYNC_DECODE,
        |data| audited(data, decode::db_sync),
        |data| audited(data, fuzz_stateful_db_sync),
    ),
    measured(
        "stateful_probe",
        PROBE_PREFIX,
        PROBE_DECODE,
        |data| audited(data, decode::probe),
        |data| audited(data, fuzz_stateful_probe),
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        seed_gen,
        stateful::{
            DatabaseKind, NetFaults, PruneControls, StatefulDbRestartsFuzzInput,
            StatefulMultiEpochFuzzInput, StatefulRestartsFuzzInput, StatefulRollbackDbFuzzInput,
            StatefulStateSyncFuzzInput,
        },
    };
    use commonware_consensus::types::TermLength;
    use commonware_consensus_fuzz_core::{
        clog::{Clog, ClogPlan, Dir},
        reach::audit,
        seed_gen::DEFAULT_COUNT,
        slow::SlowPlan,
    };
    use commonware_utils::{NZU32, NZU64};
    use std::{
        collections::{BTreeMap, BTreeSet},
        time::Duration,
    };

    /// The labels the Glue recorder shares with the consensus fuzz packages
    /// keep their strings.
    #[test]
    fn the_shared_labels_keep_the_consensus_strings() {
        use reach::labels as core;
        let shared = [
            (oracle::SAFETY_MEASURED, core::oracle::SAFETY_MEASURED),
            (oracle::LIVENESS_CHECKED, core::oracle::LIVENESS_CHECKED),
            (
                oracle::LIVENESS_SAFETY_ONLY,
                core::oracle::LIVENESS_SAFETY_ONLY,
            ),
            (mode::HANDOFF_WAIT, core::mode::HANDOFF_WAIT),
            (mode::HANDOFF_STAGE, core::mode::HANDOFF_STAGE),
            (mode::HANDOFF_VOTE, core::mode::HANDOFF_VOTE),
            (mode::TERM_1, core::mode::TERM_1),
            (mode::TERM_MULTI, core::mode::TERM_MULTI),
            (fault::CLOG_ACTIVE, core::fault::CLOG_ACTIVE),
            (fault::SLOW_ACTIVE, core::fault::SLOW_ACTIVE),
            (fault::STORAGE_IO_ACTIVE, core::fault::STORAGE_IO_ACTIVE),
            (fault::STORAGE_IO_BITFLIP, core::fault::STORAGE_IO_BITFLIP),
        ];
        for (glue, core) in shared {
            assert_eq!(glue, core);
        }
    }

    /// Every target is a seed target registered once, with the prefix of its
    /// seed target, every joint profile names a target, and every required
    /// label list is free of repeats.
    #[test]
    fn every_target_is_a_seed_target_with_distinct_labels() {
        let names: BTreeSet<_> = TARGETS.iter().map(|t| t.profile.target).collect();
        assert_eq!(names.len(), TARGETS.len());
        for target in &TARGETS {
            let name = target.profile.target;
            let seed = seed_gen::TARGETS
                .iter()
                .find(|seed| seed.name == name)
                .unwrap_or_else(|| panic!("{name} is a seed target"));
            assert_eq!(seed.prefix_len, target.profile.prefix_len, "{name}");
            for labels in [
                target.profile.decode_required,
                target.profile.execute_required,
            ] {
                let distinct: BTreeSet<_> = labels.iter().collect();
                assert_eq!(distinct.len(), labels.len(), "{name}");
            }
        }
        for joint in &JOINTS {
            assert!(names.contains(joint.target), "{}", joint.target);
        }
    }

    /// The fault values exclude one another's families where the profile
    /// needs it, pruning with a progress check holds on no safety-only
    /// pruning, and the safety-only pruning is the only safety-only value.
    #[test]
    fn the_axis_values_hold_on_their_runs() {
        let holds =
            |value: &AxisValue, labels: &[&str]| value.holds(|label| labels.contains(&label));
        assert!(holds(&RESTARTS_CLEAN, &[glue::RESTARTS_ACTIVE]));
        for other in [
            fault::STORAGE_IO_ACTIVE,
            glue::TORN_CRASH_ACTIVE,
            fault::CLOG_ACTIVE,
            fault::SLOW_ACTIVE,
        ] {
            assert!(!holds(&RESTARTS_CLEAN, &[glue::RESTARTS_ACTIVE, other]));
        }
        assert!(!holds(&RESTARTS_CLEAN, &[glue::RESTARTS_NONE]));
        assert!(holds(&CLOG_OR_SLOW, &[fault::CLOG_ACTIVE]));
        assert!(holds(&CLOG_OR_SLOW, &[fault::SLOW_ACTIVE]));
        assert!(!holds(&CLOG_OR_SLOW, &[]));
        assert!(holds(&PRUNE_ON, &[glue::PRUNE_ON]));
        assert!(!holds(
            &PRUNE_ON,
            &[glue::PRUNE_ON, glue::PRUNE_SAFETY_ONLY]
        ));
        assert!(holds(
            &PRUNE_SAFETY_ONLY,
            &[glue::PRUNE_ON, glue::PRUNE_SAFETY_ONLY]
        ));
        let safety_only: Vec<_> = GLUE_MODES
            .axes
            .iter()
            .flat_map(|axis| axis.values)
            .filter(|value| value.safety_only)
            .map(|value| value.name)
            .collect();
        assert_eq!(safety_only, [PRUNE_SAFETY_ONLY.name]);
    }

    fn run_joint(args: &[&str]) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = audit::run_with(&args, &TARGETS, &JOINTS, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    /// A target whose execute profile requires the checked verdict has a
    /// liveness floor of 1 to 100 percent, and no other target has one.
    #[test]
    fn a_target_has_a_floor_exactly_when_it_checks_liveness() {
        for target in &TARGETS {
            assert_eq!(target.profile.validate_floor(), Ok(()));
        }
    }

    /// The command line lists every target with its joint profile, and
    /// refuses `--joint` on a target without one.
    #[test]
    fn the_command_line_lists_the_targets_and_their_joints() {
        let (code, out, _) = run_joint(&["--list-targets"]);
        assert_eq!(code, audit::EXIT_OK);
        for target in &TARGETS {
            assert!(
                out.contains(&format!("{} prefix_len=", target.profile.target)),
                "{out}"
            );
        }
        for joint in &JOINTS {
            assert!(
                out.contains(&format!("  joint: {}\n", joint.profile.name)),
                "{out}"
            );
        }
        let (code, _, err) = run_joint(&[
            "--target",
            "stateful_cert_mock_twins",
            "--corpus",
            ".",
            "--joint",
        ]);
        assert_eq!(code, audit::EXIT_USAGE);
        assert!(err.contains("has no joint profile"), "{err}");
    }

    /// The labels of `seed` on `target` in decode mode and in execute mode,
    /// each but the oracle labels, which only a run records.
    fn plan_labels(target: &Target, seed: &[u8]) -> [BTreeMap<&'static str, u64>; 2] {
        [audit::Mode::Decode, audit::Mode::Execute].map(|mode| {
            let (labels, _) = audit::run_one(target, mode, seed);
            labels
                .into_iter()
                .filter(|(label, _)| !reach::labels::oracle::ALL.contains(label))
                .collect()
        })
    }

    /// The labels of `from` that `to` lacks.
    fn gap(
        from: &BTreeMap<&'static str, u64>,
        to: &BTreeMap<&'static str, u64>,
    ) -> Vec<&'static str> {
        from.keys()
            .copied()
            .filter(|label| !to.contains_key(label))
            .collect()
    }

    /// The first seed of the target named `name`.
    fn first_seed(name: &str) -> Vec<u8> {
        let target = seed_gen::TARGETS
            .iter()
            .find(|seed| seed.name == name)
            .expect("a seed target");
        (target.generate)(DEFAULT_COUNT).swap_remove(0)
    }

    /// Every decoder records exactly what its runner records before the run,
    /// oracle labels aside: on the first seed of each target, the decode-mode
    /// and execute-mode labels and counts are equal. Planted controls: a
    /// decoder that records a label its driver does not, and one that omits
    /// a label its driver records, each differ in that label alone.
    #[test]
    fn every_decoder_records_exactly_what_its_runner_records() {
        const PLANTED: &str = "planted_decode_only_label";
        for target in &TARGETS {
            let name = target.profile.target;
            let [decoded, executed] = plan_labels(target, &first_seed(name));
            assert_eq!(decoded, executed, "{name}");
        }
        assert_eq!(TARGETS[4].profile.target, "stateful_cert_mock_restarts");
        let seed = first_seed(TARGETS[4].profile.target);
        let added = Target {
            decode: |data| {
                (TARGETS[4].decode)(data);
                reach::record(PLANTED);
            },
            ..TARGETS[4]
        };
        let [decoded, executed] = plan_labels(&added, &seed);
        assert_eq!(gap(&decoded, &executed), [PLANTED]);
        assert_eq!(gap(&executed, &decoded), Vec::<&str>::new());
        let omitted = Target {
            decode: |data| {
                (TARGETS[4].decode)(data);
                let counts = reach::snapshot();
                reach::reset();
                for (label, count) in counts {
                    if label != glue::DRIVER_RESTARTS {
                        for _ in 0..count {
                            reach::record(label);
                        }
                    }
                }
            },
            ..TARGETS[4]
        };
        let [decoded, executed] = plan_labels(&omitted, &seed);
        assert_eq!(gap(&decoded, &executed), Vec::<&str>::new());
        assert_eq!(gap(&executed, &decoded), [glue::DRIVER_RESTARTS]);
    }

    /// The labels the decoder `decode` and the entry `entry` record for
    /// `input`, oracle labels aside, which must be equal.
    fn same_plan<T: Clone>(
        name: &str,
        decode: fn(T),
        entry: fn(T),
        input: T,
    ) -> BTreeMap<&'static str, u64> {
        let decoded = stateful::reach::plan_labels(|| decode(input.clone()));
        let executed = stateful::reach::plan_labels(|| entry(input));
        assert_eq!(decoded, executed, "{name}");
        decoded
    }

    /// Every decoder records exactly what its entry records, oracle labels
    /// aside, on inputs built to prune, restart, crash the joiner, and clog
    /// and slow links; each input takes the labels of what it was built for.
    /// The storage plans and the rollback crash, which the tape draws, have
    /// their own checks beside their drivers.
    #[test]
    fn every_decoder_records_exactly_what_its_entry_records_on_faulted_inputs() {
        use stateful::reach::decode;
        const PRUNE: PruneControls = PruneControls {
            maintenance_interval: 1,
            retained_marshal_blocks: 1,
            retained_qmdb_blocks: 0,
        };
        let tape = |seed: u8| -> Vec<u8> {
            (0..96u8)
                .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
                .collect()
        };
        let term = |length| TermLength::new(NZU32!(length));
        let db = |database, seed| StatefulDbRestartsFuzzInput {
            database,
            required_heights: 3,
            term_length: term(2),
            restarts: 2,
            prune: Some(PRUNE),
            raw_bytes: tape(seed),
        };
        let clogs = || {
            ClogPlan::new(vec![Clog {
                node: 1,
                dir: Dir::Both,
                start: Duration::ZERO,
                length: Duration::from_millis(1_500),
            }])
        };
        let slow = || {
            let mut classes = [[1; 4]; 4];
            for (node, row) in classes.iter_mut().enumerate() {
                row[node] = 0;
            }
            SlowPlan::new(classes)
        };
        let takes = |labels: &BTreeMap<&str, u64>, wanted: &[&str]| {
            wanted.iter().all(|label| labels.contains_key(label))
        };

        let labels = same_plan(
            "restarts",
            decode::restarts,
            fuzz_stateful_cert_mock_restarts,
            StatefulRestartsFuzzInput {
                required_heights: 3,
                term_length: term(2),
                restarts: 2,
                prune: Some(PRUNE),
                raw_bytes: tape(1),
            },
        );
        assert!(takes(&labels, &[glue::PRUNE_ON, glue::RESTARTS_ACTIVE]));
        let labels = same_plan(
            "restarts_db",
            decode::restarts_db,
            fuzz_stateful_cert_mock_restarts_db,
            db(DatabaseKind::Current, 2),
        );
        assert!(takes(&labels, &[glue::BACKEND_CURRENT, glue::PRUNE_ON]));
        let labels = same_plan(
            "restarts_db_clog",
            decode::restarts_db_clog,
            fuzz_stateful_cert_mock_restarts_db_clog,
            NetFaults {
                inner: db(DatabaseKind::ImmutableStandard, 3),
                clogs: clogs(),
                slow: slow(),
                heal_at_gst: true,
            },
        );
        assert!(takes(
            &labels,
            &[
                fault::CLOG_ACTIVE,
                fault::SLOW_ACTIVE,
                glue::PRUNE_SAFETY_ONLY
            ]
        ));
        let labels = same_plan(
            "torn_crash_db",
            decode::torn_crash_db,
            fuzz_stateful_cert_mock_torn_crash_db,
            db(DatabaseKind::KeylessCompact, 4),
        );
        assert!(takes(
            &labels,
            &[glue::TORN_CRASH_ACTIVE, glue::PRUNE_SAFETY_ONLY]
        ));
        let labels = same_plan(
            "rollback_db",
            decode::rollback_db,
            fuzz_stateful_cert_mock_rollback_db,
            StatefulRollbackDbFuzzInput {
                database: DatabaseKind::ImmutableCompact,
                required_heights: 3,
                term_length: term(1),
                prune: Some(PRUNE),
                raw_bytes: tape(5),
            },
        );
        assert!(takes(&labels, &[glue::PRUNE_ON]));
        let labels = same_plan(
            "state_sync",
            decode::state_sync,
            fuzz_stateful_cert_mock_state_sync,
            StatefulStateSyncFuzzInput {
                required_heights: 3,
                term_length: term(1),
                join_after: 2,
                sync_batch: NZU64!(4),
                joiner_crash: Some(1),
                restarts: 0,
                prune: Some(PRUNE),
                raw_bytes: tape(6),
            },
        );
        assert!(takes(&labels, &[glue::RESTARTS_ACTIVE, glue::PRUNE_ON]));
        let labels = same_plan(
            "multi_epoch",
            decode::multi_epoch,
            fuzz_stateful_cert_mock_multi_epoch,
            NetFaults {
                inner: StatefulMultiEpochFuzzInput {
                    epoch_length: 2,
                    boundaries: 1,
                    post_boundary_blocks: 1,
                    term_length: term(1),
                    restarts: 1,
                    prune: Some(PRUNE),
                    network_faults: true,
                    raw_bytes: tape(7),
                },
                clogs: clogs(),
                slow: slow(),
                heal_at_gst: true,
            },
        );
        assert!(takes(
            &labels,
            &[
                fault::CLOG_ACTIVE,
                fault::SLOW_ACTIVE,
                glue::PRUNE_SAFETY_ONLY
            ]
        ));
    }

    /// The restart entry starts its own Glue counts, through the reset of
    /// `runner::report_input` that every stateful entry runs, and its seed
    /// target's run adds the run's verdict to the shared counts that
    /// `glue_seed_gen --verify execute` reads.
    #[test]
    fn the_restart_entry_starts_its_own_counts() {
        const STALE: &str = "stale_label";
        let name = "stateful_cert_mock_restarts";
        let seed = first_seed(name);
        let input: StatefulRestartsFuzzInput = decode_input(&seed).expect("a seed decodes");
        stateful::reach::reset();
        stateful::reach::record(STALE);
        fuzz_stateful_cert_mock_restarts(input);
        let counts = stateful::reach::snapshot();
        stateful::reach::reset();
        assert!(!counts.contains_key(STALE), "{counts:?}");
        let verdicts = [oracle::LIVENESS_CHECKED, oracle::LIVENESS_SAFETY_ONLY];
        let verdict =
            |count: &dyn Fn(&'static str) -> u64| -> u64 { verdicts.into_iter().map(count).sum() };
        assert_eq!(verdict(&|label| counts.get(label).copied().unwrap_or(0)), 1);

        let target = seed_gen::TARGETS
            .iter()
            .find(|target| target.name == name)
            .expect("a seed target");
        reach::reset();
        (target.execute)(&seed);
        assert_eq!(verdict(&reach::count), 1);
        reach::reset();
    }
}
