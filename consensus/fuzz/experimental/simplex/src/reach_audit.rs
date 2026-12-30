//! The targets of the Simplex `reach_audit` tool
//! (`examples/simplex_reach_audit.rs`,
//! [`commonware_consensus_fuzz_core::reach::audit`]): the required labels of
//! each target, the decoder that records the labels its runner records before
//! the run, and the entry that runs it.
//!
//! A decoded input goes through what its entry and runner do before they
//! record its modes: the fault wrapper of its plan slot ([`clogged`],
//! [`slowed`], or the compound preparation `compound::run` over
//! [`enveloped`]), the rejected certification of the audit
//! (`arm_reject_cert`), the pinned fields of a chaos episode (`pin_input`), the
//! admission of its fault profile on the runner's table (`admit_profile`,
//! armed by [`fault_profile::run`]), the per-request handoff answers
//! (`arm_per_request`) and the size plan. Then it records them with the
//! runner's own recorder (`record_run_modes`). The Twins, ByzzFuzz, floor and
//! rollback runners record no mode label, so their decoders record none; the
//! decoders of the Twins mutator and floor targets record the engine and
//! network plans their runners record before their runs
//! ([`record_engine_and_network_plans`]). The release restart records the
//! partition it takes until GST, and its decoder records it through the same
//! recorder ([`release::record_modes`]).
//!
//! The standard and BLS12-381 VRF audit targets also record the audit labels
//! of a run ([`Exact`]) in both modes, in execute mode after the entry
//! returns. Six targets carry a joint profile ([`JOINTS`]): a run of the
//! standard or the BLS12-381 VRF audit target witnesses the cells of the
//! Simplex mode space ([`SIMPLEX_MODES`]) it took, the standard one with its
//! committee and the storage plans of its fault schedule
//! ([`COMMITTEE_MODES`]); a run of the seven-node audit, compound or chaos
//! targets the cells of its own profile ([`N7_MODES`], [`COMPOUND_MODES`],
//! [`CHAOS_MODES`]); each with its end-of-run oracles.

use crate::{
    Byzzfuzz, Chaos, CodeCoverage, FloorFuzzInput, FuzzInput, N7AuditInput, STORAGE_IO_RESTART,
    SimplexBls12381ThresholdVrf, SimplexCertificateMock, SimplexCertificateMockAttributable,
    Standard, TwinsMutator, chaos, compound, fuzz, fuzz_audit_with, fuzz_cert_mock,
    fuzz_chaos_hosts, fuzz_floor_audit, fuzz_n7_audit, gray,
    inputs::{
        CampaignInput, ChaosInput, ClogInput, CompoundInput, SlowInput, TwinsMutatorInput,
        VrfAuditInput, VrfChaosInput, clogged, enveloped, slowed,
    },
    invariants::{EARLY_HANDOFF_VOTE, OPTIMISTIC_VOTE, PROGRESS_GAPS_JUDGED},
    release, rollback,
};
use commonware_consensus::{
    simplex::elector::{Config as ElectorConfig, Elector, Mode as ElectorMode},
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    block_relay::{HANDOFF_STAGE, HANDOFF_VOTE},
    fault_profile::{self, ProfileRunner},
    framing::{FramedInput, catalog},
    gray_failure::{self, GrayFailureInput},
    mode_liveness::ElectorKind,
    reach::{
        AxisValue, Exclusion, ExtraCell, JointAxis, JointProfile, RequiredProfile,
        audit::{Joint, Target},
        decode_input,
        labels::{audit as exact, fault, mode, oracle},
        record_audit_modes, record_engine_and_network_plans,
    },
    rollback::RollbackInput,
    simplex::Simplex,
    sizes,
};

/// The decode-time labels of the seven-node audit target.
const N7_DECODE: &[&str] = &[
    mode::N7,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::CERTIFY_PENDING,
    mode::CERTIFY_CANCEL,
    mode::WITHHOLD_ACTIVE,
    mode::REPORTING_NON_SOLO,
    mode::REJECT_CERT_ARMED,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::STORAGE_IO_TWO_VICTIMS,
];

/// The runtime labels of the seven-node audit target.
const N7_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    HANDOFF_VOTE,
    HANDOFF_STAGE,
    OPTIMISTIC_VOTE,
];

/// The decode-time labels of the standard target.
const STANDARD_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
];

/// [`STANDARD_DECODE`] and the clogs of the clog target.
const CLOG_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::CLOG_ACTIVE,
];

/// [`STANDARD_DECODE`] and the slow links of the slow-link target.
const SLOW_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::SLOW_ACTIVE,
];

/// [`STANDARD_DECODE`], the clogs and the slow links of the compound target.
const COMPOUND_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
];

/// The runtime labels of the standard, clog, slow-link and compound targets.
const STANDARD_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    oracle::LIVENESS_SAFETY_ONLY,
    PROGRESS_GAPS_JUDGED,
];

/// The decode-time labels of the chaos target.
const CHAOS_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    fault::KNOBS_SAFE,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    STORAGE_IO_RESTART,
];

/// The runtime labels of the chaos target.
const CHAOS_EXECUTE: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];

/// The decode-time labels of the BLS12-381 VRF audit target.
const VRF_AUDIT_DECODE: &[&str] = &[
    mode::N4,
    mode::F0,
    mode::F1,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::PARTITION_CONNECTED,
    mode::PARTITION_STATIC,
    mode::PARTITION_ADAPTIVE,
    mode::DEGRADED_ACTIVE,
    mode::WITHHOLD_ACTIVE,
    exact::ELECTOR_DYNAMIC,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
];

/// The runtime labels of the BLS12-381 VRF audit target.
const VRF_AUDIT_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    oracle::LIVENESS_SAFETY_ONLY,
];

/// The decode-time labels of the BLS12-381 VRF chaos target.
const VRF_CHAOS_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::SIZES_ARMED,
    mode::REPORTING_NON_SOLO,
    fault::KNOBS_SAFE,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
];

/// The decode-time labels of the gray-failure target: those of the
/// committees and terms it decodes, under its armed plan.
const GRAY_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::N7,
    mode::TERM_1,
    mode::TERM_MULTI,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    fault::GRAY_FAILURE_ACTIVE,
];

/// The runtime labels of the floor and gray-failure targets.
const PROGRESS_EXECUTE: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];

/// The decode-time labels of the Twins mutator and floor targets, whose
/// runners record the engine and network plans they apply before their runs
/// ([`record_engine_and_network_plans`]).
const PLANS_DECODE: &[&str] = &[
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
];

/// The runtime labels of the Twins mutator target, whose runner records its
/// liveness verdict and no end-of-run safety label.
const TWINS_EXECUTE: &[&str] = &[oracle::LIVENESS_CHECKED, oracle::LIVENESS_SAFETY_ONLY];

/// The runtime labels of the ByzzFuzz target, whose runner records no oracle
/// label: the runtime events of its handoffs and optimistic votes.
const BYZZFUZZ_EXECUTE: &[&str] = &[HANDOFF_STAGE, HANDOFF_VOTE, OPTIMISTIC_VOTE];

/// The runtime labels of the rollback target, whose runner records no oracle
/// label.
const ROLLBACK_EXECUTE: &[&str] = &[OPTIMISTIC_VOTE];

/// A release restart records the partition it takes until GST.
const RELEASE_DECODE: &[&str] = &[mode::PARTITION_CONNECTED, mode::PARTITION_STATIC];

/// A release restart runs the safety checks, then the liveness check.
const RELEASE_EXECUTE: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];

/// No label: the ByzzFuzz and rollback runners record no mode label before
/// their runs.
const NONE: &[&str] = &[];

/// The values the audit labels name for a run ([`labels::audit`]): its
/// effective term length, its lookahead and the kind of its elector.
///
/// [`labels::audit`]: commonware_consensus_fuzz_core::reach::labels::audit
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exact {
    pub term_length: TermLength,
    pub optimistic_views: ViewDelta,
    pub elector: ElectorKind,
}

impl Exact {
    /// The values of a run of `input` under the scheme `P`.
    pub fn of<P: Simplex>(input: &FuzzInput) -> Self {
        Self {
            term_length: P::effective_term_length(input.term_length),
            optimistic_views: input.optimistic_views,
            elector: elector_kind::<P>(),
        }
    }

    /// Records the audit labels of the values ([`record_audit_modes`]).
    pub fn record(self) {
        record_audit_modes(self.term_length, self.optimistic_views, self.elector);
    }
}

/// Dynamic for an elector that elects from the certificate that unlocks a
/// view (its mode has no early leader, as the threshold VRF's `Random`), so
/// consensus never pipelines its handoffs; cyclic otherwise, as every
/// scheduled elector of these harnesses is a round robin.
pub fn elector_kind<P: Simplex>() -> ElectorKind {
    let early = <<<P::Elector as ElectorConfig<P::Scheme>>::Elector as Elector<P::Scheme>>::Mode as ElectorMode>::early::<()>();
    if early.is_some() {
        ElectorKind::Cyclic
    } else {
        ElectorKind::Dynamic
    }
}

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

/// A value of a run-wide setting that a heterogeneous plan varies per node
/// (the lookahead, the handoff, the knobs): it holds on no run of such a plan
/// ([`fault::HETERO_ACTIVE`]).
const fn run_wide(name: &'static str, all: &'static [&'static str]) -> AxisValue {
    AxisValue {
        none: &[fault::HETERO_ACTIVE],
        ..when(name, all)
    }
}

/// A handoff value: the honest applications decide `label` themselves, so
/// a run whose handoff requests are answered one by one
/// ([`mode::HANDOFF_PER_REQUEST`]) takes no handoff value, nor does a run
/// whose heterogeneous plan varies it.
const fn handoff(name: &'static str, label: &'static [&'static str]) -> AxisValue {
    AxisValue {
        none: &[mode::HANDOFF_PER_REQUEST, fault::HETERO_ACTIVE],
        ..when(name, label)
    }
}

/// The labels a value of the fault schedule excludes: a channel cut (the
/// first two, which [`PARTITION_THEN_HEAL`] and [`PERSISTENT_CUT`] narrow),
/// then every fault family beside the partition, the channel cut and the
/// knobs, so a run with another network, node, storage, heterogeneous or
/// Byzantine fault takes no fault-schedule value. A withheld block makes a
/// run safety-only, as an aggressive heterogeneous plan can.
const CONNECTED_EXCLUDES: &[&str] = &[
    fault::CHANNEL_CUT_TEMP,
    fault::CHANNEL_CUT_PERSIST,
    mode::DEGRADED_ACTIVE,
    mode::WITHHOLD_ACTIVE,
    mode::REJECT_CERT_ARMED,
    fault::HETERO_ACTIVE,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
    fault::CRASH_ACTIVE,
    fault::TORN_CRASH_ACTIVE,
    fault::CONGESTION_TEMP,
    fault::CONGESTION_PERSIST,
    fault::UNCLOG_BURST,
    fault::VERIFY_DELAY_ACTIVE,
    fault::STORAGE_IO_ACTIVE,
    fault::GRAY_FAILURE_ACTIVE,
    fault::ROLLBACK_ACTIVE,
    fault::STORAGE_LATENCY_ACTIVE,
];

pub const TERM_1: AxisValue = when("term_1", &[exact::TERM_1]);
pub const TERM_2: AxisValue = when("term_2", &[exact::TERM_2]);
pub const TERM_3: AxisValue = when("term_3", &[exact::TERM_3]);
pub const TERM_4: AxisValue = when("term_4", &[exact::TERM_4]);
pub const LOOKAHEAD_ZERO: AxisValue = run_wide("lookahead_zero", &[mode::LOOKAHEAD_ZERO]);
pub const LOOKAHEAD_INSIDE: AxisValue = run_wide("lookahead_inside", &[mode::LOOKAHEAD_INSIDE]);
pub const LOOKAHEAD_BOUNDARY: AxisValue =
    run_wide("lookahead_boundary", &[mode::LOOKAHEAD_BOUNDARY]);
pub const LOOKAHEAD_ABOVE: AxisValue = run_wide("lookahead_above", &[mode::LOOKAHEAD_ABOVE]);
pub const LOOKAHEAD_2: AxisValue = run_wide("lookahead_2", &[exact::LOOKAHEAD_2]);
pub const LOOKAHEAD_3: AxisValue = run_wide("lookahead_3", &[exact::LOOKAHEAD_3]);
pub const HANDOFF_WAIT: AxisValue = handoff("handoff_wait", &[mode::HANDOFF_WAIT]);
pub const HANDOFF_STAGE_MODE: AxisValue = handoff("handoff_stage", &[mode::HANDOFF_STAGE]);
pub const HANDOFF_VOTE_MODE: AxisValue = handoff("handoff_vote", &[mode::HANDOFF_VOTE]);
pub const ELECTOR_CYCLIC: AxisValue = when("elector_cyclic", &[exact::ELECTOR_CYCLIC]);
pub const ELECTOR_DYNAMIC: AxisValue = when("elector_dynamic", &[exact::ELECTOR_DYNAMIC]);
/// No partition, no channel cut and no other fault family.
pub const CONNECTED: AxisValue = AxisValue {
    none: CONNECTED_EXCLUDES,
    ..when("connected", &[mode::PARTITION_CONNECTED])
};
/// A static or adaptive partition, which heals at GST, no persistent channel
/// cut and no other fault family.
pub const PARTITION_THEN_HEAL: AxisValue = AxisValue {
    name: "partition_then_heal",
    all: &[],
    any: &[mode::PARTITION_STATIC, mode::PARTITION_ADAPTIVE],
    none: CONNECTED_EXCLUDES.split_at(1).1,
    safety_only: false,
};
/// A channel cut that outlasts GST, and no other fault family: the run checks
/// safety only.
pub const PERSISTENT_CUT: AxisValue = AxisValue {
    none: CONNECTED_EXCLUDES.split_at(2).1,
    safety_only: true,
    ..when("persistent_cut", &[fault::CHANNEL_CUT_PERSIST])
};
pub const KNOBS_DEFAULT: AxisValue = AxisValue {
    none: &[
        fault::KNOBS_SAFE,
        fault::KNOBS_AGGRESSIVE,
        fault::HETERO_ACTIVE,
    ],
    ..when("knobs_default", &[])
};
pub const KNOBS_LIVENESS_SAFE: AxisValue = run_wide("knobs_liveness_safe", &[fault::KNOBS_SAFE]);
/// An aggressive engine knob: the run checks safety only.
pub const KNOBS_AGGRESSIVE: AxisValue = AxisValue {
    safety_only: true,
    ..run_wide("knobs_aggressive", &[fault::KNOBS_AGGRESSIVE])
};

pub const N4: AxisValue = when("n4", &[mode::N4]);
pub const N5: AxisValue = when("n5", &[mode::N5]);
pub const N6: AxisValue = when("n6", &[mode::N6]);
pub const N7: AxisValue = when("n7", &[mode::N7]);
/// Clogs, alone or with the other axes of a compound run.
pub const CLOG: AxisValue = when("clog", &[fault::CLOG_ACTIVE]);
/// Slow links, alone or with the other axes of a compound run.
pub const SLOW: AxisValue = when("slow", &[fault::SLOW_ACTIVE]);
/// A cut that heals at GST: the compound cut of a connected input, or the
/// input's own partition.
pub const CUT: AxisValue = AxisValue {
    name: "cut",
    all: &[],
    any: &[mode::PARTITION_STATIC, mode::PARTITION_ADAPTIVE],
    none: &[],
    safety_only: false,
};
/// Clogs and slow links stacked on one compound run.
pub const CLOG_AND_SLOW: AxisValue =
    when("clog_and_slow", &[fault::CLOG_ACTIVE, fault::SLOW_ACTIVE]);
/// Clogs and a cut that heals at GST stacked on one compound run.
pub const CLOG_AND_CUT: AxisValue = AxisValue {
    name: "clog_and_cut",
    all: &[fault::CLOG_ACTIVE],
    ..CUT
};
/// Slow links and a cut that heals at GST stacked on one compound run.
pub const SLOW_AND_CUT: AxisValue = AxisValue {
    name: "slow_and_cut",
    all: &[fault::SLOW_ACTIVE],
    ..CUT
};

/// The pairs of compound axes one run stacks, which no pair cell names, as
/// [`CLOG`], [`SLOW`] and [`CUT`] are values of one axis. Each checks
/// progress, as the compound runner admits every stack through its fault
/// budget before GST.
const STACKED_PAIRS: &[ExtraCell] = &[
    ExtraCell {
        values: &[CLOG_AND_SLOW],
        events: &[],
    },
    ExtraCell {
        values: &[CLOG_AND_CUT],
        events: &[],
    },
    ExtraCell {
        values: &[SLOW_AND_CUT],
        events: &[],
    },
];
pub const STORAGE_OFF: AxisValue = AxisValue {
    none: &[fault::STORAGE_IO_ACTIVE],
    ..when("storage_off", &[])
};
/// I/O errors from the plan's trigger step on, on one victim.
pub const STORAGE_IO_ERROR: AxisValue = AxisValue {
    none: &[
        fault::STORAGE_IO_BITFLIP,
        STORAGE_IO_RESTART,
        fault::STORAGE_IO_TWO_VICTIMS,
    ],
    ..when("storage_io_error", &[fault::STORAGE_IO_ACTIVE])
};
/// I/O errors during the restarts of one victim.
pub const STORAGE_IO_ON_RESTART: AxisValue = AxisValue {
    none: &[fault::STORAGE_IO_BITFLIP, fault::STORAGE_IO_TWO_VICTIMS],
    ..when("storage_io_restart", &[STORAGE_IO_RESTART])
};
/// A bit flip in a closed blob at a crash.
pub const STORAGE_IO_BITFLIP: AxisValue = when("storage_io_bitflip", &[fault::STORAGE_IO_BITFLIP]);

/// The labels a storage value of the fault schedule excludes. The first
/// three tell those values apart: [`CONNECTED_IO_RESTART`] leaves out the
/// first and [`CONNECTED_TWO_VICTIMS`] the first two, and every value
/// excludes a bit flip, a fault beyond the `runtime::Blob` durability
/// contract. Then come every label of [`CONNECTED_EXCLUDES`] but the storage
/// plan's own, so a storage run with a channel cut or another fault family
/// takes no fault-schedule value.
const STORAGE_SCHEDULE_EXCLUDES: &[&str] = &[
    STORAGE_IO_RESTART,
    fault::STORAGE_IO_TWO_VICTIMS,
    fault::STORAGE_IO_BITFLIP,
    fault::CHANNEL_CUT_TEMP,
    fault::CHANNEL_CUT_PERSIST,
    mode::DEGRADED_ACTIVE,
    mode::WITHHOLD_ACTIVE,
    mode::REJECT_CERT_ARMED,
    fault::HETERO_ACTIVE,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
    fault::CRASH_ACTIVE,
    fault::TORN_CRASH_ACTIVE,
    fault::CONGESTION_TEMP,
    fault::CONGESTION_PERSIST,
    fault::UNCLOG_BURST,
    fault::VERIFY_DELAY_ACTIVE,
    fault::GRAY_FAILURE_ACTIVE,
    fault::ROLLBACK_ACTIVE,
    fault::STORAGE_LATENCY_ACTIVE,
];

/// I/O errors on one victim, on a connected network with no other fault
/// family. The victim restarts, so the run checks progress.
pub const CONNECTED_IO_ERROR: AxisValue = AxisValue {
    none: STORAGE_SCHEDULE_EXCLUDES,
    ..when(
        "connected_io_error",
        &[mode::PARTITION_CONNECTED, fault::STORAGE_IO_ACTIVE],
    )
};
/// I/O errors during the restarts of one victim, on a connected network with
/// no other fault family. A victim whose journal reads back restarts, and
/// the run checks progress; one whose readback fails stays down.
pub const CONNECTED_IO_RESTART: AxisValue = AxisValue {
    none: STORAGE_SCHEDULE_EXCLUDES.split_at(1).1,
    ..when(
        "connected_io_restart",
        &[mode::PARTITION_CONNECTED, STORAGE_IO_RESTART],
    )
};
/// Two victims of seven nodes with two faults, neither of which flips a bit,
/// on a connected network with no other fault family: the run checks
/// progress while neither stays down.
pub const CONNECTED_TWO_VICTIMS: AxisValue = AxisValue {
    none: STORAGE_SCHEDULE_EXCLUDES.split_at(2).1,
    ..when(
        "connected_two_victims",
        &[mode::PARTITION_CONNECTED, fault::STORAGE_IO_TWO_VICTIMS],
    )
};

const NO_LOOKAHEAD: &str = "a single-view term has no lookahead";
const SINGLE_VIEW: &str = "a dynamic elector runs single-view terms";
const NO_DYNAMIC_LOOKAHEAD: &str = "a dynamic elector runs single-view terms, with no lookahead";
const NO_PIPELINE: &str = "a dynamic elector never pipelines a handoff";
const NO_SECOND_VICTIM: &str = "a second victim needs seven nodes with two faults";

const fn exclusion(first: &AxisValue, second: &AxisValue, reason: &'static str) -> Exclusion {
    Exclusion {
        first: first.name,
        second: second.name,
        reason,
    }
}

/// The lookahead classes a single-view term cannot take.
const SINGLE_VIEW_EXCLUSIONS: &[Exclusion] = &[
    exclusion(&TERM_1, &LOOKAHEAD_INSIDE, NO_LOOKAHEAD),
    exclusion(&TERM_1, &LOOKAHEAD_BOUNDARY, NO_LOOKAHEAD),
    exclusion(&TERM_1, &LOOKAHEAD_ABOVE, NO_LOOKAHEAD),
];

/// [`SINGLE_VIEW_EXCLUSIONS`] and every value a dynamic elector cannot take.
const SIMPLEX_EXCLUSIONS: &[Exclusion] = &[
    exclusion(&TERM_1, &LOOKAHEAD_INSIDE, NO_LOOKAHEAD),
    exclusion(&TERM_1, &LOOKAHEAD_BOUNDARY, NO_LOOKAHEAD),
    exclusion(&TERM_1, &LOOKAHEAD_ABOVE, NO_LOOKAHEAD),
    exclusion(&TERM_2, &ELECTOR_DYNAMIC, SINGLE_VIEW),
    exclusion(&TERM_4, &ELECTOR_DYNAMIC, SINGLE_VIEW),
    exclusion(&LOOKAHEAD_INSIDE, &ELECTOR_DYNAMIC, NO_DYNAMIC_LOOKAHEAD),
    exclusion(&LOOKAHEAD_BOUNDARY, &ELECTOR_DYNAMIC, NO_DYNAMIC_LOOKAHEAD),
    exclusion(&LOOKAHEAD_ABOVE, &ELECTOR_DYNAMIC, NO_DYNAMIC_LOOKAHEAD),
    exclusion(&HANDOFF_STAGE_MODE, &ELECTOR_DYNAMIC, NO_PIPELINE),
    exclusion(&HANDOFF_VOTE_MODE, &ELECTOR_DYNAMIC, NO_PIPELINE),
];

/// The storage value of the seven-node fault schedule that needs seven
/// nodes with two faults.
const N7_EXCLUSIONS: &[Exclusion] = &[
    exclusion(&N5, &CONNECTED_TWO_VICTIMS, NO_SECOND_VICTIM),
    exclusion(&N6, &CONNECTED_TWO_VICTIMS, NO_SECOND_VICTIM),
];

/// The handoffs at both edges of a three-view term: a vote handoff with the
/// lookahead one view short of the term, and a staged one with the lookahead
/// at the term. A witness of the first also cast an early handoff vote (an
/// honest leader's notarize at a term start before it entered the view); one
/// of the second had an honest application stage a block for a handoff
/// request, the only runtime label a staged handoff records.
const TRIPLES: &[ExtraCell] = &[
    ExtraCell {
        values: &[TERM_3, LOOKAHEAD_2, HANDOFF_VOTE_MODE],
        events: &[EARLY_HANDOFF_VOTE],
    },
    ExtraCell {
        values: &[TERM_3, LOOKAHEAD_3, HANDOFF_STAGE_MODE],
        events: &[HANDOFF_STAGE],
    },
];

/// A witness of a cell of liveness-checked values ran the end-of-run safety
/// checks and checked progress: the standard runner checks progress on every
/// run its mode table admits ([`mode_liveness::evaluate`]) and fails a run
/// that stalls.
///
/// [`mode_liveness::evaluate`]: commonware_consensus_fuzz_core::mode_liveness::evaluate
const WITNESS: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];

/// A witness of a cell with a safety-only value ([`PERSISTENT_CUT`],
/// [`KNOBS_AGGRESSIVE`]) ran the end-of-run safety checks under a safety-only
/// heal.
const SAFETY_ONLY_WITNESS: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_SAFETY_ONLY];

/// The runs of each cell by liveness verdict; those whose honest
/// applications answered a handoff request with `Stage` or `Vote`
/// ([`HANDOFF_STAGE`], [`HANDOFF_VOTE`]: the application's answer, which a
/// cancelled request or a certified parent leaves without a vote); and those
/// whose honest nodes cast an early handoff vote or an optimistic vote
/// ([`EARLY_HANDOFF_VOTE`], [`OPTIMISTIC_VOTE`]: the node's own notarize
/// ahead of its parent's certification).
const SHOWN: &[&str] = &[
    oracle::LIVENESS_CHECKED,
    oracle::LIVENESS_SAFETY_ONLY,
    HANDOFF_STAGE,
    HANDOFF_VOTE,
    EARLY_HANDOFF_VOTE,
    OPTIMISTIC_VOTE,
];

const TERM: JointAxis = JointAxis {
    name: "term",
    values: &[TERM_1, TERM_2, TERM_4],
};
const LOOKAHEAD: JointAxis = JointAxis {
    name: "lookahead",
    values: &[
        LOOKAHEAD_ZERO,
        LOOKAHEAD_INSIDE,
        LOOKAHEAD_BOUNDARY,
        LOOKAHEAD_ABOVE,
    ],
};
const HANDOFF: JointAxis = JointAxis {
    name: "handoff",
    values: &[HANDOFF_WAIT, HANDOFF_STAGE_MODE, HANDOFF_VOTE_MODE],
};
const FAULT_SCHEDULE: JointAxis = JointAxis {
    name: "fault_schedule",
    values: &[CONNECTED, PARTITION_THEN_HEAL, PERSISTENT_CUT],
};
const KNOBS: JointAxis = JointAxis {
    name: "knobs",
    values: &[KNOBS_DEFAULT, KNOBS_LIVENESS_SAFE, KNOBS_AGGRESSIVE],
};
/// The fault schedules of the standard target: those of [`FAULT_SCHEDULE`]
/// and the storage plans of one victim on a connected network.
const STANDARD_FAULT_SCHEDULE: JointAxis = JointAxis {
    name: "fault_schedule",
    values: &[
        CONNECTED,
        PARTITION_THEN_HEAL,
        PERSISTENT_CUT,
        CONNECTED_IO_ERROR,
        CONNECTED_IO_RESTART,
    ],
};
/// The fault schedules of the seven-node audit target: those of
/// [`STANDARD_FAULT_SCHEDULE`] and two victims.
const N7_FAULT_SCHEDULE: JointAxis = JointAxis {
    name: "fault_schedule",
    values: &[
        CONNECTED,
        PARTITION_THEN_HEAL,
        PERSISTENT_CUT,
        CONNECTED_IO_ERROR,
        CONNECTED_IO_RESTART,
        CONNECTED_TWO_VICTIMS,
    ],
};

/// The valid Simplex mode space: term lengths 1, 2 and 4, the lookahead
/// classes, the handoffs, the cyclic and the dynamic elector, a connected
/// network, a partition that heals and a persistent channel cut, and the knob
/// classes. A single-view term has no lookahead, and a dynamic elector runs
/// single-view terms that never pipeline a handoff. A persistent cut and an
/// aggressive knob make a run safety-only, so their cells take safety-only
/// witnesses and every other cell a run that checked progress. The two
/// three-view handoff cells complete it.
pub static SIMPLEX_MODES: JointProfile = JointProfile {
    name: "simplex_modes",
    axes: &[
        TERM,
        LOOKAHEAD,
        HANDOFF,
        JointAxis {
            name: "elector",
            values: &[ELECTOR_CYCLIC, ELECTOR_DYNAMIC],
        },
        FAULT_SCHEDULE,
        KNOBS,
    ],
    excluded: SIMPLEX_EXCLUSIONS,
    extra: TRIPLES,
    oracle: WITNESS,
    safety_only_oracle: SAFETY_ONLY_WITNESS,
    shown: SHOWN,
};

/// The cells of [`SIMPLEX_MODES`] with the cyclic elector: those of the
/// standard target.
pub static CYCLIC_MODES: JointProfile = JointProfile {
    name: "simplex_modes_cyclic",
    axes: &[
        TERM,
        LOOKAHEAD,
        HANDOFF,
        JointAxis {
            name: "elector",
            values: &[ELECTOR_CYCLIC],
        },
        FAULT_SCHEDULE,
        KNOBS,
    ],
    excluded: SINGLE_VIEW_EXCLUSIONS,
    extra: TRIPLES,
    oracle: WITNESS,
    safety_only_oracle: SAFETY_ONLY_WITNESS,
    shown: SHOWN,
};

/// The cells of [`SIMPLEX_MODES`] with the dynamic elector: those of the
/// BLS12-381 VRF audit target.
pub static DYNAMIC_MODES: JointProfile = JointProfile {
    name: "simplex_modes_dynamic",
    axes: &[
        JointAxis {
            name: "term",
            values: &[TERM_1],
        },
        JointAxis {
            name: "lookahead",
            values: &[LOOKAHEAD_ZERO],
        },
        JointAxis {
            name: "handoff",
            values: &[HANDOFF_WAIT],
        },
        JointAxis {
            name: "elector",
            values: &[ELECTOR_DYNAMIC],
        },
        FAULT_SCHEDULE,
        KNOBS,
    ],
    excluded: &[],
    extra: &[],
    oracle: WITNESS,
    safety_only_oracle: SAFETY_ONLY_WITNESS,
    shown: SHOWN,
};

/// The committees of the standard and compound targets.
const COMMITTEE: JointAxis = JointAxis {
    name: "committee",
    values: &[N4, N5, N6],
};

/// The cells of [`CYCLIC_MODES`], the committees the standard target draws
/// (four, five and six nodes) and the storage plans of its fault schedule
/// ([`CONNECTED_IO_ERROR`], [`CONNECTED_IO_RESTART`]). A run with a bit
/// flip takes no fault-schedule value.
pub static COMMITTEE_MODES: JointProfile = JointProfile {
    name: "simplex_modes_committee",
    axes: &[
        TERM,
        LOOKAHEAD,
        HANDOFF,
        JointAxis {
            name: "elector",
            values: &[ELECTOR_CYCLIC],
        },
        STANDARD_FAULT_SCHEDULE,
        KNOBS,
        COMMITTEE,
    ],
    excluded: SINGLE_VIEW_EXCLUSIONS,
    extra: TRIPLES,
    oracle: WITNESS,
    safety_only_oracle: SAFETY_ONLY_WITNESS,
    shown: SHOWN,
};

/// The modes of the seven-node audit target: the committees it draws (five,
/// six and seven nodes), the handoffs, the fault schedules with their storage
/// plans (those of [`COMMITTEE_MODES`] and [`CONNECTED_TWO_VICTIMS`]) and the
/// knob classes. Its decoder records no audit label, so it has no term axis.
/// Two victims take seven nodes.
pub static N7_MODES: JointProfile = JointProfile {
    name: "simplex_modes_n7",
    axes: &[
        JointAxis {
            name: "committee",
            values: &[N5, N6, N7],
        },
        HANDOFF,
        N7_FAULT_SCHEDULE,
        KNOBS,
    ],
    excluded: N7_EXCLUSIONS,
    extra: &[],
    oracle: WITNESS,
    safety_only_oracle: SAFETY_ONLY_WITNESS,
    shown: SHOWN,
};

/// The modes of the compound target: the committees it draws, the axes a run
/// stacks (clogs, slow links and a cut, each with any of the others), the
/// storage plans, which stack on them, the handoffs and the knob classes, and
/// an extra cell for each pair of stacked axes on one run. A run with a bit
/// flip takes no storage value.
pub static COMPOUND_MODES: JointProfile = JointProfile {
    name: "simplex_modes_compound",
    axes: &[
        COMMITTEE,
        JointAxis {
            name: "compound",
            values: &[CLOG, SLOW, CUT],
        },
        JointAxis {
            name: "storage_io",
            values: &[STORAGE_OFF, STORAGE_IO_ERROR, STORAGE_IO_ON_RESTART],
        },
        HANDOFF,
        KNOBS,
    ],
    excluded: &[],
    extra: STACKED_PAIRS,
    oracle: WITNESS,
    safety_only_oracle: SAFETY_ONLY_WITNESS,
    shown: SHOWN,
};

/// The modes of the chaos targets, whose episodes pin four correct nodes on
/// a connected network: the storage plans, the handoffs and the knob
/// classes. An episode checks liveness whatever its storage plan
/// (`checks_liveness`), so only an aggressive knob makes a cell safety-only.
pub static CHAOS_MODES: JointProfile = JointProfile {
    name: "simplex_modes_chaos",
    axes: &[
        JointAxis {
            name: "storage_io",
            values: &[
                STORAGE_OFF,
                STORAGE_IO_ERROR,
                STORAGE_IO_ON_RESTART,
                STORAGE_IO_BITFLIP,
            ],
        },
        HANDOFF,
        KNOBS,
    ],
    excluded: &[],
    extra: &[],
    oracle: WITNESS,
    safety_only_oracle: SAFETY_ONLY_WITNESS,
    shown: SHOWN,
};

/// The joint profile of each target that has one, for `--joint`.
pub const JOINTS: [Joint; 6] = [
    Joint {
        target: "exp_simplex_cert_mock",
        profile: &COMMITTEE_MODES,
    },
    Joint {
        target: "exp_simplex_bls12381_vrf_audit",
        profile: &DYNAMIC_MODES,
    },
    Joint {
        target: "exp_simplex_cert_mock_attributable_n7_audit",
        profile: &N7_MODES,
    },
    Joint {
        target: "exp_simplex_cert_mock_compound",
        profile: &COMPOUND_MODES,
    },
    Joint {
        target: "exp_simplex_cert_mock_chaos",
        profile: &CHAOS_MODES,
    },
    Joint {
        target: "exp_simplex_cert_mock_chaos_hosts",
        profile: &CHAOS_MODES,
    },
];

/// Records the modes of a standard run of `input` under the scheme `P`, with
/// its fault profile admitted on `runner`'s table and armed, and its
/// per-request handoff answers armed, as its runner arms them.
fn record_standard<P: Simplex>(mut input: FuzzInput, runner: ProfileRunner) {
    let (admitted, budget) = crate::admit_profile(&mut input, false, runner);
    crate::standard_storage::admit(&mut input, false);
    fault_profile::run(admitted, budget, || {
        let _per_request = crate::arm_per_request(&input);
        let _sizes = arm_sizes(&input);
        crate::record_run_modes(&input, P::effective_term_length(input.term_length));
    });
}

/// The size plan a runner without a continuation arms for `input`.
fn arm_sizes(input: &FuzzInput) -> Option<sizes::SizesGuard> {
    input.sizes_enable.then(|| sizes::arm(input.runtime_tape()))
}

/// The decode-time labels of a standard input, and its audit labels. Both
/// certificate mocks the target draws between run the same terms under a
/// round robin.
fn decode_standard(data: &[u8]) {
    if let Some(input) = decode_input::<FuzzInput>(data) {
        let exact = Exact::of::<SimplexCertificateMock>(&input);
        record_standard::<SimplexCertificateMock>(input, ProfileRunner::Standard);
        exact.record();
    }
}

/// Runs a standard input through its entry, then records its audit labels.
fn execute_standard(data: &[u8]) {
    if let Some(input) = decode_input::<FuzzInput>(data) {
        let exact = Exact::of::<SimplexCertificateMock>(&input);
        fuzz_cert_mock::<Standard, CodeCoverage>(input);
        exact.record();
    }
}

/// The decode-time labels of a BLS12-381 VRF audit input, on the audited
/// runner's profile table, and its audit labels. The entry rejects no
/// certification.
fn decode_vrf_audit(data: &[u8]) {
    if let Some(input) = decode_input::<VrfAuditInput>(data) {
        let input = input.into_fuzz_input();
        let exact = Exact::of::<SimplexBls12381ThresholdVrf>(&input);
        record_standard::<SimplexBls12381ThresholdVrf>(input, ProfileRunner::N7Audit);
        exact.record();
    }
}

/// Runs a BLS12-381 VRF audit input through its entry, then records its audit
/// labels.
fn execute_vrf_audit(data: &[u8]) {
    if let Some(input) = decode_input::<VrfAuditInput>(data) {
        let input = input.into_fuzz_input();
        let exact = Exact::of::<SimplexBls12381ThresholdVrf>(&input);
        fuzz_audit_with::<SimplexBls12381ThresholdVrf>(input, false);
        exact.record();
    }
}

fn decode_n7(data: &[u8]) {
    if let Some(input) = decode_input::<N7AuditInput>(data) {
        let reject_cert = input.extensions.5.reject_cert;
        let mut input = input.into_fuzz_input();
        crate::arm_reject_cert::<SimplexCertificateMockAttributable>(&mut input, reject_cert);
        record_standard::<SimplexCertificateMockAttributable>(input, ProfileRunner::N7Audit);
    }
}

fn decode_clog(data: &[u8]) {
    if let Some(input) = decode_input::<ClogInput>(data) {
        clogged(input)
            .run(|input| record_standard::<SimplexCertificateMock>(input, ProfileRunner::Standard));
    }
}

fn decode_slow(data: &[u8]) {
    if let Some(input) = decode_input::<SlowInput>(data) {
        slowed(input)
            .run(|input| record_standard::<SimplexCertificateMock>(input, ProfileRunner::Standard));
    }
}

fn decode_compound(data: &[u8]) {
    if let Some(input) = decode_input::<CompoundInput>(data) {
        let _ = compound::run(enveloped(input), |input| {
            record_standard::<SimplexCertificateMock>(input, ProfileRunner::Standard)
        });
    }
}

/// Records the modes of a chaos episode of `input` under the scheme `P`,
/// whose episode arms no per-request handoff answers.
fn record_chaos<P: Simplex>(mut input: FuzzInput) {
    chaos::runner::pin_input(&mut input);
    let steps = chaos::runner::episode_steps(&input);
    let (admitted, budget) = chaos::runner::admit_profile::<P>(&mut input, steps);
    fault_profile::run(admitted, budget, || {
        let _sizes = arm_sizes(&input);
        crate::record_run_modes(&input, P::effective_term_length(input.term_length));
    });
}

/// The decode-time labels of a chaos input.
fn decode_chaos(data: &[u8]) {
    if let Some(input) = decode_input::<ChaosInput>(data) {
        record_chaos::<SimplexCertificateMock>(input.into_fuzz_input());
    }
}

/// The decode-time labels of a BLS12-381 VRF chaos input.
fn decode_vrf_chaos(data: &[u8]) {
    if let Some(input) = decode_input::<VrfChaosInput>(data) {
        record_chaos::<SimplexBls12381ThresholdVrf>(input.into_fuzz_input());
    }
}

/// The decode-time labels of a gray-failure input: its standard run's modes
/// under its armed plan.
fn decode_gray(data: &[u8]) {
    if let Some(input) = decode_input::<GrayFailureInput>(data) {
        let (run, plan) = gray::decode(&input);
        gray_failure::run(plan, || {
            record_standard::<SimplexCertificateMock>(run, ProfileRunner::Standard);
        });
    }
}

/// Every target the Simplex `reach_audit` tool knows.
pub const TARGETS: [Target; 15] = [
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_attributable_n7_audit",
            prefix_len: Some(N7AuditInput::PREFIX_LEN),
            decode_required: N7_DECODE,
            execute_required: N7_EXECUTE,
            min_liveness_checked_pct: Some(5),
        },
        decode: decode_n7,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_n7_audit::<SimplexCertificateMockAttributable>(input);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock",
            prefix_len: Some(FramedInput::<catalog::Standard>::PREFIX_LEN),
            decode_required: STANDARD_DECODE,
            execute_required: STANDARD_EXECUTE,
            min_liveness_checked_pct: Some(30),
        },
        decode: decode_standard,
        execute: execute_standard,
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_clog",
            prefix_len: Some(ClogInput::PREFIX_LEN),
            decode_required: CLOG_DECODE,
            execute_required: STANDARD_EXECUTE,
            min_liveness_checked_pct: Some(5),
        },
        decode: decode_clog,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                clogged::<catalog::Standard>(input).run(fuzz_cert_mock::<Standard, CodeCoverage>);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_slow",
            prefix_len: Some(SlowInput::PREFIX_LEN),
            decode_required: SLOW_DECODE,
            execute_required: STANDARD_EXECUTE,
            min_liveness_checked_pct: Some(5),
        },
        decode: decode_slow,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                slowed(input).run(fuzz_cert_mock::<Standard, CodeCoverage>);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_compound",
            prefix_len: Some(CompoundInput::PREFIX_LEN),
            decode_required: COMPOUND_DECODE,
            execute_required: STANDARD_EXECUTE,
            min_liveness_checked_pct: Some(15),
        },
        decode: decode_compound,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                let _ = compound::fuzz_cert_mock(enveloped(input));
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_chaos",
            prefix_len: Some(ChaosInput::PREFIX_LEN),
            decode_required: CHAOS_DECODE,
            execute_required: CHAOS_EXECUTE,
            min_liveness_checked_pct: Some(30),
        },
        decode: decode_chaos,
        execute: |data| {
            if let Some(input) = decode_input::<ChaosInput>(data) {
                fuzz_cert_mock::<Chaos, CodeCoverage>(input.into_fuzz_input());
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_chaos_hosts",
            prefix_len: Some(ChaosInput::PREFIX_LEN),
            decode_required: CHAOS_DECODE,
            execute_required: CHAOS_EXECUTE,
            min_liveness_checked_pct: Some(30),
        },
        decode: decode_chaos,
        execute: |data| {
            if let Some(input) = decode_input::<ChaosInput>(data) {
                fuzz_chaos_hosts::<SimplexCertificateMock>(input.into_fuzz_input());
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_bls12381_vrf_audit",
            prefix_len: Some(VrfAuditInput::PREFIX_LEN),
            decode_required: VRF_AUDIT_DECODE,
            execute_required: VRF_AUDIT_EXECUTE,
            min_liveness_checked_pct: Some(5),
        },
        decode: decode_vrf_audit,
        execute: execute_vrf_audit,
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_bls12381_vrf_chaos",
            prefix_len: Some(VrfChaosInput::PREFIX_LEN),
            decode_required: VRF_CHAOS_DECODE,
            execute_required: CHAOS_EXECUTE,
            min_liveness_checked_pct: Some(30),
        },
        decode: decode_vrf_chaos,
        execute: |data| {
            if let Some(input) = decode_input::<VrfChaosInput>(data) {
                fuzz::<SimplexBls12381ThresholdVrf, Chaos, CodeCoverage>(input.into_fuzz_input());
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_twins_mutator",
            prefix_len: Some(TwinsMutatorInput::PREFIX_LEN),
            decode_required: PLANS_DECODE,
            execute_required: TWINS_EXECUTE,
            min_liveness_checked_pct: Some(5),
        },
        decode: |data| {
            if let Some(input) = decode_input::<TwinsMutatorInput>(data) {
                let mut input = input.into_fuzz_input();
                crate::pin_twins_channel_cut(&mut input);
                record_engine_and_network_plans(&input);
            }
        },
        execute: |data| {
            if let Some(input) = decode_input::<TwinsMutatorInput>(data) {
                fuzz_cert_mock::<TwinsMutator, CodeCoverage>(input.into_fuzz_input());
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_byzzfuzz",
            prefix_len: Some(CampaignInput::PREFIX_LEN),
            decode_required: NONE,
            execute_required: BYZZFUZZ_EXECUTE,
            min_liveness_checked_pct: None,
        },
        decode: |data| {
            let _ = decode_input::<CampaignInput>(data);
        },
        execute: |data| {
            if let Some(input) = decode_input::<CampaignInput>(data) {
                fuzz_cert_mock::<Byzzfuzz, CodeCoverage>(input.into_fuzz_input());
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_floor_audit",
            prefix_len: None,
            decode_required: PLANS_DECODE,
            execute_required: PROGRESS_EXECUTE,
            min_liveness_checked_pct: Some(70),
        },
        decode: |data| {
            if let Some(input) = decode_input::<FloorFuzzInput>(data) {
                record_engine_and_network_plans(&input.base);
            }
        },
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_floor_audit::<SimplexCertificateMockAttributable>(input);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_gray_failure",
            prefix_len: None,
            decode_required: GRAY_DECODE,
            execute_required: PROGRESS_EXECUTE,
            min_liveness_checked_pct: Some(90),
        },
        decode: decode_gray,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                gray::fuzz::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_rollback",
            prefix_len: None,
            decode_required: NONE,
            execute_required: ROLLBACK_EXECUTE,
            min_liveness_checked_pct: None,
        },
        decode: |data| {
            let _ = decode_input::<RollbackInput>(data);
        },
        execute: |data| {
            if let Some(input) = decode_input(data) {
                rollback::fuzz::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_ed25519_release_restart",
            prefix_len: None,
            decode_required: RELEASE_DECODE,
            execute_required: RELEASE_EXECUTE,
            min_liveness_checked_pct: Some(90),
        },
        decode: |data| {
            if let Some(input) = decode_input(data) {
                release::record_modes(&input);
            }
        },
        execute: |data| {
            if let Some(input) = decode_input(data) {
                release::fuzz(input);
            }
        },
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus_fuzz_core::{
        channel_cut::ChannelCutExt,
        congestion::CongestionExt,
        extensions::{
            BaseExt, ClogExt, CompoundExt, CoreProfile, LowCapVrfN4, NetworkExt, RejectCertExt,
            SlowExt, StandardN4, StandardN7, StrategyExt, TermExt, WithholdExt,
        },
        fault_envelope::PLAN_SLOT_BYTES,
        fault_profile::{FaultProfileExt, Profile},
        framing::{ConfigTuple, MIN_TAPE_LEN, PlanExtension, SlottedFramedInput},
        hetero::HeteroExt,
        knobs::KnobsExt,
        reach::{CampaignReport, JointWitnesses, audit},
        seed_gen::DEFAULT_COUNT,
        storage_io::StorageIoExt,
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
        marker::PhantomData,
        path::PathBuf,
    };

    /// Inputs in a structured batch.
    const BATCH: usize = 64;

    fn target(name: &str) -> &'static Target {
        TARGETS
            .iter()
            .find(|target| target.profile.target == name)
            .expect("a profiled target")
    }

    /// The value of a field for batch input `i`: each field steps through
    /// the selector values in `values`, so every value reaches the decoder.
    fn pick<T: Copy>(values: &[T], i: usize) -> T {
        values[i % values.len()]
    }

    fn base<P: CoreProfile>(i: usize) -> BaseExt<P> {
        BaseExt {
            containers: pick(&[15, 3, 7, 11, 31, 0, 20], i),
            slow_certifiers: false,
            forwarding: pick(&[0, 1, 2], i),
            sizes_enable: pick(&[true, false], i),
            mailbox: 0,
            reporting: pick(&[0, 4, 9, 12, 15], i),
            profile: PhantomData,
        }
    }

    /// Term lengths 1 to 5 and, for each, a lookahead inside, at and above it.
    fn term(i: usize) -> TermExt {
        TermExt {
            term: pick(&[0, 2, 5, 8, 12], i),
            lookahead: pick(&[0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f], i),
            handoff: pick(&[0, 128, 255], i),
        }
    }

    /// Degraded links in every input: active wherever the partition is
    /// connected and the configuration is not the quiet pair.
    fn network<P: CoreProfile>(i: usize, configurations: &[u8]) -> NetworkExt<P> {
        NetworkExt {
            partition: pick(&[0, 1, 2, 0, 3], i),
            degraded: 7,
            victim: pick(&[0, 1, 2, 3, 4, 5, 6, 7], i),
            configuration: pick(configurations, i),
            slow_certifiers: false,
            certify_target: pick(&[0, 1, 2], i),
            static_part_seed: u16::try_from(i).expect("a batch index fits"),
            certify_mode: pick(&[0, 2, 3, 1], i),
            profile: PhantomData,
        }
    }

    fn strategy(i: usize) -> StrategyExt {
        StrategyExt {
            fault_bound: pick(&[0, 2, 4, 6, 7], i),
            fault_rounds: pick(&[0, 1, 2, 3], i),
            strategy: pick(&[0, 6, 7], i),
        }
    }

    fn withhold(i: usize) -> WithholdExt {
        WithholdExt {
            draw: pick(&[0, 7, 3, 7, 5], i),
            view: pick(&[0, 1, 2, 3], i),
            target: pick(&[0, 1, 2], i),
        }
    }

    /// One low selector byte of a fault extension: `modes` steps through its
    /// mode selectors, and the bits above step through every value.
    fn selector(modes: &[u8], i: usize) -> u8 {
        pick(modes, i) | (u8::try_from(i % 32).expect("below 32") << 3)
    }

    fn knobs(i: usize) -> KnobsExt {
        KnobsExt {
            raw: [
                pick(&[0, 10, 11, 12, 13, 14, 15], i) | (pick(&[0, 1, 2, 3], i) << 4),
                u8::try_from(i).expect("a batch index fits"),
                u8::try_from(i * 7 % 256).expect("a byte"),
                u8::try_from(i * 13 % 256).expect("a byte"),
            ],
        }
    }

    fn congestion(i: usize) -> CongestionExt {
        CongestionExt {
            raw: [
                selector(&[0, 4, 5, 6, 7], i),
                u8::try_from(i * 3 % 256).unwrap(),
            ],
        }
    }

    fn hetero(i: usize) -> HeteroExt {
        HeteroExt {
            raw: [selector(&[0, 4, 5, 6, 7], i + 1), u8::try_from(i).unwrap()],
        }
    }

    fn channel_cut(i: usize) -> ChannelCutExt {
        ChannelCutExt {
            raw: [
                selector(&[0, 4, 5, 6, 7], i + 2),
                u8::try_from(i * 11 % 256).unwrap(),
            ],
        }
    }

    fn storage_io(i: usize) -> StorageIoExt {
        StorageIoExt {
            raw: [
                selector(&[0, 4, 5, 6, 7], i + i / 5 + 3),
                u8::try_from(i * 5 % 256).unwrap(),
            ],
        }
    }

    /// Profile bytes that step through every mode, half of them with a profile.
    fn fault_profile(i: usize) -> FaultProfileExt {
        FaultProfileExt {
            raw: [
                u8::try_from((i * 29) % 256).expect("a byte"),
                u8::try_from((i * 7) % 256).expect("a byte"),
            ],
        }
    }

    fn tape(i: usize) -> Vec<u8> {
        vec![u8::try_from(i).expect("a batch index fits"); MIN_TAPE_LEN]
    }

    /// Four nodes, five and six nodes, and four correct nodes; no quiet pair.
    const STANDARD_CONFIGURATIONS: &[u8] = &[0, 12, 13, 15];

    fn standard(i: usize) -> catalog::Standard {
        (
            base(i),
            term(i),
            network::<StandardN4>(i, STANDARD_CONFIGURATIONS),
            strategy(i),
            withhold(i),
            knobs(i),
            congestion(i),
            hetero(i),
            channel_cut(i),
            fault_profile(i),
            storage_io(i),
        )
    }

    /// A plan slot whose bytes step through every value.
    fn slot(i: usize) -> [u8; PLAN_SLOT_BYTES] {
        std::array::from_fn(|byte| u8::try_from((i * 37 + byte * 11) % 256).expect("a byte"))
    }

    /// Seven nodes with two faults, five and six nodes, seven nodes with one
    /// fault, and seven correct nodes; no quiet pair.
    const N7_CONFIGURATIONS: &[u8] = &[0, 10, 11, 12, 14];

    /// Four nodes with one fault and four correct nodes.
    const VRF_CONFIGURATIONS: &[u8] = &[0, 14];

    /// The bytes of an unframed input: every byte steps through its values.
    fn raw(i: usize) -> Vec<u8> {
        (0..160)
            .map(|byte| u8::try_from((i * 31 + byte * 7) % 256).expect("a byte"))
            .collect()
    }

    /// The structured batch of `target`.
    fn batch(name: &str) -> Vec<Vec<u8>> {
        (0..BATCH)
            .map(|i| match name {
                "exp_simplex_cert_mock_attributable_n7_audit" => FramedInput {
                    extensions: (
                        base::<StandardN7>(i),
                        term(i),
                        network::<StandardN7>(i, N7_CONFIGURATIONS),
                        strategy(i),
                        withhold(i),
                        RejectCertExt {
                            reject_cert: pick(&[true, false, true], i),
                        },
                        knobs(i),
                        congestion(i),
                        hetero(i),
                        channel_cut(i),
                        fault_profile(i),
                        storage_io(i),
                    ),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock" => FramedInput {
                    extensions: standard(i),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_clog" => SlottedFramedInput {
                    extensions: standard(i),
                    plan: ClogExt::decode_slot(&slot(i)),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_slow" => SlottedFramedInput {
                    extensions: standard(i),
                    plan: SlowExt::decode_slot(&slot(i)),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_compound" => SlottedFramedInput {
                    extensions: standard(i),
                    plan: CompoundExt::decode_slot(&slot(i)),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_chaos" | "exp_simplex_cert_mock_chaos_hosts" => {
                    FramedInput {
                        extensions: (
                            base::<StandardN4>(i),
                            term(i),
                            knobs(i),
                            congestion(i),
                            hetero(i),
                            channel_cut(i),
                            storage_io(i),
                            fault_profile(i),
                        ),
                        tape: tape(i),
                    }
                    .encode()
                }
                "exp_simplex_bls12381_vrf_audit" => FramedInput {
                    extensions: (
                        base::<LowCapVrfN4>(i),
                        term(i),
                        network::<LowCapVrfN4>(i, VRF_CONFIGURATIONS),
                        strategy(i),
                        withhold(i),
                        knobs(i),
                        congestion(i),
                        hetero(i),
                        channel_cut(i),
                        fault_profile(i),
                    ),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_bls12381_vrf_chaos" => FramedInput {
                    extensions: (
                        base::<LowCapVrfN4>(i),
                        term(i),
                        knobs(i),
                        congestion(i),
                        hetero(i),
                        channel_cut(i),
                        storage_io(i),
                        fault_profile(i),
                    ),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_twins_mutator" => FramedInput {
                    extensions: (
                        base::<StandardN4>(i),
                        term(i),
                        strategy(i),
                        knobs(i),
                        congestion(i),
                        hetero(i),
                        channel_cut(i),
                    ),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_byzzfuzz" => FramedInput {
                    extensions: (base::<StandardN4>(i), term(i)),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_floor_audit"
                | "exp_simplex_cert_mock_gray_failure"
                | "exp_simplex_cert_mock_rollback"
                | "exp_simplex_ed25519_release_restart" => raw(i),
                other => panic!("no batch for {other}"),
            })
            .collect()
    }

    fn decode_report(target: &Target, inputs: &[Vec<u8>]) -> CampaignReport {
        audit::audit_inputs(
            target,
            audit::Mode::Decode,
            inputs.iter().map(Vec::as_slice),
        )
    }

    /// The campaign manifest schedules and configures every target of this
    /// tool, gates each joint profile, and lists every other fuzz target of
    /// the package as unaudited.
    #[test]
    fn the_campaign_manifest_covers_every_target() {
        use commonware_consensus_fuzz_core::campaign_gate::{CAMPAIGN_MANIFEST, Manifest};
        let manifest = Manifest::parse(CAMPAIGN_MANIFEST).unwrap();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz_targets");
        let mut fuzz_targets: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|file| file.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
            .map(|path| path.file_stem().unwrap().to_string_lossy().into_owned())
            .collect();
        fuzz_targets.sort();
        let fuzz_targets: Vec<&str> = fuzz_targets.iter().map(String::as_str).collect();
        let targets: Vec<&str> = TARGETS.iter().map(|target| target.profile.target).collect();
        let joints: Vec<&str> = JOINTS.iter().map(|joint| joint.target).collect();
        let problems = manifest.suite_problems("simplex", &fuzz_targets, &targets, &joints);
        assert!(problems.is_empty(), "{problems:#?}");
    }

    #[test]
    fn every_profile_names_a_target_and_distinct_labels() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        let mut names = BTreeSet::new();
        for target in &TARGETS {
            let profile = &target.profile;
            assert!(names.insert(profile.target), "{} twice", profile.target);
            let file = PathBuf::from(manifest)
                .join("fuzz_targets")
                .join(format!("{}.rs", profile.target));
            assert!(file.is_file(), "{} is not a fuzz target", profile.target);
            let required = profile.required(audit::Mode::Execute);
            let distinct: BTreeSet<_> = required.iter().collect();
            assert_eq!(distinct.len(), required.len(), "{}", profile.target);
        }
    }

    /// A target whose execute profile requires the checked verdict has a
    /// liveness floor of 1 to 100 percent, and no other target has one.
    #[test]
    fn a_target_has_a_floor_exactly_when_it_checks_liveness() {
        for target in &TARGETS {
            assert_eq!(target.profile.validate_floor(), Ok(()));
        }
    }

    /// Every decode profile is reachable: a batch whose fields step through
    /// their selectors reaches every label it requires.
    #[test]
    fn every_decode_profile_passes_on_a_structured_batch() {
        for target in &TARGETS {
            let name = target.profile.target;
            let report = decode_report(target, &batch(name));
            assert_eq!(report.runs, BATCH as u64);
            assert_eq!(report.short_inputs, 0, "{name}");
            assert_eq!(
                report.check_gate(target.profile.decode_required),
                Ok(()),
                "{name}: {}",
                report.format_text(target.profile.decode_required)
            );
        }
    }

    /// The empty input decodes to the mild defaults: four nodes (seven for the
    /// seven-node audit) under single-view terms that wait for certification,
    /// with nothing armed; the BLS12-381 VRF audit target runs one fault on
    /// a connected network under its dynamic elector, and both VRF targets
    /// forward nothing. The gate names every other required label. The
    /// gray-failure target draws the term and the handoff of every input from
    /// its stream, and four honest validators for the empty input.
    #[test]
    fn the_empty_input_misses_every_label_beyond_the_mild_defaults() {
        let standard_missing: Vec<&str> = STANDARD_DECODE
            .iter()
            .copied()
            .filter(|label| ![mode::N4, mode::HANDOFF_WAIT].contains(label))
            .collect();
        let with = |extra: &[&'static str]| -> Vec<&'static str> {
            let mut missing = standard_missing.clone();
            missing.extend_from_slice(extra);
            missing
        };
        let except = |labels: &[&'static str], reached: &[&str]| -> Vec<&'static str> {
            labels
                .iter()
                .copied()
                .filter(|label| !reached.contains(label))
                .collect()
        };
        let cases: [(&str, Vec<&str>); 8] = [
            (
                "exp_simplex_cert_mock_attributable_n7_audit",
                N7_DECODE[1..].to_vec(),
            ),
            (
                "exp_simplex_bls12381_vrf_audit",
                except(
                    VRF_AUDIT_DECODE,
                    &[
                        mode::N4,
                        mode::F1,
                        mode::HANDOFF_WAIT,
                        mode::PARTITION_CONNECTED,
                        exact::ELECTOR_DYNAMIC,
                    ],
                ),
            ),
            (
                "exp_simplex_bls12381_vrf_chaos",
                except(
                    VRF_CHAOS_DECODE,
                    &[mode::HANDOFF_WAIT, mode::FORWARDING_DISABLED],
                ),
            ),
            ("exp_simplex_cert_mock", standard_missing.clone()),
            ("exp_simplex_cert_mock_clog", with(&[fault::CLOG_ACTIVE])),
            ("exp_simplex_cert_mock_slow", with(&[fault::SLOW_ACTIVE])),
            (
                "exp_simplex_cert_mock_compound",
                with(&[fault::CLOG_ACTIVE, fault::SLOW_ACTIVE]),
            ),
            ("exp_simplex_cert_mock_chaos", CHAOS_DECODE[1..].to_vec()),
        ];
        assert_eq!(N7_DECODE[0], mode::N7);
        assert_eq!(CHAOS_DECODE[0], mode::HANDOFF_WAIT);
        for (name, missing) in cases {
            let target = target(name);
            let report = decode_report(target, &[Vec::new()]);
            assert_eq!(report.empty_inputs, 1);
            assert_eq!(
                report.check_gate(target.profile.decode_required),
                Err(missing),
                "{name}"
            );
        }
        let n7 = decode_report(
            target("exp_simplex_cert_mock_attributable_n7_audit"),
            &[Vec::new()],
        )
        .missing(N7_DECODE);
        assert!(n7.contains(&mode::REJECT_CERT_ARMED));
        assert!(n7.contains(&mode::WITHHOLD_ACTIVE));
        let gray = target("exp_simplex_cert_mock_gray_failure");
        let report = decode_report(gray, &[Vec::new()]);
        assert_eq!(report.empty_inputs, 1);
        let reached = |labels: &[&str]| {
            labels
                .iter()
                .filter(|label| report.runs_reached.contains_key(**label))
                .count()
        };
        assert_eq!(reached(&[mode::N4]), 1);
        assert_eq!(reached(&[mode::N5, mode::N6, mode::N7]), 0);
        assert_eq!(reached(&[mode::TERM_1, mode::TERM_MULTI]), 1);
        assert_eq!(
            reached(&[mode::HANDOFF_WAIT, mode::HANDOFF_STAGE, mode::HANDOFF_VOTE]),
            1
        );
    }

    /// Writes `inputs` into a fresh directory named for `name`.
    fn corpus(name: &str, inputs: &[Vec<u8>]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("reach-audit-simplex-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (index, input) in inputs.iter().enumerate() {
            fs::write(dir.join(format!("seed-{index:02}")), input).unwrap();
        }
        dir
    }

    fn run(args: &[&str]) -> (i32, String) {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        let mut out = Vec::new();
        let code = audit::run(&args, &TARGETS, &mut out, &mut Vec::new());
        (code, String::from_utf8(out).unwrap())
    }

    /// The command line of the tool: the target list, and a JSON decode
    /// audit of a corpus directory whose gate passes on the structured batch
    /// and fails on the empty input.
    #[test]
    fn the_command_line_lists_targets_and_audits_a_corpus() {
        let (code, out) = run(&["--list-targets"]);
        assert_eq!(code, audit::EXIT_OK);
        for target in &TARGETS {
            assert!(out.contains(target.profile.target), "{out}");
        }
        let name = "exp_simplex_cert_mock_clog";
        let dir = corpus("batch", &batch(name));
        let path = dir.to_str().unwrap();
        let (code, out) = run(&[
            "--target",
            name,
            "--corpus",
            path,
            "--mode",
            "decode",
            "--json",
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_OK, "{out}");
        assert!(
            out.starts_with(&format!("{{\"target\":\"{name}\",\"runs\":{BATCH},")),
            "{out}"
        );
        assert!(out.ends_with(",\"missing\":[]}\n"), "{out}");
        fs::remove_dir_all(&dir).unwrap();

        let dir = corpus("empty", &[Vec::new()]);
        let (code, out) = run(&[
            "--target",
            name,
            "--corpus",
            dir.to_str().unwrap(),
            "--json",
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_GATE);
        assert!(out.contains("\"missing\":[\"mode_n5\","), "{out}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A chaos episode cuts only the three P2P channels, so no chaos input
    /// records a cut of the block relay, also where its extension selects one.
    #[test]
    fn the_chaos_decoder_records_no_block_relay_cut() {
        let name = "exp_simplex_cert_mock_chaos";
        let inputs = batch(name);
        assert!(
            inputs.iter().any(|data| {
                decode_input::<ChaosInput>(data)
                    .expect("decodes")
                    .into_fuzz_input()
                    .channel_cut
                    .cuts_block_relay()
            }),
            "the batch selects a block-relay cut"
        );
        let report = decode_report(target(name), &inputs);
        assert!(report.runs_reached.contains_key(fault::CHANNEL_CUT_TEMP));
        assert!(
            !report
                .runs_reached
                .contains_key(fault::CHANNEL_CUT_BLOCK_RELAY)
        );
    }

    /// Every profiled entry restarts the counts of its run, so a run's labels
    /// never carry over to the next input on the thread.
    #[test]
    fn every_entry_starts_its_own_counts() {
        const STALE: &str = "stale_label_of_an_earlier_run";
        for target in &TARGETS {
            commonware_consensus_fuzz_core::reach::reset();
            commonware_consensus_fuzz_core::reach::record(STALE);
            (target.execute)(&[]);
            assert_eq!(
                commonware_consensus_fuzz_core::reach::count(STALE),
                0,
                "{}",
                target.profile.target
            );
        }
    }

    /// The labels a runner records before its run are those decode mode
    /// records, on the empty input of the standard target.
    #[test]
    fn execute_mode_records_the_decode_labels() {
        let target = target("exp_simplex_cert_mock");
        let (decoded, _) = audit::run_one(target, audit::Mode::Decode, &[]);
        let (executed, _) = audit::run_one(target, audit::Mode::Execute, &[]);
        for label in decoded.keys() {
            assert!(executed.contains_key(label), "{label}: {executed:?}");
        }
        assert!(
            executed.contains_key(oracle::SAFETY_MEASURED),
            "{executed:?}"
        );
    }

    /// The profile bytes that select `profile`.
    fn profile_ext(profile: Profile) -> FaultProfileExt {
        (0..=u8::MAX)
            .map(|byte| FaultProfileExt { raw: [byte, 0] })
            .find(|ext| ext.profile() == profile)
            .expect("a byte selects every profile")
    }

    /// Decode mode records the families a fault profile arms, as its runner
    /// records them before the run: a gray failure and clogs on a mild
    /// standard input, which the run then records too, and a rollback and
    /// clogs on a mild chaos input.
    #[test]
    fn decode_mode_records_the_families_of_a_fault_profile() {
        let mut extensions = <catalog::Standard as ConfigTuple>::mild_default();
        extensions.9 = profile_ext(Profile::GrayAndClog);
        let data = FramedInput {
            extensions,
            tape: tape(0),
        }
        .encode();
        let standard = target("exp_simplex_cert_mock");
        let (decoded, _) = audit::run_one(standard, audit::Mode::Decode, &data);
        for label in [fault::GRAY_FAILURE_ACTIVE, fault::CLOG_ACTIVE] {
            assert!(decoded.contains_key(label), "{label}: {decoded:?}");
        }
        let (executed, _) = audit::run_one(standard, audit::Mode::Execute, &data);
        for label in decoded.keys() {
            assert!(executed.contains_key(label), "{label}: {executed:?}");
        }

        let mut extensions = <catalog::Chaos as ConfigTuple>::mild_default();
        extensions.7 = profile_ext(Profile::RollbackAndClog);
        let data = FramedInput {
            extensions,
            tape: tape(0),
        }
        .encode();
        let (decoded, _) = audit::run_one(
            target("exp_simplex_cert_mock_chaos"),
            audit::Mode::Decode,
            &data,
        );
        for label in [fault::ROLLBACK_ACTIVE, fault::CLOG_ACTIVE] {
            assert!(decoded.contains_key(label), "{label}: {decoded:?}");
        }
    }

    /// The valid cells of `profile`, each as the sorted names of its values.
    fn valid_cells(profile: &'static JointProfile) -> BTreeSet<Vec<&'static str>> {
        JointWitnesses::new(profile)
            .cells()
            .into_iter()
            .filter(|cell| cell.excluded.is_none())
            .map(|cell| {
                let mut values = cell.values;
                values.sort_unstable();
                values
            })
            .collect()
    }

    /// The storage values of the fault schedule of `profile`: those beside
    /// the values of [`FAULT_SCHEDULE`].
    fn storage_schedules(profile: &JointProfile) -> Vec<&'static str> {
        profile
            .axes
            .iter()
            .find(|axis| axis.name == FAULT_SCHEDULE.name)
            .expect("a fault schedule")
            .values
            .iter()
            .map(|value| value.name)
            .filter(|name| {
                !FAULT_SCHEDULE
                    .values
                    .iter()
                    .any(|known| known.name == *name)
            })
            .collect()
    }

    /// The profiles are well formed, the standard and VRF audit profiles
    /// together have the valid cells of the Simplex mode space, the standard
    /// target's joint profile has the cells of the cyclic one, those of its
    /// committees and those of the storage plans of its fault schedule, the
    /// seven-node one adds two victims, and each joint names a profiled
    /// target.
    #[test]
    fn the_target_profiles_split_the_simplex_modes() {
        for profile in [&SIMPLEX_MODES, &CYCLIC_MODES, &DYNAMIC_MODES]
            .into_iter()
            .chain(JOINTS.iter().map(|joint| joint.profile))
        {
            assert_eq!(profile.validate(), Ok(()), "{}", profile.name);
        }
        let union: BTreeSet<_> = valid_cells(&CYCLIC_MODES)
            .union(&valid_cells(&DYNAMIC_MODES))
            .cloned()
            .collect();
        assert_eq!(valid_cells(&SIMPLEX_MODES), union);
        let storage = storage_schedules(&COMMITTEE_MODES);
        assert_eq!(storage, ["connected_io_error", "connected_io_restart"]);
        assert_eq!(
            storage_schedules(&N7_MODES),
            [storage.as_slice(), &["connected_two_victims"]].concat()
        );
        let committees = [N4.name, N5.name, N6.name];
        let added = |name: &&str| committees.contains(name) || storage.contains(name);
        let (with_added, without): (BTreeSet<_>, BTreeSet<_>) = valid_cells(&COMMITTEE_MODES)
            .into_iter()
            .partition(|cell| cell.iter().any(added));
        assert_eq!(without, valid_cells(&CYCLIC_MODES));
        assert!(with_added.iter().all(|cell| cell.len() == 2));
        for joint in &JOINTS {
            assert!(
                TARGETS
                    .iter()
                    .any(|target| target.profile.target == joint.target),
                "{}",
                joint.target
            );
        }
    }

    /// A value of the fault schedule holds on no run with another fault
    /// family, and a partition that heals on no run with a persistent cut; a
    /// value of the lookahead, the handoff or the knobs holds on no run of a
    /// heterogeneous plan. The persistent cut and the aggressive knob are the
    /// safety-only values.
    #[test]
    fn the_axis_values_hold_on_no_compound_run() {
        let holds =
            |value: &AxisValue, labels: &[&str]| value.holds(|label| labels.contains(&label));
        let schedules = [
            (&CONNECTED, mode::PARTITION_CONNECTED),
            (&PARTITION_THEN_HEAL, mode::PARTITION_STATIC),
            (&PARTITION_THEN_HEAL, mode::PARTITION_ADAPTIVE),
            (&PERSISTENT_CUT, fault::CHANNEL_CUT_PERSIST),
        ];
        for (value, label) in schedules {
            assert!(holds(value, &[label]), "{}", value.name);
            for other in [
                mode::DEGRADED_ACTIVE,
                mode::WITHHOLD_ACTIVE,
                mode::REJECT_CERT_ARMED,
                fault::HETERO_ACTIVE,
                fault::CONGESTION_TEMP,
                fault::CONGESTION_PERSIST,
                fault::CLOG_ACTIVE,
                fault::SLOW_ACTIVE,
                fault::CRASH_ACTIVE,
                fault::STORAGE_IO_ACTIVE,
                fault::GRAY_FAILURE_ACTIVE,
                fault::ROLLBACK_ACTIVE,
            ] {
                assert!(
                    !holds(value, &[label, other]),
                    "{} with {other}",
                    value.name
                );
            }
        }
        assert!(!holds(
            &CONNECTED,
            &[mode::PARTITION_CONNECTED, fault::CHANNEL_CUT_TEMP]
        ));
        assert!(!holds(
            &PARTITION_THEN_HEAL,
            &[mode::PARTITION_STATIC, fault::CHANNEL_CUT_PERSIST]
        ));
        assert!(holds(
            &PARTITION_THEN_HEAL,
            &[mode::PARTITION_STATIC, fault::CHANNEL_CUT_TEMP]
        ));
        for value in [
            LOOKAHEAD_ZERO,
            LOOKAHEAD_INSIDE,
            LOOKAHEAD_BOUNDARY,
            LOOKAHEAD_ABOVE,
            LOOKAHEAD_2,
            LOOKAHEAD_3,
            HANDOFF_WAIT,
            HANDOFF_STAGE_MODE,
            HANDOFF_VOTE_MODE,
            KNOBS_DEFAULT,
            KNOBS_LIVENESS_SAFE,
            KNOBS_AGGRESSIVE,
        ] {
            assert!(holds(&value, value.all), "{}", value.name);
            let hetero = [value.all, &[fault::HETERO_ACTIVE]].concat();
            assert!(!holds(&value, &hetero), "{}", value.name);
        }
        let safety_only: Vec<&str> = SIMPLEX_MODES
            .axes
            .iter()
            .flat_map(|axis| axis.values)
            .filter(|value| value.safety_only)
            .map(|value| value.name)
            .collect();
        assert_eq!(safety_only, ["persistent_cut", "knobs_aggressive"]);
    }

    /// Each storage value of the chaos and compound profiles holds on the
    /// plans of its mode alone, and those of I/O errors on no run of two
    /// victims or with a bit flip; a cut holds on a static or adaptive
    /// partition, and each stacked pair on every stack of both its axes. No
    /// value of the new profiles is safety-only beside those of the Simplex
    /// mode space.
    #[test]
    fn the_storage_and_compound_values_hold_on_their_runs() {
        let holds =
            |value: &AxisValue, labels: &[&str]| value.holds(|label| labels.contains(&label));
        let active = fault::STORAGE_IO_ACTIVE;
        let plans: [(&AxisValue, &[&str]); 4] = [
            (&STORAGE_OFF, &[]),
            (&STORAGE_IO_ERROR, &[active]),
            (&STORAGE_IO_ON_RESTART, &[active, STORAGE_IO_RESTART]),
            (&STORAGE_IO_BITFLIP, &[active, fault::STORAGE_IO_BITFLIP]),
        ];
        for (value, labels) in plans {
            for (other, other_labels) in plans {
                assert_eq!(
                    holds(value, other_labels),
                    value.name == other.name,
                    "{} on {labels:?}",
                    value.name
                );
            }
        }
        let (two, restart, flip) = (
            fault::STORAGE_IO_TWO_VICTIMS,
            STORAGE_IO_RESTART,
            fault::STORAGE_IO_BITFLIP,
        );
        let mixed: [&[&str]; 4] = [
            &[active, two],
            &[active, two, restart],
            &[active, restart, flip],
            &[active, two, restart, flip],
        ];
        for labels in mixed {
            for value in [&STORAGE_OFF, &STORAGE_IO_ERROR, &STORAGE_IO_ON_RESTART] {
                assert!(!holds(value, labels), "{} on {labels:?}", value.name);
            }
        }
        for partition in [mode::PARTITION_STATIC, mode::PARTITION_ADAPTIVE] {
            assert!(holds(&CUT, &[partition]));
        }
        assert!(!holds(&CUT, &[mode::PARTITION_CONNECTED]));
        let (clog, slow, cut) = (
            fault::CLOG_ACTIVE,
            fault::SLOW_ACTIVE,
            mode::PARTITION_STATIC,
        );
        let stacks: [&[&str]; 7] = [
            &[clog],
            &[slow],
            &[cut],
            &[clog, slow],
            &[clog, cut],
            &[slow, cut],
            &[clog, slow, cut],
        ];
        let pairs: [(&AxisValue, &[&str]); 3] = [
            (&CLOG_AND_SLOW, &[clog, slow]),
            (&CLOG_AND_CUT, &[clog, cut]),
            (&SLOW_AND_CUT, &[slow, cut]),
        ];
        for (value, pair) in pairs {
            for stack in stacks {
                assert_eq!(
                    holds(value, stack),
                    pair.iter().all(|label| stack.contains(label)),
                    "{} on {stack:?}",
                    value.name
                );
            }
        }
        assert_eq!(
            COMPOUND_MODES
                .extra
                .iter()
                .map(|cell| cell.values.iter().map(|value| value.name).collect())
                .collect::<Vec<Vec<_>>>(),
            [["clog_and_slow"], ["clog_and_cut"], ["slow_and_cut"]]
        );
        let safety_only: BTreeSet<&str> = JOINTS
            .iter()
            .flat_map(|joint| joint.profile.axes)
            .flat_map(|axis| axis.values)
            .filter(|value| value.safety_only)
            .map(|value| value.name)
            .collect();
        assert_eq!(
            safety_only,
            BTreeSet::from(["persistent_cut", "knobs_aggressive"])
        );
    }

    /// A storage run without a bit flip on each committee a storage plan runs
    /// on (four, five or six nodes with one fault, seven with one or two)
    /// takes exactly one storage value of each profile that draws the
    /// committee, and that value checks progress, as the runner does: a
    /// victim of I/O errors restarts, and so does one of a restart whose
    /// journal reads back (`standard_storage::keeps_progress`). A run with a
    /// bit flip takes none. On the standard and seven-node profiles a run
    /// takes no fault-schedule value with a partition, a channel cut or
    /// another fault family, which are those of [`CONNECTED_EXCLUDES`]; on
    /// the compound profile it keeps its storage value beside its clogs,
    /// slow links and cut.
    #[test]
    fn each_storage_run_takes_the_value_of_its_verdict() {
        use commonware_consensus_fuzz_core::storage_io::StorageIoMode;
        let others: BTreeSet<&str> = CONNECTED_EXCLUDES
            .iter()
            .copied()
            .filter(|label| *label != fault::STORAGE_IO_ACTIVE)
            .collect();
        assert_eq!(
            STORAGE_SCHEDULE_EXCLUDES
                .split_at(3)
                .1
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
            others
        );
        let axis = |profile: &'static JointProfile, name: &str| -> &'static [AxisValue] {
            profile
                .axes
                .iter()
                .find(|axis| axis.name == name)
                .expect("an axis")
                .values
        };
        let held = |values: &'static [AxisValue], labels: &[&str]| -> Vec<&'static AxisValue> {
            values
                .iter()
                .filter(|value| value.holds(|label| labels.contains(&label)))
                .collect()
        };
        let profiles = [
            (&COMMITTEE_MODES, FAULT_SCHEDULE.name),
            (&N7_MODES, FAULT_SCHEDULE.name),
            (&COMPOUND_MODES, "storage_io"),
        ];
        let committees: [(&[&str], u32, u32); 5] = [
            (&[mode::N4, mode::F1], 4, 1),
            (&[mode::N5, mode::F1], 5, 1),
            (&[mode::N6, mode::F1], 6, 1),
            (&[mode::N7, mode::F1], 7, 1),
            (&[mode::N7, mode::F2], 7, 2),
        ];
        let modes = [
            StorageIoMode::IoError,
            StorageIoMode::IoErrorOnRestart,
            StorageIoMode::Bitflip,
        ];
        let mut taken = BTreeSet::new();
        for (committee, n, faults) in committees {
            let mut runs: Vec<Vec<StorageIoMode>> = modes.iter().map(|mode| vec![*mode]).collect();
            if n == 7 && faults == 2 {
                for first in modes {
                    runs.extend(modes.iter().map(|second| vec![first, *second]));
                }
            }
            for victims in runs {
                let mut labels = vec![mode::PARTITION_CONNECTED, fault::STORAGE_IO_ACTIVE];
                labels.extend_from_slice(committee);
                if victims.len() == 2 {
                    labels.push(fault::STORAGE_IO_TWO_VICTIMS);
                }
                if victims.contains(&StorageIoMode::IoErrorOnRestart) {
                    labels.push(STORAGE_IO_RESTART);
                }
                let flips = victims.contains(&StorageIoMode::Bitflip);
                if flips {
                    labels.push(fault::STORAGE_IO_BITFLIP);
                }
                let safety_only = !crate::standard_storage::keeps_progress(n, faults, &[]);
                for (profile, name) in profiles {
                    if held(axis(profile, "committee"), &labels).is_empty() {
                        continue;
                    }
                    let values = axis(profile, name);
                    let run = held(values, &labels);
                    if flips {
                        assert!(run.is_empty(), "{}: {labels:?}", profile.name);
                        continue;
                    }
                    assert_eq!(run.len(), 1, "{}: {labels:?}", profile.name);
                    assert_eq!(
                        run[0].safety_only, safety_only,
                        "{} {}: {labels:?}",
                        profile.name, run[0].name
                    );
                    taken.insert((profile.name, run[0].name));
                    let confounded = [
                        fault::CHANNEL_CUT_TEMP,
                        fault::CHANNEL_CUT_PERSIST,
                        mode::DEGRADED_ACTIVE,
                        mode::WITHHOLD_ACTIVE,
                        fault::HETERO_ACTIVE,
                        fault::CONGESTION_PERSIST,
                        fault::CLOG_ACTIVE,
                        fault::SLOW_ACTIVE,
                        fault::GRAY_FAILURE_ACTIVE,
                        fault::ROLLBACK_ACTIVE,
                    ]
                    .map(|other| [labels.as_slice(), &[other]].concat());
                    let mut partitioned = labels.clone();
                    partitioned[0] = mode::PARTITION_STATIC;
                    for labels in confounded.iter().chain([&partitioned]) {
                        let kept = held(values, labels);
                        if name == FAULT_SCHEDULE.name {
                            assert!(kept.is_empty(), "{}: {labels:?}", profile.name);
                        } else if [
                            fault::CLOG_ACTIVE,
                            fault::SLOW_ACTIVE,
                            mode::PARTITION_STATIC,
                        ]
                        .iter()
                        .any(|label| labels.contains(label))
                        {
                            assert_eq!(kept, run, "{}: {labels:?}", profile.name);
                        }
                    }
                }
            }
        }
        for (profile, name) in profiles {
            let storage = if name == FAULT_SCHEDULE.name {
                storage_schedules(profile)
            } else {
                axis(profile, name)
                    .iter()
                    .map(|value| value.name)
                    .filter(|value| *value != STORAGE_OFF.name)
                    .collect()
            };
            for value in storage {
                assert!(
                    taken.contains(&(profile.name, value)),
                    "{} {value}",
                    profile.name
                );
            }
        }
    }

    /// The clog and slow-link targets require the progress-gap check in
    /// execute mode: a report of every other label they require fails the
    /// execute gate on it alone.
    #[test]
    fn the_clog_and_slow_targets_require_the_progress_gap_check() {
        for name in ["exp_simplex_cert_mock_clog", "exp_simplex_cert_mock_slow"] {
            let profile = &target(name).profile;
            let required = profile.required(audit::Mode::Execute);
            assert!(required.contains(&PROGRESS_GAPS_JUDGED), "{name}");
            let reached: BTreeMap<&'static str, u64> = required
                .iter()
                .filter(|label| **label != PROGRESS_GAPS_JUDGED)
                .map(|label| (*label, 1))
                .collect();
            let mut report = CampaignReport::new(name);
            report.record_run(0, None, &reached, &BTreeMap::new());
            assert_eq!(
                report.check_gate(&required),
                Err(vec![PROGRESS_GAPS_JUDGED]),
                "{name}"
            );
        }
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

    /// A decode audit of the standard covering seeds with `--joint` prints
    /// the committee matrix and fails the gate on cells it only decoded; it
    /// reaches every cell but those of the five- and six-node committees and
    /// of the storage plans of the fault schedule, which no covering seed
    /// takes. A target without a joint profile refuses the flag.
    #[test]
    fn the_joint_gate_fails_on_a_decoded_only_corpus() {
        let name = "exp_simplex_cert_mock";
        let seeds: Vec<Vec<u8>> = crate::seed_gen::covering_seeds()
            .into_iter()
            .filter(|seed| seed.target == name)
            .map(|seed| seed.data)
            .collect();
        let dir = corpus("joint", &seeds);
        let path = dir.to_str().unwrap();
        let (code, out, err) = run_joint(&[
            "--target",
            name,
            "--corpus",
            path,
            "--joint",
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_GATE, "{out}{err}");
        assert!(out.contains("joint: simplex_modes_committee\n"), "{out}");
        assert!(out.contains("pair term x lookahead:\n"), "{out}");
        assert!(out.contains(" DECODED-ONLY"), "{out}");
        let storage = storage_schedules(&COMMITTEE_MODES);
        let untaken = |name: &str| [N5.name, N6.name].contains(&name) || storage.contains(&name);
        for line in out.lines() {
            let Some((value, row)) = line
                .strip_prefix("  ")
                .and_then(|line| line.split_once(": "))
            else {
                continue;
            };
            for cell in row.split(" | ") {
                let other = cell.split(' ').next().unwrap_or_default();
                if !untaken(value) && !untaken(other) {
                    assert!(!cell.ends_with(" EMPTY"), "{line}");
                }
            }
        }
        assert!(out.contains("pair term x committee:\n"), "{out}");
        assert!(
            err.contains("joint gate failed, missing term_1 x lookahead_zero (decoded only), "),
            "{err}"
        );
        let missing = err
            .lines()
            .find_map(|line| line.split("joint gate failed, missing ").nth(1))
            .expect("a joint gate line");
        for cell in missing.split(", ") {
            assert!(
                cell.ends_with("(decoded only)")
                    || (cell.ends_with("(not reached)") && cell.split(' ').any(&untaken)),
                "{cell}"
            );
        }
        assert!(!err.contains("unwitnessed"), "{err}");
        let (code, _, err) = run_joint(&[
            "--target",
            "exp_simplex_cert_mock_clog",
            "--corpus",
            path,
            "--joint",
        ]);
        assert_eq!(code, audit::EXIT_USAGE);
        assert!(err.contains("has no joint profile"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The seed batch of the target named `name`, without the seeds a search
    /// picks ([`crate::seed_gen::unsearched_seeds`]).
    fn seeds(name: &str) -> Vec<Vec<u8>> {
        crate::seed_gen::unsearched_seeds(name, DEFAULT_COUNT)
    }

    /// Every decoder records what its runner records before the run: on the
    /// first seed of each target, every decode-mode label is an execute-mode
    /// label too.
    #[test]
    fn every_decoder_records_what_its_runner_records() {
        for target in &TARGETS {
            let name = target.profile.target;
            let seeds = seeds(name);
            let (decoded, _) = audit::run_one(target, audit::Mode::Decode, &seeds[0]);
            let (executed, _) = audit::run_one(target, audit::Mode::Execute, &seeds[0]);
            for label in decoded.keys() {
                assert!(
                    executed.contains_key(label),
                    "{name}: {label}: {executed:?}"
                );
            }
        }
    }

    /// The targets whose execute profile no test gates on a seed batch: the
    /// reach audit tool and fuzzing show their live reach.
    const UNGATED_EXECUTE: [&str; 1] = ["exp_simplex_ed25519_release_restart"];

    /// Every other execute profile is reachable: the target's seed batch
    /// without the seeds a search picks, executed in order until its runs
    /// reach every label the profile requires, passes the execute gate.
    #[commonware_macros::test_group("slow")]
    #[test]
    fn every_execute_profile_passes_on_its_seed_batch() {
        for name in UNGATED_EXECUTE {
            target(name);
        }
        for target in TARGETS
            .iter()
            .filter(|target| !UNGATED_EXECUTE.contains(&target.profile.target))
        {
            let name = target.profile.target;
            let required = target.profile.required(audit::Mode::Execute);
            let mut report = CampaignReport::new(name);
            for seed in seeds(name) {
                let (executed, byzantine) = audit::run_one(target, audit::Mode::Execute, &seed);
                report.record_run(
                    seed.len(),
                    target.profile.prefix_plus_min_tape(),
                    &executed,
                    &byzantine,
                );
                if report.missing(&required).is_empty() {
                    break;
                }
            }
            assert_eq!(
                report.check_gate(&required),
                Ok(()),
                "{name}: {}",
                report.format_text(&required)
            );
        }
    }
}
