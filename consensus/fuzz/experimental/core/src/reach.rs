//! Run-scoped counts of the honest events a fuzz configuration exists to reach:
//! handoff decisions an application took, votes at term starts on uncertified
//! parents, term-start children notarized over a single-certifier parent.
//!
//! The counts never gate a fuzz run. Smoke tests read them after a fixed input,
//! so a configuration that never arms what it samples fails there instead of
//! passing vacuously, and a fuzz entry point that holds a [`RunLog`] prints
//! them under `CONSENSUS_FUZZ_LOG`. They are kept apart from
//! [`crate::byzantine`], whose totals an honest run must keep at zero.
//!
//! The counts are thread-local, as the Byzantine ones are: the deterministic
//! runtime executes every task inline on the thread that started it.
//!
//! The standard activation labels ([`labels`]) name the input length class,
//! the effective modes, the armed fault plans and the end-of-run oracles of a
//! run. A runner records its modes once per run ([`record_fuzz_input_modes`])
//! and its oracle verdicts where it reaches them. A [`CampaignReport`] adds up
//! the counts of a batch of runs, and [`audit`] reads a corpus directory
//! through a target's decoder or its runner and checks the report against the
//! target's [`RequiredProfile`].

use crate::{
    BlockFilterChoice, CertifyChoice, FuzzInput, ReporterWiring, block_relay,
    channel_cut::ChannelCutPlan, framing::MIN_TAPE_LEN, hetero::HeteroPlan, knobs::KnobPlan,
    storage_io::StorageIoMode, strategy::StrategyChoice, utils::Partition,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, ViewDelta},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

thread_local! {
    static COUNTS: RefCell<BTreeMap<&'static str, u64>> = const { RefCell::new(BTreeMap::new()) };
}

/// Times `event` was reached on this thread since the last [`reset`].
pub fn count(event: &'static str) -> u64 {
    COUNTS.with(|counts| counts.borrow().get(event).copied().unwrap_or(0))
}

/// Every event's count on this thread since the last [`reset`].
pub fn snapshot() -> BTreeMap<&'static str, u64> {
    COUNTS.with(|counts| counts.borrow().clone())
}

/// Restart this thread's counts.
pub fn reset() {
    COUNTS.with(|counts| counts.borrow_mut().clear());
}

/// Count one occurrence of `event`.
pub fn record(event: &'static str) {
    COUNTS.with(|counts| *counts.borrow_mut().entry(event).or_insert(0) += 1);
}

/// The counts of one fuzz run: [`RunLog::start`] restarts this thread's counts,
/// and with `CONSENSUS_FUZZ_LOG` set the log prints every count the run reached
/// when it is dropped, after a pass or while a failure unwinds.
pub struct RunLog(());

impl RunLog {
    /// Restarts this thread's counts for a run that lasts as long as the log.
    pub fn start() -> Self {
        reset();
        Self(())
    }
}

impl Drop for RunLog {
    fn drop(&mut self) {
        if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
            eprintln!("reach: {:?}", snapshot());
        }
    }
}

/// The standard activation labels. A label is a [`record`] event like any
/// other, so a report lists it next to the domain-specific events of a run.
pub mod labels {
    /// The length class of an input, for a target whose framed input has the
    /// extensions of length `P` ([`input::class`]).
    pub mod input {
        /// The empty input.
        pub const EMPTY: &str = "input_empty";
        /// `1 <= len < P + MIN_TAPE_LEN`: the decoder completes the input.
        pub const SHORT: &str = "input_short";
        /// `len >= P + MIN_TAPE_LEN`: the decoder reads every byte literally.
        pub const NORMAL: &str = "input_normal";
        /// Every length class.
        pub const ALL: &[&str] = &[EMPTY, SHORT, NORMAL];

        /// The class of an input of `len` bytes, for a target whose
        /// extensions and shortest tape take `prefix_plus_min_tape` bytes;
        /// [`NORMAL`] for every non-empty input of a target with no fixed
        /// prefix (`None`).
        pub const fn class(len: usize, prefix_plus_min_tape: Option<usize>) -> &'static str {
            match prefix_plus_min_tape {
                _ if len == 0 => EMPTY,
                Some(threshold) if len < threshold => SHORT,
                _ => NORMAL,
            }
        }
    }

    /// The effective modes of a run, after its decoder and its runner
    /// normalized the input.
    pub mod mode {
        pub const N4: &str = "mode_n4";
        pub const N5: &str = "mode_n5";
        pub const N6: &str = "mode_n6";
        pub const N7: &str = "mode_n7";
        pub const F0: &str = "mode_f0";
        pub const F1: &str = "mode_f1";
        pub const F2: &str = "mode_f2";
        pub const HANDOFF_WAIT: &str = "mode_handoff_wait";
        pub const HANDOFF_STAGE: &str = "mode_handoff_stage";
        pub const HANDOFF_VOTE: &str = "mode_handoff_vote";
        /// The applications answer each handoff request with a fresh draw.
        pub const HANDOFF_PER_REQUEST: &str = "mode_handoff_per_request";
        pub const TERM_1: &str = "mode_term_1";
        pub const TERM_MULTI: &str = "mode_term_multi";
        /// No lookahead, which every single-view term has.
        pub const LOOKAHEAD_ZERO: &str = "mode_lookahead_zero";
        /// A lookahead of at least one view and below the term length.
        pub const LOOKAHEAD_INSIDE: &str = "mode_lookahead_inside";
        /// A lookahead equal to the term length.
        pub const LOOKAHEAD_BOUNDARY: &str = "mode_lookahead_boundary";
        /// A lookahead above the term length.
        pub const LOOKAHEAD_ABOVE: &str = "mode_lookahead_above";
        pub const PARTITION_CONNECTED: &str = "mode_partition_connected";
        pub const PARTITION_STATIC: &str = "mode_partition_static";
        pub const PARTITION_ADAPTIVE: &str = "mode_partition_adaptive";
        /// The run has degraded links.
        pub const DEGRADED_ACTIVE: &str = "mode_degraded_active";
        pub const DEGRADED_VICTIM_1: &str = "mode_degraded_victim_1";
        pub const DEGRADED_VICTIM_2: &str = "mode_degraded_victim_2";
        pub const DEGRADED_VICTIM_3: &str = "mode_degraded_victim_3";
        pub const DEGRADED_VICTIM_4: &str = "mode_degraded_victim_4";
        pub const DEGRADED_VICTIM_5: &str = "mode_degraded_victim_5";
        pub const DEGRADED_VICTIM_6: &str = "mode_degraded_victim_6";
        pub const FORWARDING_DISABLED: &str = "mode_forwarding_disabled";
        pub const FORWARDING_SILENT_VOTERS: &str = "mode_forwarding_silent_voters";
        pub const FORWARDING_SILENT_LEADER: &str = "mode_forwarding_silent_leader";
        pub const CERTIFY_ALWAYS: &str = "mode_certify_always";
        pub const CERTIFY_PENDING: &str = "mode_certify_pending";
        pub const CERTIFY_CANCEL: &str = "mode_certify_cancel";
        /// A block is withheld from one recipient.
        pub const WITHHOLD_ACTIVE: &str = "mode_withhold_active";
        /// A size plan with a fuzzed store or buffer size is armed for the
        /// run ([`crate::sizes::arm`]).
        pub const SIZES_ARMED: &str = "mode_sizes_armed";
        pub const REPORTING_NON_SOLO: &str = "mode_reporting_non_solo";
        /// Every correct validator rejects certification of one view.
        pub const REJECT_CERT_ARMED: &str = "mode_reject_cert_armed";
        pub const STRATEGY_SMALL: &str = "mode_strategy_small";
        pub const STRATEGY_FUTURE: &str = "mode_strategy_future";
        pub const STRATEGY_ANY: &str = "mode_strategy_any";
        pub const STRATEGY_HEADER: &str = "mode_strategy_header";
        /// Every mode label.
        pub const ALL: &[&str] = &[
            N4,
            N5,
            N6,
            N7,
            F0,
            F1,
            F2,
            HANDOFF_WAIT,
            HANDOFF_STAGE,
            HANDOFF_VOTE,
            HANDOFF_PER_REQUEST,
            TERM_1,
            TERM_MULTI,
            LOOKAHEAD_ZERO,
            LOOKAHEAD_INSIDE,
            LOOKAHEAD_BOUNDARY,
            LOOKAHEAD_ABOVE,
            PARTITION_CONNECTED,
            PARTITION_STATIC,
            PARTITION_ADAPTIVE,
            DEGRADED_ACTIVE,
            DEGRADED_VICTIM_1,
            DEGRADED_VICTIM_2,
            DEGRADED_VICTIM_3,
            DEGRADED_VICTIM_4,
            DEGRADED_VICTIM_5,
            DEGRADED_VICTIM_6,
            FORWARDING_DISABLED,
            FORWARDING_SILENT_VOTERS,
            FORWARDING_SILENT_LEADER,
            CERTIFY_ALWAYS,
            CERTIFY_PENDING,
            CERTIFY_CANCEL,
            WITHHOLD_ACTIVE,
            SIZES_ARMED,
            REPORTING_NON_SOLO,
            REJECT_CERT_ARMED,
            STRATEGY_SMALL,
            STRATEGY_FUTURE,
            STRATEGY_ANY,
            STRATEGY_HEADER,
        ];

        /// The label of a committee of `n` nodes, if it has one.
        pub const fn committee(n: u32) -> Option<&'static str> {
            match n {
                4 => Some(N4),
                5 => Some(N5),
                6 => Some(N6),
                7 => Some(N7),
                _ => None,
            }
        }

        /// The label of `faults` Byzantine nodes, if it has one.
        pub const fn faults(faults: u32) -> Option<&'static str> {
            match faults {
                0 => Some(F0),
                1 => Some(F1),
                2 => Some(F2),
                _ => None,
            }
        }

        /// The label of the degraded victim at index `victim`, if it has one.
        pub const fn degraded_victim(victim: usize) -> Option<&'static str> {
            match victim {
                1 => Some(DEGRADED_VICTIM_1),
                2 => Some(DEGRADED_VICTIM_2),
                3 => Some(DEGRADED_VICTIM_3),
                4 => Some(DEGRADED_VICTIM_4),
                5 => Some(DEGRADED_VICTIM_5),
                6 => Some(DEGRADED_VICTIM_6),
                _ => None,
            }
        }
    }

    /// The fault plans armed for a run. A mild or empty plan records nothing.
    pub mod fault {
        pub const CLOG_ACTIVE: &str = "fault_clog_active";
        pub const SLOW_ACTIVE: &str = "fault_slow_active";
        pub const CRASH_ACTIVE: &str = "fault_crash_active";
        pub const TORN_CRASH_ACTIVE: &str = "fault_torn_crash_active";
        /// A single-node tear left a random byte in a blob's crash image
        /// ([`crate::single_node_tear::TearWriteMode::Garbage`]).
        pub const TORN_GARBAGE: &str = "fault_torn_garbage";
        /// Changed engine knobs, every one liveness-safe.
        pub const KNOBS_SAFE: &str = "fault_knobs_safe";
        /// At least one aggressive engine knob: the run checks safety only.
        pub const KNOBS_AGGRESSIVE: &str = "fault_knobs_aggressive";
        pub const CONGESTION_TEMP: &str = "fault_congestion_temp";
        pub const CONGESTION_PERSIST: &str = "fault_congestion_persist";
        pub const UNCLOG_BURST: &str = "fault_unclog_burst";
        pub const HETERO_ACTIVE: &str = "fault_hetero_active";
        pub const VERIFY_DELAY_ACTIVE: &str = "fault_verify_delay_active";
        pub const CHANNEL_CUT_TEMP: &str = "fault_channel_cut_temp";
        pub const CHANNEL_CUT_PERSIST: &str = "fault_channel_cut_persist";
        pub const CHANNEL_CUT_BLOCK_RELAY: &str = "fault_channel_cut_block_relay";
        pub const STORAGE_IO_ACTIVE: &str = "fault_storage_io_active";
        pub const STORAGE_IO_BITFLIP: &str = "fault_storage_io_bitflip";
        /// A second storage victim with a plan of its own
        /// ([`crate::storage_io::StorageIoPlan::draw_second`]).
        pub const STORAGE_IO_TWO_VICTIMS: &str = "fault_storage_io_two_victims";
        pub const GRAY_FAILURE_ACTIVE: &str = "fault_gray_failure_active";
        pub const ROLLBACK_ACTIVE: &str = "fault_rollback_active";
        /// One storage operation a storage-latency plan delayed ([`crate::storage_latency`]).
        pub const STORAGE_LATENCY_ACTIVE: &str = "fault_storage_latency_active";
        /// One engine timer a late-timer plan delayed ([`crate::late_timers`]).
        pub const LATE_TIMER_ACTIVE: &str = "fault_late_timer_active";
        /// Every fault label.
        pub const ALL: &[&str] = &[
            CLOG_ACTIVE,
            SLOW_ACTIVE,
            CRASH_ACTIVE,
            TORN_CRASH_ACTIVE,
            TORN_GARBAGE,
            KNOBS_SAFE,
            KNOBS_AGGRESSIVE,
            CONGESTION_TEMP,
            CONGESTION_PERSIST,
            UNCLOG_BURST,
            HETERO_ACTIVE,
            VERIFY_DELAY_ACTIVE,
            CHANNEL_CUT_TEMP,
            CHANNEL_CUT_PERSIST,
            CHANNEL_CUT_BLOCK_RELAY,
            STORAGE_IO_ACTIVE,
            STORAGE_IO_BITFLIP,
            STORAGE_IO_TWO_VICTIMS,
            GRAY_FAILURE_ACTIVE,
            ROLLBACK_ACTIVE,
            STORAGE_LATENCY_ACTIVE,
            LATE_TIMER_ACTIVE,
        ];
    }

    /// The end-of-run oracles a run reached.
    pub mod oracle {
        /// The end-of-run safety checks ran.
        pub const SAFETY_MEASURED: &str = "oracle_safety_measured";
        /// The run had to make progress, and its progress was judged.
        pub const LIVENESS_CHECKED: &str = "oracle_liveness_checked";
        /// The run checks safety only.
        pub const LIVENESS_SAFETY_ONLY: &str = "oracle_liveness_safety_only";
        /// The run had to make progress, but no node could be measured.
        pub const LIVENESS_UNMEASURED: &str = "oracle_liveness_unmeasured";
        /// The run was checked as a quiet one, with no nullification.
        pub const QUIET_CHECKED: &str = "oracle_quiet_checked";
        /// A run whose committee exceeds the fault bound checked the local
        /// rules of its honest engines.
        pub const INVALID_COMMITTEE_LOCAL_CHECKED: &str = "oracle_invalid_committee_local_checked";
        /// Every oracle label.
        pub const ALL: &[&str] = &[
            SAFETY_MEASURED,
            LIVENESS_CHECKED,
            LIVENESS_SAFETY_ONLY,
            LIVENESS_UNMEASURED,
            QUIET_CHECKED,
            INVALID_COMMITTEE_LOCAL_CHECKED,
        ];
    }

    /// The values of a run that the mode labels class but do not name: the
    /// effective term length, the effective lookahead and the elector kind.
    /// A reach audit records them beside the labels its runner records
    /// ([`super::record_audit_modes`]), from the decoded input and the
    /// target's scheme; a fuzz run records none of them.
    pub mod audit {
        pub const TERM_1: &str = "audit_term_1";
        pub const TERM_2: &str = "audit_term_2";
        pub const TERM_3: &str = "audit_term_3";
        pub const TERM_4: &str = "audit_term_4";
        pub const TERM_5: &str = "audit_term_5";
        pub const LOOKAHEAD_0: &str = "audit_lookahead_0";
        pub const LOOKAHEAD_1: &str = "audit_lookahead_1";
        pub const LOOKAHEAD_2: &str = "audit_lookahead_2";
        pub const LOOKAHEAD_3: &str = "audit_lookahead_3";
        pub const LOOKAHEAD_4: &str = "audit_lookahead_4";
        pub const LOOKAHEAD_5: &str = "audit_lookahead_5";
        pub const LOOKAHEAD_6: &str = "audit_lookahead_6";
        pub const LOOKAHEAD_7: &str = "audit_lookahead_7";
        pub const ELECTOR_CYCLIC: &str = "audit_elector_cyclic";
        pub const ELECTOR_DYNAMIC: &str = "audit_elector_dynamic";
        pub const ELECTOR_SCHEDULED_NON_CYCLIC: &str = "audit_elector_scheduled_non_cyclic";
        /// Every audit label.
        pub const ALL: &[&str] = &[
            TERM_1,
            TERM_2,
            TERM_3,
            TERM_4,
            TERM_5,
            LOOKAHEAD_0,
            LOOKAHEAD_1,
            LOOKAHEAD_2,
            LOOKAHEAD_3,
            LOOKAHEAD_4,
            LOOKAHEAD_5,
            LOOKAHEAD_6,
            LOOKAHEAD_7,
            ELECTOR_CYCLIC,
            ELECTOR_DYNAMIC,
            ELECTOR_SCHEDULED_NON_CYCLIC,
        ];

        /// The label of a term of `views` views, if it has one.
        pub const fn term(views: u64) -> Option<&'static str> {
            match views {
                1 => Some(TERM_1),
                2 => Some(TERM_2),
                3 => Some(TERM_3),
                4 => Some(TERM_4),
                5 => Some(TERM_5),
                _ => None,
            }
        }

        /// The label of a lookahead of `views` views, if it has one.
        pub const fn lookahead(views: u64) -> Option<&'static str> {
            match views {
                0 => Some(LOOKAHEAD_0),
                1 => Some(LOOKAHEAD_1),
                2 => Some(LOOKAHEAD_2),
                3 => Some(LOOKAHEAD_3),
                4 => Some(LOOKAHEAD_4),
                5 => Some(LOOKAHEAD_5),
                6 => Some(LOOKAHEAD_6),
                7 => Some(LOOKAHEAD_7),
                _ => None,
            }
        }

        /// The label of an elector of kind `kind`.
        pub const fn elector(kind: crate::mode_liveness::ElectorKind) -> &'static str {
            use crate::mode_liveness::ElectorKind;
            match kind {
                ElectorKind::Cyclic => ELECTOR_CYCLIC,
                ElectorKind::Dynamic => ELECTOR_DYNAMIC,
                ElectorKind::ScheduledNonCyclic => ELECTOR_SCHEDULED_NON_CYCLIC,
            }
        }
    }
}

/// Records the [`labels::audit`] labels of a run under the effective term
/// length `term_length`, the lookahead `optimistic_views` and an elector of
/// kind `elector`. A single-view term has no lookahead, as in
/// [`record_term_and_lookahead`].
pub fn record_audit_modes(
    term_length: TermLength,
    optimistic_views: ViewDelta,
    elector: crate::mode_liveness::ElectorKind,
) {
    use labels::audit;
    let term = term_length.get();
    if let Some(label) = audit::term(term) {
        record(label);
    }
    let lookahead = if term == 1 { 0 } else { optimistic_views.get() };
    if let Some(label) = audit::lookahead(lookahead) {
        record(label);
    }
    record(audit::elector(elector));
}

/// Records the modes and the fault plans that `input` carries, for a run under
/// the effective term length `term_length`, once per run: after the runner
/// armed its per-request handoff answers ([`block_relay::per_request_armed`])
/// and its size plan ([`crate::sizes::current`]) and fixed every field it
/// pins. `reject_cert` says whether every correct validator rejects
/// certification of one view.
///
/// A storage plan records its second victim and plan when the committee draws
/// one ([`crate::storage_io::StorageIoPlan::draw_second`]), and the bit flip
/// of either plan. A runner that arms no plan clears it first.
///
/// The strategy is recorded only for a run with a Byzantine node or an
/// adaptive partition, the two places it acts. The fault plans of the
/// wrappers around the input (clogs, slow links, crashes) are not in it;
/// their runners record them.
pub fn record_fuzz_input_modes(input: &FuzzInput, term_length: TermLength, reject_cert: bool) {
    use labels::{fault, mode};
    if let Some(label) = mode::committee(input.configuration.n) {
        record(label);
    }
    if let Some(label) = mode::faults(input.configuration.faults) {
        record(label);
    }
    record_handoff(input.handoff);
    if block_relay::per_request_armed() {
        record(mode::HANDOFF_PER_REQUEST);
    }
    record_term_and_lookahead(term_length, input.optimistic_views);
    record_partition(&input.partition);
    if input.degraded_links_active() {
        record(mode::DEGRADED_ACTIVE);
        if let Some(label) = mode::degraded_victim(input.degraded_victim) {
            record(label);
        }
    }
    record_forwarding(input.forwarding);
    match input.certify {
        CertifyChoice::Always => record(mode::CERTIFY_ALWAYS),
        CertifyChoice::SinglePending { .. } => record(mode::CERTIFY_PENDING),
        CertifyChoice::SingleCancel { .. } => record(mode::CERTIFY_CANCEL),
        CertifyChoice::RejectView { .. } => {}
    }
    if matches!(input.block_filter, BlockFilterChoice::DropRecipient { .. }) {
        record(mode::WITHHOLD_ACTIVE);
    }
    if crate::sizes::current() != crate::sizes::Sizes::default() {
        record(mode::SIZES_ARMED);
    }
    if input.reporting != ReporterWiring::Solo {
        record(mode::REPORTING_NON_SOLO);
    }
    if reject_cert {
        record(mode::REJECT_CERT_ARMED);
    }
    // The strategy acts through a Byzantine disrupter or an adaptive partition.
    if input.configuration.faults > 0 || matches!(input.partition, Partition::Adaptive(_)) {
        record_strategy(&input.strategy);
    }
    record_engine_and_network_plans(input);
    if input.congestion.unclog_burst() {
        record(fault::UNCLOG_BURST);
    }
    if !input.storage_io.is_mild() {
        record(fault::STORAGE_IO_ACTIVE);
        let second = input
            .storage_io
            .draw_second(
                input.configuration.n as usize,
                input.configuration.faults as usize,
                input.runtime_tape(),
            )
            .map(|(_, plan)| plan);
        if second.is_some() {
            record(fault::STORAGE_IO_TWO_VICTIMS);
        }
        if std::iter::once(input.storage_io)
            .chain(second)
            .any(|plan| plan.mode == StorageIoMode::Bitflip)
        {
            record(fault::STORAGE_IO_BITFLIP);
        }
    }
}

/// Records the handoff decision of the honest applications.
pub fn record_handoff(handoff: Handoff<()>) {
    record(match handoff {
        Handoff::Wait => labels::mode::HANDOFF_WAIT,
        Handoff::Stage(()) => labels::mode::HANDOFF_STAGE,
        Handoff::Vote(()) => labels::mode::HANDOFF_VOTE,
    });
}

/// Records the term class of `term_length` and the class of the lookahead
/// `optimistic_views` against it. A single-view term has no lookahead.
pub fn record_term_and_lookahead(term_length: TermLength, optimistic_views: ViewDelta) {
    use labels::mode;
    let term = term_length.get();
    if term == 1 {
        record(mode::TERM_1);
        record(mode::LOOKAHEAD_ZERO);
        return;
    }
    record(mode::TERM_MULTI);
    let lookahead = optimistic_views.get();
    record(if lookahead == 0 {
        mode::LOOKAHEAD_ZERO
    } else if lookahead < term {
        mode::LOOKAHEAD_INSIDE
    } else if lookahead == term {
        mode::LOOKAHEAD_BOUNDARY
    } else {
        mode::LOOKAHEAD_ABOVE
    });
}

/// Records the kind of `partition`.
pub fn record_partition(partition: &Partition) {
    record(match partition {
        Partition::Connected => labels::mode::PARTITION_CONNECTED,
        Partition::Static(_) => labels::mode::PARTITION_STATIC,
        Partition::Adaptive(_) => labels::mode::PARTITION_ADAPTIVE,
    });
}

/// Records the forwarding policy of the engines.
pub fn record_forwarding(forwarding: ForwardPolicy) {
    record(match forwarding {
        ForwardPolicy::Disabled => labels::mode::FORWARDING_DISABLED,
        ForwardPolicy::SilentVoters => labels::mode::FORWARDING_SILENT_VOTERS,
        ForwardPolicy::SilentLeader => labels::mode::FORWARDING_SILENT_LEADER,
    });
}

/// Records the scope of the Byzantine strategy; a split-header strategy has
/// no label.
pub fn record_strategy(strategy: &StrategyChoice) {
    use labels::mode;
    match strategy {
        StrategyChoice::SmallScope { .. } => record(mode::STRATEGY_SMALL),
        StrategyChoice::FutureScope { .. } => record(mode::STRATEGY_FUTURE),
        StrategyChoice::AnyScope => record(mode::STRATEGY_ANY),
        StrategyChoice::HeaderScope { .. } => record(mode::STRATEGY_HEADER),
        StrategyChoice::SplitHeader { .. } => {}
    }
}

/// Records the engine and network plans of `input`: its knobs
/// ([`record_knobs`]), its congestion, as temporary or persistent, its
/// heterogeneous settings ([`record_hetero`]) and its channel cut
/// ([`record_channel_cut`]).
pub fn record_engine_and_network_plans(input: &FuzzInput) {
    use labels::fault;
    record_knobs(&input.knobs);
    if input.congestion.is_temporary() {
        record(fault::CONGESTION_TEMP);
    } else if input.congestion.is_persistent() {
        record(fault::CONGESTION_PERSIST);
    }
    record_hetero(&input.hetero);
    record_channel_cut(&input.channel_cut);
}

/// Records changed engine knobs, as liveness-safe or aggressive.
pub fn record_knobs(knobs: &KnobPlan) {
    if knobs.is_default() {
        return;
    }
    record(if knobs.is_liveness_safe() {
        labels::fault::KNOBS_SAFE
    } else {
        labels::fault::KNOBS_AGGRESSIVE
    });
}

/// Records heterogeneous engine settings.
pub fn record_hetero(hetero: &HeteroPlan) {
    if !hetero.is_homogeneous() {
        record(labels::fault::HETERO_ACTIVE);
    }
}

/// Records a channel cut, as temporary or persistent, and whether it cuts
/// the block relay.
pub fn record_channel_cut(cut: &ChannelCutPlan) {
    use labels::fault;
    if cut.is_temporary() {
        record(fault::CHANNEL_CUT_TEMP);
    } else if cut.is_persistent() {
        record(fault::CHANNEL_CUT_PERSIST);
    }
    if cut.cuts_block_relay() {
        record(fault::CHANNEL_CUT_BLOCK_RELAY);
    }
}

/// The prefix under which [`CampaignReport::record_run`] lists the counts of
/// the Byzantine actors ([`crate::byzantine`]).
pub const BYZANTINE_PREFIX: &str = "byzantine:";

/// Aggregated activation and length statistics across a batch of inputs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CampaignReport {
    pub target: String,
    pub runs: u64,
    pub lengths: Vec<usize>,
    pub short_inputs: u64,
    pub empty_inputs: u64,
    /// Runs of an input whose target has a fixed prefix, the only runs whose
    /// input can be short.
    pub prefixed_runs: u64,
    /// Total event occurrences across all runs, keyed by label.
    pub total_hits: BTreeMap<String, u64>,
    /// Number of distinct runs in which each label fired at least once.
    pub runs_reached: BTreeMap<String, u64>,
    /// The joint witnesses of the runs, for a report that tracks a joint
    /// profile ([`Self::with_joint`]); `None` otherwise.
    pub joint: Option<JointWitnesses>,
    /// The liveness floor the report is judged against
    /// ([`RequiredProfile::liveness_floor`], [`Self::liveness_floor`]);
    /// `None` without one.
    pub liveness_floor_pct: Option<u8>,
}

/// The input lengths of a [`CampaignReport`]: nearest-rank quantiles over the
/// sorted lengths, all zero for no run, and the share of short inputs among
/// the prefixed runs in percent, `None` without a prefixed run.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LengthSummary {
    pub min: usize,
    pub p50: usize,
    pub p90: usize,
    pub max: usize,
    pub short_pct: Option<f64>,
}

impl CampaignReport {
    /// An empty report of `target`.
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            ..Self::default()
        }
    }

    /// An empty report of `target` that also keeps, for each run, the labels
    /// of `profile` the run reached ([`JointWitnesses`]).
    pub fn with_joint(target: impl Into<String>, profile: &'static JointProfile) -> Self {
        Self {
            joint: Some(JointWitnesses::new(profile)),
            ..Self::new(target)
        }
    }

    /// Adds one run of an input of `input_len` bytes: its length class
    /// ([`labels::input::class`] for `prefix_plus_min_tape`), every event of
    /// `reach`, and every actor of `byzantine` under [`BYZANTINE_PREFIX`].
    pub fn record_run(
        &mut self,
        input_len: usize,
        prefix_plus_min_tape: Option<usize>,
        reach: &BTreeMap<&'static str, u64>,
        byzantine: &BTreeMap<&'static str, u64>,
    ) {
        self.runs += 1;
        self.lengths.push(input_len);
        let class = labels::input::class(input_len, prefix_plus_min_tape);
        match class {
            labels::input::EMPTY => self.empty_inputs += 1,
            labels::input::SHORT => self.short_inputs += 1,
            _ => {}
        }
        if prefix_plus_min_tape.is_some() {
            self.prefixed_runs += 1;
        }
        let mut run: BTreeMap<String, u64> = reach
            .iter()
            .map(|(label, hits)| ((*label).to_string(), *hits))
            .collect();
        *run.entry(class.to_string()).or_insert(0) += 1;
        for (actor, hits) in byzantine {
            *run.entry(format!("{BYZANTINE_PREFIX}{actor}")).or_insert(0) += hits;
        }
        if let Some(joint) = &mut self.joint {
            joint.record(|label| run.get(label).is_some_and(|hits| *hits > 0));
        }
        for (label, hits) in run.into_iter().filter(|(_, hits)| *hits > 0) {
            *self.total_hits.entry(label.clone()).or_insert(0) += hits;
            *self.runs_reached.entry(label).or_insert(0) += 1;
        }
    }

    /// The input lengths: min, p50, p90, max and the short share.
    pub fn length_summary(&self) -> LengthSummary {
        let mut sorted = self.lengths.clone();
        sorted.sort_unstable();
        let rank = |pct: usize| -> usize {
            if sorted.is_empty() {
                return 0;
            }
            let index = (pct * sorted.len()).div_ceil(100).max(1) - 1;
            sorted[index]
        };
        LengthSummary {
            min: sorted.first().copied().unwrap_or(0),
            p50: rank(50),
            p90: rank(90),
            max: sorted.last().copied().unwrap_or(0),
            short_pct: (self.prefixed_runs > 0)
                .then(|| percent(self.short_inputs, self.prefixed_runs)),
        }
    }

    /// The labels of `required` that no run reached, in the order of
    /// `required`.
    pub fn missing(&self, required: &[&'static str]) -> Vec<&'static str> {
        required
            .iter()
            .copied()
            .filter(|label| self.runs_reached.get(*label).copied().unwrap_or(0) == 0)
            .collect()
    }

    /// `Err` with [`Self::missing`] when a label of `required` was not reached.
    pub fn check_gate(&self, required: &[&'static str]) -> Result<(), Vec<&'static str>> {
        let missing = self.missing(required);
        if missing.is_empty() {
            Ok(())
        } else {
            Err(missing)
        }
    }

    /// The valid cells of the joint profile that no run witnessed with its
    /// oracles ([`JointWitnesses::missing_pairs`]); `None` for a report that
    /// tracks no joint profile.
    pub fn missing_pairs(&self) -> Option<Vec<MissingCell>> {
        self.joint.as_ref().map(JointWitnesses::missing_pairs)
    }

    /// The runs that reached `label`, zero when none did.
    fn runs_of(&self, label: &str) -> u64 {
        self.runs_reached.get(label).copied().unwrap_or(0)
    }

    /// The liveness-checked runs against [`Self::liveness_floor_pct`];
    /// `None` without a floor.
    pub fn liveness_floor(&self) -> Option<LivenessFloor> {
        self.liveness_floor_pct.map(|floor_pct| LivenessFloor {
            checked: self.runs_of(labels::oracle::LIVENESS_CHECKED),
            runs: self.runs,
            floor_pct,
        })
    }

    /// The report as text: the target, the runs, the lengths, every reached
    /// label with the runs that reached it, their share and its total hits,
    /// the liveness floor when there is one, and the labels of `required` no
    /// run reached.
    pub fn format_text(&self, required: &[&'static str]) -> String {
        let lengths = self.length_summary();
        let mut out = String::new();
        let _ = writeln!(out, "target: {}", self.target);
        let _ = writeln!(out, "runs: {}", self.runs);
        let _ = writeln!(
            out,
            "lengths: min={} p50={} p90={} max={}",
            lengths.min, lengths.p50, lengths.p90, lengths.max
        );
        match lengths.short_pct {
            Some(pct) => {
                let _ = writeln!(out, "short inputs: {} ({pct:.2}%)", self.short_inputs);
            }
            None => {
                let _ = writeln!(out, "short inputs: n/a");
            }
        }
        let _ = writeln!(out, "empty inputs: {}", self.empty_inputs);
        let _ = writeln!(out, "labels (runs reached, % of runs, total hits):");
        for (label, runs) in &self.runs_reached {
            let _ = writeln!(
                out,
                "  {label} {runs} {:.2}% {}",
                percent(*runs, self.runs),
                self.total_hits.get(label).copied().unwrap_or(0)
            );
        }
        if let Some(floor) = self.liveness_floor() {
            let verdict = if floor.passed() { "passed" } else { "failed" };
            let _ = writeln!(out, "liveness floor: {floor}: {verdict}");
        }
        let missing = self.missing(required);
        let _ = writeln!(out, "required: {}", required.len());
        if missing.is_empty() {
            let _ = writeln!(out, "missing required: none");
        } else {
            let _ = writeln!(out, "missing required: {}", missing.join(", "));
        }
        out
    }

    /// The report of [`Self::format_text`] as one JSON object, with its keys
    /// and its labels in a fixed order. Beside the labels it gives the runs
    /// that reached [`labels::oracle::LIVENESS_CHECKED`] and
    /// [`labels::oracle::LIVENESS_SAFETY_ONLY`], the liveness floor
    /// (`min_liveness_checked_pct`) and whether the runs met it
    /// (`liveness_floor_passed`), both `null` without a floor.
    pub fn format_json(&self, required: &[&'static str]) -> String {
        let lengths = self.length_summary();
        let mut out = String::from("{");
        let _ = write!(out, "\"target\":{}", json_string(&self.target));
        let _ = write!(out, ",\"runs\":{}", self.runs);
        let _ = write!(
            out,
            ",\"lengths\":{{\"min\":{},\"p50\":{},\"p90\":{},\"max\":{}}}",
            lengths.min, lengths.p50, lengths.p90, lengths.max
        );
        let _ = write!(out, ",\"short_inputs\":{}", self.short_inputs);
        match lengths.short_pct {
            Some(pct) => {
                let _ = write!(out, ",\"short_pct\":{pct:.2}");
            }
            None => out.push_str(",\"short_pct\":null"),
        }
        let _ = write!(out, ",\"empty_inputs\":{}", self.empty_inputs);
        out.push_str(",\"labels\":[");
        for (index, (label, runs)) in self.runs_reached.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"label\":{},\"runs_reached\":{runs},\"pct\":{:.2},\"total_hits\":{}}}",
                json_string(label),
                percent(*runs, self.runs),
                self.total_hits.get(label).copied().unwrap_or(0)
            );
        }
        out.push(']');
        let _ = write!(
            out,
            ",\"oracle_liveness_checked\":{},\"oracle_liveness_safety_only\":{}",
            self.runs_of(labels::oracle::LIVENESS_CHECKED),
            self.runs_of(labels::oracle::LIVENESS_SAFETY_ONLY)
        );
        match self.liveness_floor() {
            Some(floor) => {
                let _ = write!(
                    out,
                    ",\"min_liveness_checked_pct\":{},\"liveness_floor_passed\":{}",
                    floor.floor_pct,
                    floor.passed()
                );
            }
            None => {
                out.push_str(",\"min_liveness_checked_pct\":null,\"liveness_floor_passed\":null")
            }
        }
        let _ = write!(out, ",\"required\":{}", json_strings(required));
        let _ = write!(
            out,
            ",\"missing\":{}",
            json_strings(&self.missing(required))
        );
        out.push('}');
        out
    }
}

/// `part` of `whole` in percent; zero for no whole.
fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    }
}

/// `value` as a JSON string.
pub(crate) fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `values` as a JSON array of strings.
fn json_strings(values: &[&str]) -> String {
    let items: Vec<String> = values.iter().map(|value| json_string(value)).collect();
    format!("[{}]", items.join(","))
}

/// One value of a [`JointAxis`]. A run takes it when the run reached every
/// label of `all`, a label of `any` unless `any` is empty, and no label of
/// `none`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AxisValue {
    /// The name of the value, unique among the axis values of its profile.
    pub name: &'static str,
    pub all: &'static [&'static str],
    pub any: &'static [&'static str],
    pub none: &'static [&'static str],
    /// Whether every run that takes the value checks safety only
    /// ([`crate::progress::HealMode::SafetyOnly`]): a cell with such a value
    /// takes its witnesses from [`JointProfile::safety_only_oracle`].
    pub safety_only: bool,
}

impl AxisValue {
    /// Whether a run takes the value; `reached` tells whether the run reached
    /// a label.
    pub fn holds(&self, reached: impl Fn(&str) -> bool) -> bool {
        self.all.iter().all(|label| reached(label))
            && (self.any.is_empty() || self.any.iter().any(|label| reached(label)))
            && !self.none.iter().any(|label| reached(label))
    }

    fn labels(&self) -> impl Iterator<Item = &'static str> {
        self.all.iter().chain(self.any).chain(self.none).copied()
    }
}

/// One axis of a [`JointProfile`]: its name and its values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JointAxis {
    pub name: &'static str,
    pub values: &'static [AxisValue],
}

/// A cell of more than two values of a [`JointProfile`], and the runtime
/// events a witness of it also reaches: those that show the run executed the
/// interaction its values configure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtraCell {
    pub values: &'static [AxisValue],
    pub events: &'static [&'static str],
}

/// Two axis values, by name, that no valid run takes together, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exclusion {
    pub first: &'static str,
    pub second: &'static str,
    pub reason: &'static str,
}

/// A mode space whose interactions a batch of runs must witness: its axes,
/// the value pairs outside it, the cells of more than two values it must also
/// reach, and the oracle labels that make a run a witness.
///
/// A cell is a value of each of two axes (a pair cell) or one of `extra`. A
/// run reaches a cell when it takes every value of the cell. It witnesses the
/// cell when it also reached every label of `oracle`, or of
/// `safety_only_oracle` for a cell with a safety-only value, and every event
/// of its extra cell. A run executed the cell when it reached a label of
/// either oracle, so a decode-mode audit reaches cells and executes none. A
/// pair cell is valid unless `excluded` names its two values. Every
/// constraint of the space is such a pair, so a row (one value of each axis)
/// is valid when none of its pairs is excluded. A run that takes a
/// safety-only value of any axis witnesses only the cells with one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JointProfile {
    pub name: &'static str,
    pub axes: &'static [JointAxis],
    pub excluded: &'static [Exclusion],
    pub extra: &'static [ExtraCell],
    /// The labels a witness of a cell without a safety-only value reaches.
    pub oracle: &'static [&'static str],
    /// The labels a witness of a cell with a safety-only value reaches.
    pub safety_only_oracle: &'static [&'static str],
    /// Labels whose runs each cell also counts, for the report.
    pub shown: &'static [&'static str],
}

/// A pair cell of a [`JointProfile`]: value `first.1` of axis `first.0` and
/// value `second.1` of axis `second.0`, as indices, with `first.0 < second.0`.
type PairCell = ((usize, usize), (usize, usize));

impl JointProfile {
    /// `Err` naming the first fault of the profile: fewer than two axes, an
    /// axis without values, an axis or value name used twice, an empty oracle,
    /// a label `shown` twice, an extra cell without values, with a value
    /// twice, with two values of one axis, with a value that shares a name
    /// with a different axis value or with an excluded pair, an exclusion of
    /// an unknown value or of two values of one axis, a pair excluded twice
    /// (in either order), or a valid pair cell that no valid row of its class
    /// takes.
    pub fn validate(&self) -> Result<(), String> {
        if self.axes.len() < 2 {
            return Err(format!("{}: fewer than two axes", self.name));
        }
        let mut axes = BTreeSet::new();
        let mut values: BTreeMap<&str, (usize, &AxisValue)> = BTreeMap::new();
        for (index, axis) in self.axes.iter().enumerate() {
            if !axes.insert(axis.name) {
                return Err(format!("axis {} twice", axis.name));
            }
            if axis.values.is_empty() {
                return Err(format!("axis {} has no value", axis.name));
            }
            for value in axis.values {
                if values.insert(value.name, (index, value)).is_some() {
                    return Err(format!("value {} twice", value.name));
                }
            }
        }
        for (list, labels) in [
            ("oracle", self.oracle),
            ("safety-only oracle", self.safety_only_oracle),
        ] {
            if labels.is_empty() {
                return Err(format!("{}: an empty {list}", self.name));
            }
        }
        let mut shown = BTreeSet::new();
        if let Some(label) = self.shown.iter().find(|label| !shown.insert(**label)) {
            return Err(format!("shown label {label} twice"));
        }
        for cell in self.extra {
            if cell.values.is_empty() {
                return Err(format!("{}: an extra cell without values", self.name));
            }
            for (index, value) in cell.values.iter().enumerate() {
                if values
                    .get(value.name)
                    .is_some_and(|(_, known)| *known != value)
                {
                    return Err(format!(
                        "extra value {} differs from its axis value",
                        value.name
                    ));
                }
                let axis = values.get(value.name).map(|(axis, _)| *axis);
                if let Some(other) = cell.values[index + 1..].iter().find(|other| {
                    other.name == value.name
                        || axis.is_some_and(|axis| {
                            values.get(other.name).map(|(other, _)| *other) == Some(axis)
                        })
                }) {
                    return Err(format!(
                        "extra cell takes {} and {} of one axis",
                        value.name, other.name
                    ));
                }
                if let Some(other) = cell.values[index + 1..]
                    .iter()
                    .find(|other| self.exclusion(value.name, other.name).is_some())
                {
                    return Err(format!(
                        "extra cell takes the excluded pair {} x {}",
                        value.name, other.name
                    ));
                }
            }
        }
        let mut pairs = BTreeSet::new();
        for exclusion in self.excluded {
            let first = values.get(exclusion.first);
            let second = values.get(exclusion.second);
            match (first, second) {
                (Some((a, _)), Some((b, _))) if a != b => {
                    let pair = if exclusion.first < exclusion.second {
                        (exclusion.first, exclusion.second)
                    } else {
                        (exclusion.second, exclusion.first)
                    };
                    if !pairs.insert(pair) {
                        return Err(format!(
                            "exclusion {} x {} twice",
                            exclusion.first, exclusion.second
                        ));
                    }
                }
                (Some(_), Some(_)) => {
                    return Err(format!(
                        "exclusion {} x {} on one axis",
                        exclusion.first, exclusion.second
                    ));
                }
                _ => {
                    return Err(format!(
                        "exclusion {} x {} names an unknown value",
                        exclusion.first, exclusion.second
                    ));
                }
            }
        }
        for cell in self.valid_pair_cells() {
            let mut row = self.start_row(cell);
            if !self.completes(&mut row, self.safety_only(cell)) {
                return Err(format!(
                    "{} x {} has no valid row",
                    self.value(cell.0).name,
                    self.value(cell.1).name
                ));
            }
        }
        Ok(())
    }

    /// The exclusion of the values named `first` and `second`, in either
    /// order.
    pub fn exclusion(&self, first: &str, second: &str) -> Option<&'static Exclusion> {
        self.excluded.iter().find(|exclusion| {
            (exclusion.first == first && exclusion.second == second)
                || (exclusion.first == second && exclusion.second == first)
        })
    }

    /// Every label a value, an extra cell, an oracle or `shown` names: the
    /// labels a [`JointWitnesses`] keeps for each run.
    pub fn labels(&self) -> BTreeSet<&'static str> {
        let axis_values = self.axes.iter().flat_map(|axis| axis.values);
        let extra_values = self.extra.iter().flat_map(|cell| cell.values);
        axis_values
            .chain(extra_values)
            .flat_map(AxisValue::labels)
            .chain(
                self.extra
                    .iter()
                    .flat_map(|cell| cell.events.iter().copied()),
            )
            .chain(self.oracle.iter().copied())
            .chain(self.safety_only_oracle.iter().copied())
            .chain(self.shown.iter().copied())
            .collect()
    }

    fn value(&self, (axis, value): (usize, usize)) -> &'static AxisValue {
        &self.axes[axis].values[value]
    }

    fn excludes(&self, first: (usize, usize), second: (usize, usize)) -> bool {
        self.exclusion(self.value(first).name, self.value(second).name)
            .is_some()
    }

    /// Whether the pair cell has a safety-only value.
    fn safety_only(&self, (first, second): PairCell) -> bool {
        self.value(first).safety_only || self.value(second).safety_only
    }

    /// Every pair cell, valid or not, in the order of the axes and of their
    /// values.
    fn pair_cells(&self) -> Vec<PairCell> {
        let mut cells = Vec::new();
        for (a, first) in self.axes.iter().enumerate() {
            for (b, second) in self.axes.iter().enumerate().skip(a + 1) {
                for x in 0..first.values.len() {
                    for y in 0..second.values.len() {
                        cells.push(((a, x), (b, y)));
                    }
                }
            }
        }
        cells
    }

    fn valid_pair_cells(&self) -> impl Iterator<Item = PairCell> + '_ {
        self.pair_cells()
            .into_iter()
            .filter(|(first, second)| !self.excludes(*first, *second))
    }

    /// A partial row that takes the two values of `cell`.
    fn start_row(&self, ((a, x), (b, y)): PairCell) -> Vec<Option<usize>> {
        let mut row = vec![None; self.axes.len()];
        row[a] = Some(x);
        row[b] = Some(y);
        row
    }

    /// Whether value `value` of axis `axis` can join the partial `row` of a
    /// row whose class is `safety_only`: it forms no excluded pair with a
    /// chosen value, and it is safety-only only in a safety-only row.
    fn admits(
        &self,
        row: &[Option<usize>],
        (axis, value): (usize, usize),
        safety_only: bool,
    ) -> bool {
        (safety_only || !self.value((axis, value)).safety_only)
            && row.iter().enumerate().all(|(other, chosen)| {
                chosen.is_none_or(|chosen| {
                    other == axis || !self.excludes((other, chosen), (axis, value))
                })
            })
    }

    /// Whether the partial `row` extends to a valid row whose class is
    /// `safety_only`, trying the values of each open axis in order. `row` is
    /// unchanged on return.
    fn completes(&self, row: &mut [Option<usize>], safety_only: bool) -> bool {
        let Some(axis) = row.iter().position(Option::is_none) else {
            return true;
        };
        for value in 0..self.axes[axis].values.len() {
            if !self.admits(row, (axis, value), safety_only) {
                continue;
            }
            row[axis] = Some(value);
            let complete = self.completes(row, safety_only);
            row[axis] = None;
            if complete {
                return true;
            }
        }
        false
    }

    /// A 2-wise covering array of the valid rows: every row takes one value
    /// of each axis, in axis order, and no excluded pair, and every valid pair
    /// cell lies in a row of its class (with a safety-only value or without).
    /// A row whose first cell has no safety-only value takes none, and a row
    /// covers only the cells of its class. Deterministic: each row starts from
    /// the first pair cell no earlier row covers, and fills each other axis, in
    /// axis order, with the first value that still leaves the row a valid
    /// completion and covers the most new pair cells with the values already
    /// chosen.
    ///
    /// # Panics
    ///
    /// Panics if a valid pair cell has no valid row of its class, a profile
    /// [`Self::validate`] refuses.
    pub fn covering_rows(&self) -> Vec<Vec<&'static AxisValue>> {
        let mut uncovered: BTreeSet<PairCell> = self.valid_pair_cells().collect();
        let mut rows = Vec::new();
        while let Some(&cell) = uncovered.iter().next() {
            let safety_only = self.safety_only(cell);
            let mut row = self.start_row(cell);
            for axis in 0..self.axes.len() {
                if row[axis].is_some() {
                    continue;
                }
                let mut best: Option<(usize, usize)> = None;
                for value in 0..self.axes[axis].values.len() {
                    if !self.admits(&row, (axis, value), safety_only) {
                        continue;
                    }
                    let gain = row
                        .iter()
                        .enumerate()
                        .filter_map(|(other, chosen)| chosen.map(|chosen| (other, chosen)))
                        .map(|other| {
                            if other.0 < axis {
                                (other, (axis, value))
                            } else {
                                ((axis, value), other)
                            }
                        })
                        .filter(|pair| {
                            self.safety_only(*pair) == safety_only && uncovered.contains(pair)
                        })
                        .count();
                    row[axis] = Some(value);
                    let complete = self.completes(&mut row, safety_only);
                    row[axis] = None;
                    if complete && best.is_none_or(|(most, _)| gain > most) {
                        best = Some((gain, value));
                    }
                }
                let (_, value) = best.unwrap_or_else(|| {
                    panic!(
                        "{}: {} x {} has no valid row",
                        self.name,
                        self.value(cell.0).name,
                        self.value(cell.1).name
                    )
                });
                row[axis] = Some(value);
            }
            let row: Vec<usize> = row.into_iter().map(|v| v.expect("filled")).collect();
            for a in 0..row.len() {
                for b in a + 1..row.len() {
                    let pair = ((a, row[a]), (b, row[b]));
                    if self.safety_only(pair) == safety_only {
                        uncovered.remove(&pair);
                    }
                }
            }
            rows.push(
                row.iter()
                    .enumerate()
                    .map(|(axis, value)| self.value((axis, *value)))
                    .collect(),
            );
        }
        rows
    }
}

/// The joint witnesses of a batch of runs under one [`JointProfile`]: for each
/// run, the set of the profile's labels the run reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JointWitnesses {
    pub profile: &'static JointProfile,
    /// Each distinct set of the profile's labels that one run reached, with
    /// the runs that reached exactly it.
    pub tuples: BTreeMap<BTreeSet<&'static str>, u64>,
    /// The profile's labels ([`JointProfile::labels`]).
    labels: BTreeSet<&'static str>,
}

/// Why a valid cell has no oracle-witnessed run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    /// No run took every value of the cell.
    NotReached,
    /// Runs took every value of the cell, but none of them reached an oracle
    /// label: decoded, or run without its checks.
    DecodedOnly,
    /// Runs executed the cell, but none of them reached the cell's oracle and
    /// events: another liveness verdict, a missing safety check, or a missing
    /// runtime event.
    Unwitnessed,
}

impl Gap {
    const fn text(self) -> &'static str {
        match self {
            Self::NotReached => "not reached",
            Self::DecodedOnly => "decoded only",
            Self::Unwitnessed => "unwitnessed",
        }
    }
}

/// A valid cell no run witnessed with its oracles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingCell {
    /// The names of the cell's values.
    pub values: Vec<&'static str>,
    pub gap: Gap,
}

impl std::fmt::Display for MissingCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.values.join(" x "), self.gap.text())
    }
}

/// The runs of one cell of a [`JointWitnesses`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellReport {
    /// The names of the cell's values.
    pub values: Vec<&'static str>,
    /// Why no valid run takes the cell, for an excluded pair cell.
    pub excluded: Option<&'static str>,
    /// Whether the cell has a safety-only value.
    pub safety_only: bool,
    /// The runs that took every value of the cell.
    pub runs: u64,
    /// The runs of `runs` that reached an oracle label.
    pub executed: u64,
    /// The runs of `runs` that reached the cell's oracle and events.
    pub witnessed: u64,
    /// For each label of the profile's `shown`, the runs of `runs` that
    /// reached it.
    pub shown: Vec<(&'static str, u64)>,
}

impl CellReport {
    /// The gap of a valid cell without an oracle-witnessed run.
    pub fn gap(&self) -> Option<Gap> {
        match (self.excluded, self.witnessed, self.executed, self.runs) {
            (Some(_), _, _, _) | (None, 1.., _, _) => None,
            (None, 0, _, 0) => Some(Gap::NotReached),
            (None, 0, 0, _) => Some(Gap::DecodedOnly),
            (None, 0, _, _) => Some(Gap::Unwitnessed),
        }
    }

    fn text(&self) -> String {
        if self.excluded.is_some() {
            return "--".to_string();
        }
        let mut out = format!("{}/{}", self.witnessed, self.runs);
        for (label, runs) in &self.shown {
            let _ = write!(out, " {label}={runs}");
        }
        match self.gap() {
            Some(Gap::NotReached) => out.push_str(" EMPTY"),
            Some(Gap::DecodedOnly) => out.push_str(" DECODED-ONLY"),
            Some(Gap::Unwitnessed) => out.push_str(" UNWITNESSED"),
            None => {}
        }
        out
    }
}

impl JointWitnesses {
    /// No run of `profile` yet.
    pub fn new(profile: &'static JointProfile) -> Self {
        Self {
            profile,
            tuples: BTreeMap::new(),
            labels: profile.labels(),
        }
    }

    /// Adds one run; `reached` tells whether the run reached a label.
    pub fn record(&mut self, reached: impl Fn(&str) -> bool) {
        let tuple = self
            .labels
            .iter()
            .copied()
            .filter(|label| reached(label))
            .collect();
        *self.tuples.entry(tuple).or_insert(0) += 1;
    }

    /// The runs, the executed and the witnessed runs and the shown counts of
    /// the runs that take every value of `values`; a witness also reached
    /// every label of `events`, and takes a safety-only value, of an axis or
    /// of `values`, exactly when the cell has one.
    fn tally(
        &self,
        values: &[&'static AxisValue],
        events: &[&'static str],
        excluded: Option<&'static str>,
    ) -> CellReport {
        let profile = self.profile;
        let safety_only = values.iter().any(|value| value.safety_only);
        let oracle = if safety_only {
            profile.safety_only_oracle
        } else {
            profile.oracle
        };
        let mut cell = CellReport {
            values: values.iter().map(|value| value.name).collect(),
            excluded,
            safety_only,
            runs: 0,
            executed: 0,
            witnessed: 0,
            shown: profile.shown.iter().map(|label| (*label, 0)).collect(),
        };
        for (tuple, runs) in &self.tuples {
            let reached = |label: &str| tuple.contains(label);
            if !values.iter().all(|value| value.holds(reached)) {
                continue;
            }
            cell.runs += runs;
            if profile
                .oracle
                .iter()
                .chain(profile.safety_only_oracle)
                .any(|label| reached(label))
            {
                cell.executed += runs;
            }
            let run_safety_only = profile
                .axes
                .iter()
                .flat_map(|axis| axis.values)
                .chain(values.iter().copied())
                .any(|value| value.safety_only && value.holds(reached));
            if run_safety_only == safety_only
                && oracle.iter().chain(events).all(|label| reached(label))
            {
                cell.witnessed += runs;
            }
            for (label, count) in &mut cell.shown {
                if reached(label) {
                    *count += runs;
                }
            }
        }
        cell
    }

    /// Every pair cell, in the order of the axes and of their values, then
    /// every extra cell, in profile order.
    pub fn cells(&self) -> Vec<CellReport> {
        let profile = self.profile;
        let pairs = profile.pair_cells().into_iter().map(|(first, second)| {
            let (first, second) = (profile.value(first), profile.value(second));
            let excluded = profile
                .exclusion(first.name, second.name)
                .map(|exclusion| exclusion.reason);
            self.tally(&[first, second], &[], excluded)
        });
        let extra = profile.extra.iter().map(|cell| {
            let values: Vec<&'static AxisValue> = cell.values.iter().collect();
            self.tally(&values, cell.events, None)
        });
        pairs.chain(extra).collect()
    }

    /// The valid cells, pair cells first, that no run witnessed with the
    /// profile's oracles, with their gaps.
    pub fn missing_pairs(&self) -> Vec<MissingCell> {
        self.cells()
            .into_iter()
            .filter_map(|cell| {
                cell.gap().map(|gap| MissingCell {
                    values: cell.values,
                    gap,
                })
            })
            .collect()
    }

    /// The witnesses as text: one matrix per pair of axes, a row per value of
    /// the first axis and a cell per value of the second, then the extra
    /// cells, the exclusions and the valid cells without a witness.
    pub fn format_text(&self) -> String {
        let profile = self.profile;
        let cells = self.cells();
        let mut out = String::new();
        let _ = writeln!(out, "joint: {}", profile.name);
        let _ = writeln!(
            out,
            "cell: witnessed/runs [label=runs]; -- excluded; EMPTY no run; DECODED-ONLY no run reached an oracle label; UNWITNESSED no run reached the cell's oracle and events"
        );
        let safety_only: Vec<&str> = profile
            .axes
            .iter()
            .flat_map(|axis| axis.values)
            .filter(|value| value.safety_only)
            .map(|value| value.name)
            .collect();
        let _ = write!(out, "witness: {}", profile.oracle.join(" "));
        if !safety_only.is_empty() {
            let _ = write!(
                out,
                "; with a safety-only value ({}): {}",
                safety_only.join(" "),
                profile.safety_only_oracle.join(" ")
            );
        }
        out.push('\n');
        let mut index = 0;
        for (a, first) in profile.axes.iter().enumerate() {
            for second in &profile.axes[a + 1..] {
                let _ = writeln!(out, "pair {} x {}:", first.name, second.name);
                for value in first.values {
                    let row: Vec<String> = second
                        .values
                        .iter()
                        .map(|other| {
                            let text = format!("{} {}", other.name, cells[index].text());
                            index += 1;
                            text
                        })
                        .collect();
                    let _ = writeln!(out, "  {}: {}", value.name, row.join(" | "));
                }
            }
        }
        if !profile.extra.is_empty() {
            let _ = writeln!(out, "extra:");
            for (cell, extra) in cells[index..].iter().zip(profile.extra) {
                let _ = writeln!(
                    out,
                    "  {} [{}]: {}",
                    cell.values.join(" x "),
                    extra.events.join(" "),
                    cell.text()
                );
            }
        }
        if !profile.excluded.is_empty() {
            let _ = writeln!(out, "excluded:");
            for exclusion in profile.excluded {
                let _ = writeln!(
                    out,
                    "  {} x {}: {}",
                    exclusion.first, exclusion.second, exclusion.reason
                );
            }
        }
        let missing = self.missing_pairs();
        if missing.is_empty() {
            let _ = writeln!(out, "missing pairs: none");
        } else {
            let missing: Vec<String> = missing.iter().map(ToString::to_string).collect();
            let _ = writeln!(out, "missing pairs: {}", missing.join(", "));
        }
        out
    }

    /// The witnesses of [`Self::format_text`] as one JSON object, with its
    /// keys and its cells in a fixed order.
    pub fn format_json(&self) -> String {
        let mut out = String::from("{");
        let _ = write!(out, "\"joint\":{}", json_string(self.profile.name));
        out.push_str(",\"cells\":[");
        for (index, cell) in self.cells().iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let excluded = cell
                .excluded
                .map_or_else(|| "null".to_string(), json_string);
            let _ = write!(
                out,
                "{{\"values\":{},\"excluded\":{excluded},\"safety_only\":{},\"runs\":{},\"executed\":{},\"witnessed\":{},\"shown\":{{",
                json_strings(&cell.values),
                cell.safety_only,
                cell.runs,
                cell.executed,
                cell.witnessed
            );
            for (index, (label, runs)) in cell.shown.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{}:{runs}", json_string(label));
            }
            out.push_str("}}");
        }
        out.push_str("],\"missing\":[");
        for (index, cell) in self.missing_pairs().iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let gap = match cell.gap {
                Gap::NotReached => "not_reached",
                Gap::DecodedOnly => "decoded_only",
                Gap::Unwitnessed => "unwitnessed",
            };
            let _ = write!(
                out,
                "{{\"values\":{},\"gap\":\"{gap}\"}}",
                json_strings(&cell.values)
            );
        }
        out.push_str("]}");
        out
    }
}

/// The labels a target's corpus must reach: in decode mode `decode_required`,
/// in execute mode those and `execute_required`, with at least
/// `min_liveness_checked_pct` percent of the runs reaching
/// [`labels::oracle::LIVENESS_CHECKED`].
#[derive(Clone, Copy, Debug)]
pub struct RequiredProfile {
    /// The fuzz target.
    pub target: &'static str,
    /// The length of the target's framed extensions, `P`; `None` for a target
    /// whose decoder has no fixed prefix.
    pub prefix_len: Option<usize>,
    /// Labels the decoded inputs must reach.
    pub decode_required: &'static [&'static str],
    /// Labels the runs must reach on top of `decode_required`.
    pub execute_required: &'static [&'static str],
    /// The least share of the executed runs, in percent (`1..=100`), that
    /// must reach [`labels::oracle::LIVENESS_CHECKED`] ([`LivenessFloor`]);
    /// `None` for a target whose execute profile does not require that label
    /// ([`Self::validate_floor`]). A label gate passes once one run checked
    /// progress, so a corpus whose runs turn safety-only almost everywhere
    /// fails only this floor.
    pub min_liveness_checked_pct: Option<u8>,
}

impl RequiredProfile {
    /// The labels a corpus must reach in `mode`.
    pub fn required(&self, mode: audit::Mode) -> Vec<&'static str> {
        let mut required = self.decode_required.to_vec();
        if mode == audit::Mode::Execute {
            required.extend_from_slice(self.execute_required);
        }
        required
    }

    /// The liveness floor of `mode`: [`Self::min_liveness_checked_pct`] in
    /// execute mode, and none in decode mode, which runs no oracle.
    pub fn liveness_floor(&self, mode: audit::Mode) -> Option<u8> {
        match mode {
            audit::Mode::Decode => None,
            audit::Mode::Execute => self.min_liveness_checked_pct,
        }
    }

    /// `Err` naming the problem unless the profile has a floor of 1 to 100
    /// exactly when its execute mode requires
    /// [`labels::oracle::LIVENESS_CHECKED`].
    pub fn validate_floor(&self) -> Result<(), String> {
        let checks = self
            .required(audit::Mode::Execute)
            .contains(&labels::oracle::LIVENESS_CHECKED);
        match (checks, self.min_liveness_checked_pct) {
            (true, Some(1..=100)) | (false, None) => Ok(()),
            (true, None) => Err(format!(
                "{} requires {} and has no liveness floor",
                self.target,
                labels::oracle::LIVENESS_CHECKED
            )),
            (true, Some(floor)) => Err(format!(
                "{} has a liveness floor of {floor}%, outside 1 to 100",
                self.target
            )),
            (false, Some(floor)) => Err(format!(
                "{} has a liveness floor of {floor}% and does not require {}",
                self.target,
                labels::oracle::LIVENESS_CHECKED
            )),
        }
    }

    /// `P + MIN_TAPE_LEN`: the shortest input the decoder reads literally.
    pub fn prefix_plus_min_tape(&self) -> Option<usize> {
        self.prefix_len.map(|prefix| prefix + MIN_TAPE_LEN)
    }
}

/// The runs of a report that reached [`labels::oracle::LIVENESS_CHECKED`],
/// against a liveness floor ([`RequiredProfile::min_liveness_checked_pct`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LivenessFloor {
    /// The runs that reached [`labels::oracle::LIVENESS_CHECKED`].
    pub checked: u64,
    /// The runs.
    pub runs: u64,
    /// The least share of `runs`, in percent, that `checked` must be.
    pub floor_pct: u8,
}

impl LivenessFloor {
    /// Whether `checked` is at least `floor_pct` percent of `runs`, in exact
    /// integer arithmetic. A floor of zero always holds; any other floor
    /// needs a run.
    pub fn passed(&self) -> bool {
        self.floor_pct == 0
            || (self.runs > 0
                && u128::from(self.checked) * 100
                    >= u128::from(self.runs) * u128::from(self.floor_pct))
    }
}

impl std::fmt::Display for LivenessFloor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} of {} runs ({:.2}%) reached {}, floor {}%",
            self.checked,
            self.runs,
            percent(self.checked, self.runs),
            labels::oracle::LIVENESS_CHECKED,
            self.floor_pct
        )
    }
}

/// The input of type `T` that `data` decodes to, as `libfuzzer_sys::fuzz_target!`
/// decodes it; `None` where the entry rejects the bytes.
pub fn decode_input<'a, T: Arbitrary<'a>>(data: &'a [u8]) -> Option<T> {
    if data.len() < T::size_hint(0).0 {
        return None;
    }
    T::arbitrary_take_rest(Unstructured::new(data)).ok()
}

/// Offline corpus audits: the command line of the `reach_audit` tools of the
/// Simplex and marshal packages, which read a corpus directory through a
/// target's decoder ([`audit::Mode::Decode`]) or its runner
/// ([`audit::Mode::Execute`]).
pub mod audit {
    use super::{CampaignReport, JointProfile, RequiredProfile};
    use std::{
        collections::BTreeMap,
        fs,
        io::{self, Read, Write},
        panic,
        path::{Path, PathBuf},
        process::ExitCode,
    };

    /// The largest corpus file an audit reads. A corpus with a larger file
    /// is refused before any input is read, so no report leaves a file out.
    pub const MAX_FILE_BYTES: u64 = 1 << 20;

    /// The command line.
    pub const USAGE: &str = "usage: reach_audit --target <name> --corpus <dir> [--mode decode|execute] [--limit <N>] [--check-gate] [--json] [--joint]\n       reach_audit --list-targets\n";

    /// The exit code of a finished audit, and of a failed gate without
    /// `--check-gate`.
    pub const EXIT_OK: i32 = 0;
    /// The exit code of `--check-gate` when a required label or, with
    /// `--joint`, a valid joint cell was not reached, or when in execute mode
    /// fewer runs than the target's liveness floor reached
    /// [`super::labels::oracle::LIVENESS_CHECKED`].
    pub const EXIT_GATE: i32 = 1;
    /// The exit code of a bad command line, or of a corpus the audit cannot
    /// read in full.
    pub const EXIT_USAGE: i32 = 2;

    /// How an audit reads each input.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Mode {
        /// Decode the input and record its decode-time labels; run nothing.
        Decode,
        /// Run the input through the target's fuzz entry.
        Execute,
    }

    /// A target an audit tool knows.
    #[derive(Clone, Copy)]
    pub struct Target {
        /// Its required labels.
        pub profile: RequiredProfile,
        /// Decodes one input as the target's entry does and records the
        /// labels its runner records before the run starts.
        pub decode: fn(&[u8]),
        /// Runs one input through the target's library entry.
        pub execute: fn(&[u8]),
    }

    /// The joint profile of the target named `target`
    /// ([`super::CampaignReport::with_joint`]).
    #[derive(Clone, Copy)]
    pub struct Joint {
        pub target: &'static str,
        pub profile: &'static JointProfile,
    }

    /// The reach and Byzantine counts of one input read in `mode`, each
    /// restarted before.
    pub fn run_one(
        target: &Target,
        mode: Mode,
        data: &[u8],
    ) -> (BTreeMap<&'static str, u64>, BTreeMap<&'static str, u64>) {
        super::reset();
        crate::byzantine::reset();
        match mode {
            Mode::Decode => (target.decode)(data),
            Mode::Execute => (target.execute)(data),
        }
        (super::snapshot(), crate::byzantine::snapshot())
    }

    /// The report of `inputs` read in `mode`, judged against the liveness
    /// floor of `mode` ([`RequiredProfile::liveness_floor`]).
    pub fn audit_inputs<'a>(
        target: &Target,
        mode: Mode,
        inputs: impl IntoIterator<Item = &'a [u8]>,
    ) -> CampaignReport {
        let mut report = CampaignReport::new(target.profile.target);
        report.liveness_floor_pct = target.profile.liveness_floor(mode);
        audit_into(report, target, mode, inputs)
    }

    /// `report` with the runs of `inputs` read in `mode` added.
    pub fn audit_into<'a>(
        mut report: CampaignReport,
        target: &Target,
        mode: Mode,
        inputs: impl IntoIterator<Item = &'a [u8]>,
    ) -> CampaignReport {
        for data in inputs {
            let (reach, byzantine) = run_one(target, mode, data);
            report.record_run(
                data.len(),
                target.profile.prefix_plus_min_tape(),
                &reach,
                &byzantine,
            );
        }
        report
    }

    /// The regular files of `dir`, in the lexicographic order of their names,
    /// at most `limit` of them. Links and directories are skipped.
    pub fn corpus_files(dir: &Path, limit: Option<usize>) -> io::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                files.push(entry.file_name());
            }
        }
        files.sort();
        if let Some(limit) = limit {
            files.truncate(limit);
        }
        Ok(files.into_iter().map(|name| dir.join(name)).collect())
    }

    /// The bytes of `file`, `None` when it holds more than [`MAX_FILE_BYTES`].
    fn read_bounded(file: &Path) -> io::Result<Option<Vec<u8>>> {
        let mut data = Vec::new();
        fs::File::open(file)?
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut data)?;
        Ok((data.len() as u64 <= MAX_FILE_BYTES).then_some(data))
    }

    /// A parsed command line.
    #[derive(Debug, Default)]
    struct Options {
        target: Option<String>,
        corpus: Option<PathBuf>,
        execute: bool,
        limit: Option<usize>,
        check_gate: bool,
        json: bool,
        joint: bool,
        list_targets: bool,
    }

    fn parse(args: &[String]) -> Result<Options, String> {
        let mut options = Options::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let mut value = |flag: &str| {
                args.next()
                    .cloned()
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            match arg.as_str() {
                "--target" => options.target = Some(value("--target")?),
                "--corpus" => options.corpus = Some(PathBuf::from(value("--corpus")?)),
                "--mode" => {
                    options.execute = match value("--mode")?.as_str() {
                        "decode" => false,
                        "execute" => true,
                        other => return Err(format!("unknown mode {other}")),
                    }
                }
                "--limit" => {
                    let limit = value("--limit")?;
                    options.limit = Some(
                        limit
                            .parse()
                            .map_err(|_| format!("--limit takes a count, not {limit}"))?,
                    );
                }
                "--check-gate" => options.check_gate = true,
                "--json" => options.json = true,
                "--joint" => options.joint = true,
                "--list-targets" => options.list_targets = true,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        Ok(options)
    }

    fn list(targets: &[Target], joints: &[Joint], out: &mut dyn Write) -> io::Result<()> {
        for target in targets {
            let profile = &target.profile;
            let prefix = profile
                .prefix_len
                .map_or_else(|| "none".to_string(), |prefix| prefix.to_string());
            writeln!(out, "{} prefix_len={prefix}", profile.target)?;
            writeln!(
                out,
                "  decode_required: {}",
                profile.decode_required.join(", ")
            )?;
            writeln!(
                out,
                "  execute_required: {}",
                profile.execute_required.join(", ")
            )?;
            if let Some(floor) = profile.min_liveness_checked_pct {
                writeln!(out, "  min_liveness_checked_pct: {floor}")?;
            }
            if let Some(joint) = joint_of(joints, profile.target) {
                writeln!(out, "  joint: {}", joint.name)?;
            }
        }
        Ok(())
    }

    fn joint_of(joints: &[Joint], target: &str) -> Option<&'static JointProfile> {
        joints
            .iter()
            .find(|joint| joint.target == target)
            .map(|joint| joint.profile)
    }

    /// Runs the command line `args` (without the program name) over
    /// `targets`, writing the report to `out` and every error to `err`, and
    /// returns the exit code ([`EXIT_OK`], [`EXIT_GATE`], [`EXIT_USAGE`]).
    /// An input that panics in execute mode is named on `err` and the panic
    /// goes on. No target has a joint profile, so `--joint` is refused.
    pub fn run(
        args: &[String],
        targets: &[Target],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        run_with(args, targets, &[], out, err)
    }

    /// [`run`] with the joint profiles `joints`. With `--joint`, the target
    /// must have one: the report also keeps each run's joint witnesses and
    /// ends with their matrix ([`super::JointWitnesses::format_text`]), or,
    /// with `--json`, with their JSON object on a line of its own; with
    /// `--check-gate`, a valid cell without an oracle-witnessed run also
    /// fails the gate. In execute mode, `--check-gate` also fails when the
    /// runs are below the target's liveness floor
    /// ([`RequiredProfile::liveness_floor`]). A target whose profile fails
    /// [`RequiredProfile::validate_floor`] is a usage error, before any input
    /// is read.
    pub fn run_with(
        args: &[String],
        targets: &[Target],
        joints: &[Joint],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        let usage = |err: &mut dyn Write, message: &str| {
            let _ = write!(err, "reach_audit: {message}\n{USAGE}");
            EXIT_USAGE
        };
        let options = match parse(args) {
            Ok(options) => options,
            Err(message) => return usage(err, &message),
        };
        if options.list_targets {
            return match list(targets, joints, out) {
                Ok(()) => EXIT_OK,
                Err(error) => usage(err, &error.to_string()),
            };
        }
        let Some(name) = options.target else {
            return usage(err, "--target is required");
        };
        let Some(target) = targets.iter().find(|target| target.profile.target == name) else {
            return usage(err, &format!("unknown target {name}; see --list-targets"));
        };
        if let Err(problem) = target.profile.validate_floor() {
            return usage(err, &problem);
        }
        let joint = match (options.joint, joint_of(joints, target.profile.target)) {
            (false, _) => None,
            (true, Some(joint)) => Some(joint),
            (true, None) => return usage(err, &format!("{name} has no joint profile")),
        };
        let Some(corpus) = options.corpus else {
            return usage(err, "--corpus is required");
        };
        let mode = if options.execute {
            Mode::Execute
        } else {
            Mode::Decode
        };
        let files = match corpus_files(&corpus, options.limit) {
            Ok(files) => files,
            Err(error) => return usage(err, &format!("{}: {error}", corpus.display())),
        };
        let too_large = |err: &mut dyn Write, file: &Path| {
            let _ = writeln!(
                err,
                "reach_audit: {} is above the {MAX_FILE_BYTES}-byte limit; the audit reads every file or none",
                file.display()
            );
            EXIT_USAGE
        };
        for file in &files {
            match fs::metadata(file) {
                Ok(metadata) if metadata.len() > MAX_FILE_BYTES => return too_large(err, file),
                Ok(_) => {}
                Err(error) => return usage(err, &format!("{}: {error}", file.display())),
            }
        }
        let mut report = match joint {
            Some(joint) => CampaignReport::with_joint(target.profile.target, joint),
            None => CampaignReport::new(target.profile.target),
        };
        report.liveness_floor_pct = target.profile.liveness_floor(mode);
        for file in files {
            let data = match read_bounded(&file) {
                Ok(Some(data)) => data,
                Ok(None) => return too_large(err, &file),
                Err(error) => return usage(err, &format!("{}: {error}", file.display())),
            };
            let counts =
                panic::catch_unwind(panic::AssertUnwindSafe(|| run_one(target, mode, &data)));
            let (reach, byzantine) = match counts {
                Ok(counts) => counts,
                Err(payload) => {
                    let _ = writeln!(err, "reach_audit: {} panicked", file.display());
                    panic::resume_unwind(payload);
                }
            };
            report.record_run(
                data.len(),
                target.profile.prefix_plus_min_tape(),
                &reach,
                &byzantine,
            );
        }
        let required = target.profile.required(mode);
        let mut text = if options.json {
            let mut json = report.format_json(&required);
            json.push('\n');
            json
        } else {
            report.format_text(&required)
        };
        if let Some(witnesses) = &report.joint {
            if options.json {
                text.push_str(&witnesses.format_json());
                text.push('\n');
            } else {
                text.push_str(&witnesses.format_text());
            }
        }
        if let Err(error) = out.write_all(text.as_bytes()) {
            return usage(err, &error.to_string());
        }
        if !options.check_gate {
            return EXIT_OK;
        }
        let mut code = EXIT_OK;
        if let Err(missing) = report.check_gate(&required) {
            let _ = writeln!(
                err,
                "reach_audit: gate failed, missing {}",
                missing.join(", ")
            );
            code = EXIT_GATE;
        }
        if let Some(missing) = report.missing_pairs().filter(|missing| !missing.is_empty()) {
            let missing: Vec<String> = missing.iter().map(ToString::to_string).collect();
            let _ = writeln!(
                err,
                "reach_audit: joint gate failed, missing {}",
                missing.join(", ")
            );
            code = EXIT_GATE;
        }
        if let Some(floor) = report.liveness_floor().filter(|floor| !floor.passed()) {
            let _ = writeln!(err, "reach_audit: {name}: liveness floor failed, {floor}");
            code = EXIT_GATE;
        }
        code
    }

    /// The `main` of a `reach_audit` tool over `targets`.
    pub fn main(targets: &[Target]) -> ExitCode {
        main_with(targets, &[])
    }

    /// The `main` of a `reach_audit` tool over `targets` with the joint
    /// profiles `joints` ([`run_with`]).
    pub fn main_with(targets: &[Target], joints: &[Joint]) -> ExitCode {
        let args: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let code = run_with(
            &args,
            targets,
            joints,
            &mut io::stdout().lock(),
            &mut io::stderr().lock(),
        );
        ExitCode::from(u8::try_from(code).unwrap_or(u8::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        N4F0C4, N4F1C3, N5F1C4, N6F1C5, N7F2C5,
        channel_cut::ChannelCutExt,
        congestion::CongestionExt,
        framing::{ConfigTuple, FramedInput, catalog},
        hetero::HeteroExt,
        knobs::KnobsExt,
        storage_io::StorageIoExt,
        utils::SetPartition,
    };
    use commonware_consensus::types::View;
    use commonware_utils::NZU32;
    use std::collections::BTreeSet;

    /// The labels `f` records on a fresh count.
    fn labels_of(f: impl FnOnce()) -> BTreeSet<&'static str> {
        reset();
        f();
        let labels = snapshot().into_keys().collect();
        reset();
        labels
    }

    fn term(length: u32) -> TermLength {
        TermLength::new(NZU32!(length))
    }

    /// An input with every field set: four nodes, one fault, single-view
    /// terms, a connected network and nothing armed.
    fn base() -> FuzzInput {
        let mut input = decode_input::<FuzzInput>(&[]).expect("the empty input decodes");
        input.configuration = N4F1C3;
        input.term_length = term(1);
        input.optimistic_views = ViewDelta::zero();
        input.handoff = Handoff::Wait;
        input.partition = Partition::Connected;
        input.degraded_network = false;
        input.degraded_victim = 3;
        input.forwarding = ForwardPolicy::Disabled;
        input.certify = CertifyChoice::Always;
        input.block_filter = BlockFilterChoice::None;
        input.sizes_enable = false;
        input.reporting = ReporterWiring::Solo;
        input.strategy = StrategyChoice::AnyScope;
        input.knobs = KnobPlan::DEFAULT;
        input.congestion = crate::congestion::CongestionPlan::OFF;
        input.hetero = HeteroPlan::DEFAULT;
        input.channel_cut = ChannelCutPlan::OFF;
        input.storage_io = crate::storage_io::StorageIoPlan::OFF;
        input.tape = Vec::new();
        input.raw_bytes = Vec::new();
        input
    }

    /// A storage plan on seven validators with two Byzantine ones records its second victim
    /// when the tape draws one, and the bit flip of the second plan; on four validators it
    /// records none.
    #[test]
    fn a_second_storage_victim_is_recorded() {
        use crate::storage_io::StorageIoPlan;
        use labels::fault;
        let plan = StorageIoExt { raw: [4, 0] }.resolve();
        let tape = |seed: u8| vec![seed; 16];
        let drawn = |seed: u8| plan.draw_second(7, 2, &tape(seed)).map(|(_, plan)| plan);
        let with_second = (0..=u8::MAX)
            .find(|seed| drawn(*seed).is_some_and(|second| second.mode != StorageIoMode::Bitflip))
            .expect("a tape draws a second plan");
        let flipped = (0..=u8::MAX)
            .find(|seed| drawn(*seed).is_some_and(|second| second.mode == StorageIoMode::Bitflip))
            .expect("a tape draws a second bit flip");
        let without = (0..=u8::MAX)
            .find(|seed| drawn(*seed).is_none())
            .expect("a tape draws no second plan");
        let run = |configuration, seed: u8, storage_io: StorageIoPlan| {
            let mut input = base();
            input.configuration = configuration;
            input.storage_io = storage_io;
            input.tape = tape(seed);
            modes(&input, false)
        };
        let two = |labels: &BTreeSet<&str>| labels.contains(fault::STORAGE_IO_TWO_VICTIMS);
        let flip = |labels: &BTreeSet<&str>| labels.contains(fault::STORAGE_IO_BITFLIP);
        let labels = run(N7F2C5, with_second, plan);
        assert!(labels.contains(fault::STORAGE_IO_ACTIVE) && two(&labels) && !flip(&labels));
        let labels = run(N7F2C5, flipped, plan);
        assert!(two(&labels) && flip(&labels));
        assert!(!two(&run(N7F2C5, without, plan)));
        assert!(!two(&run(N4F1C3, with_second, plan)));
        assert!(!two(&run(N7F2C5, with_second, StorageIoPlan::OFF)));
    }

    fn modes(input: &FuzzInput, reject_cert: bool) -> BTreeSet<&'static str> {
        labels_of(|| record_fuzz_input_modes(input, input.term_length, reject_cert))
    }

    const BASE: [&str; 9] = [
        labels::mode::N4,
        labels::mode::F1,
        labels::mode::HANDOFF_WAIT,
        labels::mode::TERM_1,
        labels::mode::LOOKAHEAD_ZERO,
        labels::mode::PARTITION_CONNECTED,
        labels::mode::FORWARDING_DISABLED,
        labels::mode::CERTIFY_ALWAYS,
        labels::mode::STRATEGY_ANY,
    ];

    #[test]
    fn the_base_input_records_one_label_per_axis() {
        assert_eq!(modes(&base(), false), BASE.into_iter().collect());
    }

    /// Each change of one field of the base input replaces the labels of
    /// `removed` with those of `added`.
    #[test]
    fn each_field_moves_its_own_labels() {
        use labels::{fault, mode};
        type Change = fn(&mut FuzzInput);
        let cases: Vec<(Change, Vec<&str>, Vec<&str>)> = vec![
            (
                |i| i.configuration = N4F0C4,
                vec![mode::F1, mode::STRATEGY_ANY],
                vec![mode::F0],
            ),
            (
                |i| {
                    i.configuration = N4F0C4;
                    i.partition = Partition::Adaptive(Vec::new());
                },
                vec![mode::F1, mode::PARTITION_CONNECTED],
                vec![mode::F0, mode::PARTITION_ADAPTIVE],
            ),
            (|i| i.configuration = N5F1C4, vec![mode::N4], vec![mode::N5]),
            (|i| i.configuration = N6F1C5, vec![mode::N4], vec![mode::N6]),
            (
                |i| i.configuration = N7F2C5,
                vec![mode::N4, mode::F1],
                vec![mode::N7, mode::F2],
            ),
            (
                |i| i.handoff = Handoff::Stage(()),
                vec![mode::HANDOFF_WAIT],
                vec![mode::HANDOFF_STAGE],
            ),
            (
                |i| i.handoff = Handoff::Vote(()),
                vec![mode::HANDOFF_WAIT],
                vec![mode::HANDOFF_VOTE],
            ),
            (
                |i| i.partition = Partition::Static(SetPartition::n4(1)),
                vec![mode::PARTITION_CONNECTED],
                vec![mode::PARTITION_STATIC],
            ),
            (
                |i| i.partition = Partition::Adaptive(Vec::new()),
                vec![mode::PARTITION_CONNECTED],
                vec![mode::PARTITION_ADAPTIVE],
            ),
            (
                |i| i.degraded_network = true,
                vec![],
                vec![mode::DEGRADED_ACTIVE, mode::DEGRADED_VICTIM_3],
            ),
            (
                |i| {
                    i.degraded_network = true;
                    i.partition = Partition::Static(SetPartition::n4(1));
                },
                vec![mode::PARTITION_CONNECTED],
                vec![mode::PARTITION_STATIC],
            ),
            (
                |i| i.forwarding = ForwardPolicy::SilentVoters,
                vec![mode::FORWARDING_DISABLED],
                vec![mode::FORWARDING_SILENT_VOTERS],
            ),
            (
                |i| i.forwarding = ForwardPolicy::SilentLeader,
                vec![mode::FORWARDING_DISABLED],
                vec![mode::FORWARDING_SILENT_LEADER],
            ),
            (
                |i| i.certify = CertifyChoice::SinglePending { target_idx: 1 },
                vec![mode::CERTIFY_ALWAYS],
                vec![mode::CERTIFY_PENDING],
            ),
            (
                |i| i.certify = CertifyChoice::SingleCancel { target_idx: 1 },
                vec![mode::CERTIFY_ALWAYS],
                vec![mode::CERTIFY_CANCEL],
            ),
            (
                |i| i.certify = CertifyChoice::RejectView { view: View::new(2) },
                vec![mode::CERTIFY_ALWAYS],
                vec![],
            ),
            (
                |i| {
                    i.block_filter = BlockFilterChoice::DropRecipient {
                        view: View::new(1),
                        target_idx: 2,
                    }
                },
                vec![],
                vec![mode::WITHHOLD_ACTIVE],
            ),
            (
                |i| i.reporting = ReporterWiring::SecondSlot,
                vec![],
                vec![mode::REPORTING_NON_SOLO],
            ),
            (
                |i| {
                    i.strategy = StrategyChoice::SmallScope {
                        fault_rounds: 1,
                        fault_rounds_bound: 2,
                    }
                },
                vec![mode::STRATEGY_ANY],
                vec![mode::STRATEGY_SMALL],
            ),
            (
                |i| {
                    i.strategy = StrategyChoice::FutureScope {
                        fault_rounds: 1,
                        fault_rounds_bound: 2,
                    }
                },
                vec![mode::STRATEGY_ANY],
                vec![mode::STRATEGY_FUTURE],
            ),
            (
                |i| {
                    i.strategy = StrategyChoice::HeaderScope {
                        fault_rounds: 1,
                        fault_rounds_bound: 2,
                        mutation: crate::strategy::HeaderMutation::PreviousParent,
                    }
                },
                vec![mode::STRATEGY_ANY],
                vec![mode::STRATEGY_HEADER],
            ),
            (
                |i| {
                    i.strategy = StrategyChoice::SplitHeader {
                        fault_rounds: 1,
                        fault_rounds_bound: 2,
                    }
                },
                vec![mode::STRATEGY_ANY],
                vec![],
            ),
            (
                |i| i.knobs = KnobsExt { raw: [10, 0, 0, 0] }.resolve(),
                vec![],
                vec![fault::KNOBS_SAFE],
            ),
            (
                |i| i.knobs = KnobsExt { raw: [14, 0, 0, 0] }.resolve(),
                vec![],
                vec![fault::KNOBS_AGGRESSIVE],
            ),
            (
                |i| i.congestion = CongestionExt { raw: [4, 0] }.resolve(),
                vec![],
                vec![fault::UNCLOG_BURST],
            ),
            (
                |i| i.congestion = CongestionExt { raw: [5, 0] }.resolve(),
                vec![],
                vec![fault::CONGESTION_TEMP],
            ),
            (
                |i| i.congestion = CongestionExt { raw: [7, 0] }.resolve(),
                vec![],
                vec![fault::CONGESTION_PERSIST],
            ),
            (
                |i| i.hetero = HeteroExt { raw: [4, 0] }.resolve(),
                vec![],
                vec![fault::HETERO_ACTIVE],
            ),
            (
                |i| i.channel_cut = cut(4, false),
                vec![],
                vec![fault::CHANNEL_CUT_TEMP],
            ),
            (
                |i| i.channel_cut = cut(7, false),
                vec![],
                vec![fault::CHANNEL_CUT_PERSIST],
            ),
            (
                |i| i.channel_cut = cut(4, true),
                vec![],
                vec![fault::CHANNEL_CUT_TEMP, fault::CHANNEL_CUT_BLOCK_RELAY],
            ),
            (
                |i| i.storage_io = StorageIoExt { raw: [4, 0] }.resolve(),
                vec![],
                vec![fault::STORAGE_IO_ACTIVE],
            ),
            (
                |i| i.storage_io = StorageIoExt { raw: [6, 0] }.resolve(),
                vec![],
                vec![fault::STORAGE_IO_ACTIVE, fault::STORAGE_IO_BITFLIP],
            ),
        ];
        for (index, (change, removed, added)) in cases.into_iter().enumerate() {
            let mut input = base();
            change(&mut input);
            let mut expected: BTreeSet<&str> = BASE.into_iter().collect();
            for label in &removed {
                assert!(
                    expected.remove(label),
                    "case {index}: {label} is not a base label"
                );
            }
            expected.extend(added);
            assert_eq!(modes(&input, false), expected, "case {index}");
        }
    }

    /// The size label follows the plan armed on the thread, not the input's
    /// `sizes_enable`: a run that arms no plan, or one whose sizes all keep
    /// their defaults, records none.
    #[test]
    fn the_size_label_follows_the_armed_plan() {
        let mut input = base();
        input.sizes_enable = true;
        input.tape = vec![1; 8];
        assert_eq!(modes(&input, false), BASE.into_iter().collect());
        let unarmed = crate::sizes::arm(&[]);
        assert_eq!(modes(&input, false), BASE.into_iter().collect());
        drop(unarmed);
        let forced = crate::sizes::force(crate::sizes::Sizes::SMALLEST);
        let mut expected: BTreeSet<&str> = BASE.into_iter().collect();
        expected.insert(labels::mode::SIZES_ARMED);
        assert_eq!(modes(&input, false), expected);
        drop(forced);
        assert_eq!(modes(&input, false), BASE.into_iter().collect());
    }

    /// The labels that need state outside the input: the rejected view and
    /// the per-request handoff answers.
    #[test]
    fn rejection_and_per_request_handoff_come_from_outside_the_input() {
        let mut expected: BTreeSet<&str> = BASE.into_iter().collect();
        expected.insert(labels::mode::REJECT_CERT_ARMED);
        assert_eq!(modes(&base(), true), expected);

        let guard = block_relay::arm_per_request_forced(&[1; 8]).expect("a tape arms it");
        let armed = modes(&base(), false);
        drop(guard);
        let mut expected: BTreeSet<&str> = BASE.into_iter().collect();
        expected.insert(labels::mode::HANDOFF_PER_REQUEST);
        assert_eq!(armed, expected);
    }

    /// A channel cut of the mode selector `mode`, with or without the block
    /// relay among its channels (the bits above the mode select them).
    fn cut(mode: u8, block_relay: bool) -> ChannelCutPlan {
        (0..32u8)
            .map(|channels| {
                ChannelCutExt {
                    raw: [mode | channels << 3, 0],
                }
                .resolve()
            })
            .find(|plan| plan.is_active() && plan.cuts_block_relay() == block_relay)
            .expect("some channel selector picks the channels")
    }

    /// The lookahead class against the term length, with no lookahead at all
    /// for a single-view term, whatever the input carries.
    #[test]
    fn the_lookahead_is_classed_against_the_term() {
        use labels::mode;
        let cases = [
            (1, 0, [mode::TERM_1, mode::LOOKAHEAD_ZERO]),
            (1, 3, [mode::TERM_1, mode::LOOKAHEAD_ZERO]),
            (3, 0, [mode::TERM_MULTI, mode::LOOKAHEAD_ZERO]),
            (3, 1, [mode::TERM_MULTI, mode::LOOKAHEAD_INSIDE]),
            (3, 2, [mode::TERM_MULTI, mode::LOOKAHEAD_INSIDE]),
            (3, 3, [mode::TERM_MULTI, mode::LOOKAHEAD_BOUNDARY]),
            (3, 5, [mode::TERM_MULTI, mode::LOOKAHEAD_ABOVE]),
        ];
        for (length, lookahead, expected) in cases {
            let labels =
                labels_of(|| record_term_and_lookahead(term(length), ViewDelta::new(lookahead)));
            assert_eq!(
                labels,
                expected.into_iter().collect(),
                "term {length} lookahead {lookahead}"
            );
        }
    }

    /// A quiet pair at term length 1 decodes to a vote handoff, a connected
    /// network without degraded links and one optimistic view; its labels are
    /// those of the coerced input, with no lookahead at a single-view term.
    #[test]
    fn a_quiet_pair_records_its_coerced_modes() {
        let mut extensions = <catalog::Standard as ConfigTuple>::mild_default();
        extensions.1.term = 0;
        extensions.1.lookahead = 0x0f;
        extensions.1.handoff = 0;
        extensions.2.configuration = 14;
        extensions.2.partition = 1;
        extensions.2.degraded = 7;
        let bytes = FramedInput {
            extensions,
            tape: vec![0; MIN_TAPE_LEN],
        }
        .encode();
        let input = decode_input::<FuzzInput>(&bytes).expect("every input decodes");
        assert_eq!(input.optimistic_views, ViewDelta::new(1));
        let labels = modes(&input, false);
        use labels::mode;
        for label in [
            mode::N4,
            mode::F0,
            mode::HANDOFF_VOTE,
            mode::TERM_1,
            mode::LOOKAHEAD_ZERO,
            mode::PARTITION_CONNECTED,
            mode::CERTIFY_ALWAYS,
        ] {
            assert!(labels.contains(label), "{label} missing from {labels:?}");
        }
        for label in [
            mode::HANDOFF_WAIT,
            mode::PARTITION_STATIC,
            mode::DEGRADED_ACTIVE,
            mode::LOOKAHEAD_INSIDE,
            mode::WITHHOLD_ACTIVE,
        ] {
            assert!(!labels.contains(label), "{label} in {labels:?}");
        }
    }

    /// Every mode label and every fault label the input carries is reachable
    /// from some input; the fault labels of the wrappers are not.
    #[test]
    fn every_input_label_is_reachable() {
        use labels::{fault, mode};
        let mut reached = BTreeSet::new();
        let configurations = [N4F0C4, N4F1C3, N5F1C4, N6F1C5, N7F2C5];
        for configuration in configurations {
            for victim in 0..configuration.n as usize {
                let mut input = base();
                input.configuration = configuration;
                input.degraded_network = true;
                input.degraded_victim = victim;
                reached.extend(modes(&input, false));
            }
        }
        let mut input = base();
        input.handoff = Handoff::Stage(());
        input.forwarding = ForwardPolicy::SilentVoters;
        input.certify = CertifyChoice::SinglePending { target_idx: 1 };
        input.block_filter = BlockFilterChoice::DropRecipient {
            view: View::new(1),
            target_idx: 2,
        };
        input.sizes_enable = true;
        input.tape = vec![1; 8];
        input.reporting = ReporterWiring::EmptySlot;
        input.strategy = StrategyChoice::SmallScope {
            fault_rounds: 1,
            fault_rounds_bound: 1,
        };
        input.knobs = KnobsExt { raw: [10, 0, 0, 0] }.resolve();
        input.congestion = CongestionExt { raw: [5, 0] }.resolve();
        input.hetero = HeteroExt { raw: [4, 0] }.resolve();
        input.storage_io = StorageIoExt { raw: [6, 0] }.resolve();
        input.channel_cut = cut(4, true);
        input.partition = Partition::Static(SetPartition::n4(1));
        let sizes = crate::sizes::force(crate::sizes::Sizes::SMALLEST);
        reached.extend(modes(&input, true));
        drop(sizes);
        let guard = block_relay::arm_per_request_forced(&[1; 8]);
        input.handoff = Handoff::Vote(());
        input.forwarding = ForwardPolicy::SilentLeader;
        input.certify = CertifyChoice::SingleCancel { target_idx: 1 };
        input.strategy = StrategyChoice::FutureScope {
            fault_rounds: 1,
            fault_rounds_bound: 1,
        };
        input.knobs = KnobsExt { raw: [14, 0, 0, 0] }.resolve();
        input.congestion = CongestionExt { raw: [7, 1] }.resolve();
        input.channel_cut = cut(7, false);
        input.partition = Partition::Adaptive(Vec::new());
        reached.extend(modes(&input, false));
        drop(guard);
        input.congestion = crate::congestion::CongestionPlan::BURST_ONLY;
        input.strategy = StrategyChoice::HeaderScope {
            fault_rounds: 1,
            fault_rounds_bound: 1,
            mutation: crate::strategy::HeaderMutation::PreviousParent,
        };
        input.term_length = term(3);
        for lookahead in [0, 1, 3, 5] {
            input.optimistic_views = ViewDelta::new(lookahead);
            reached.extend(modes(&input, false));
        }
        let mut input = base();
        input.configuration = N7F2C5;
        input.storage_io = StorageIoExt { raw: [4, 0] }.resolve();
        input.tape = (0..=u8::MAX)
            .map(|seed| vec![seed; 16])
            .find(|tape| input.storage_io.draw_second(7, 2, tape).is_some())
            .expect("a tape draws a second victim");
        reached.extend(modes(&input, false));
        let wrappers = [
            fault::CLOG_ACTIVE,
            fault::SLOW_ACTIVE,
            fault::CRASH_ACTIVE,
            fault::TORN_CRASH_ACTIVE,
            fault::TORN_GARBAGE,
            fault::VERIFY_DELAY_ACTIVE,
            fault::GRAY_FAILURE_ACTIVE,
            fault::ROLLBACK_ACTIVE,
            fault::STORAGE_LATENCY_ACTIVE,
            fault::LATE_TIMER_ACTIVE,
        ];
        let expected: BTreeSet<&str> = mode::ALL
            .iter()
            .chain(fault::ALL)
            .copied()
            .filter(|label| !wrappers.contains(label))
            .collect();
        assert_eq!(reached, expected);
    }

    #[test]
    fn label_lists_are_unique_and_prefixed() {
        let lists: [(&[&str], &str); 5] = [
            (labels::input::ALL, "input_"),
            (labels::mode::ALL, "mode_"),
            (labels::fault::ALL, "fault_"),
            (labels::oracle::ALL, "oracle_"),
            (labels::audit::ALL, "audit_"),
        ];
        let mut seen = BTreeSet::new();
        for (list, prefix) in lists {
            for label in list {
                assert!(label.starts_with(prefix), "{label}");
                assert!(seen.insert(*label), "{label} twice");
            }
        }
    }

    #[test]
    fn inputs_are_classed_by_length() {
        use labels::input;
        assert_eq!(input::class(0, Some(28)), input::EMPTY);
        assert_eq!(input::class(1, Some(28)), input::SHORT);
        assert_eq!(input::class(27, Some(28)), input::SHORT);
        assert_eq!(input::class(28, Some(28)), input::NORMAL);
        assert_eq!(input::class(0, None), input::EMPTY);
        assert_eq!(input::class(1, None), input::NORMAL);
    }

    fn counts(entries: &[(&'static str, u64)]) -> BTreeMap<&'static str, u64> {
        entries.iter().copied().collect()
    }

    #[test]
    fn record_run_adds_up_runs_hits_and_classes() {
        let mut report = CampaignReport::new("target");
        report.record_run(0, Some(10), &counts(&[("a", 2)]), &counts(&[]));
        report.record_run(
            4,
            Some(10),
            &counts(&[("a", 1), ("b", 3), ("zero", 0)]),
            &counts(&[("disrupter", 5)]),
        );
        report.record_run(10, Some(10), &counts(&[]), &counts(&[("disrupter", 1)]));
        report.record_run(4, None, &counts(&[("b", 1)]), &counts(&[]));
        assert_eq!(report.runs, 4);
        assert_eq!(report.lengths, vec![0, 4, 10, 4]);
        assert_eq!(report.empty_inputs, 1);
        assert_eq!(report.short_inputs, 1);
        assert_eq!(report.prefixed_runs, 3);
        let map = |entries: &[(&str, u64)]| -> BTreeMap<String, u64> {
            entries
                .iter()
                .map(|(label, value)| ((*label).to_string(), *value))
                .collect()
        };
        assert_eq!(
            report.total_hits,
            map(&[
                ("a", 3),
                ("b", 4),
                ("byzantine:disrupter", 6),
                ("input_empty", 1),
                ("input_normal", 2),
                ("input_short", 1),
            ])
        );
        assert_eq!(
            report.runs_reached,
            map(&[
                ("a", 2),
                ("b", 2),
                ("byzantine:disrupter", 2),
                ("input_empty", 1),
                ("input_normal", 2),
                ("input_short", 1),
            ])
        );
    }

    #[test]
    fn a_class_label_in_the_counts_is_counted_once_per_run() {
        let mut report = CampaignReport::new("target");
        report.record_run(
            3,
            None,
            &counts(&[(labels::input::NORMAL, 2)]),
            &counts(&[]),
        );
        assert_eq!(report.runs_reached[labels::input::NORMAL], 1);
        assert_eq!(report.total_hits[labels::input::NORMAL], 3);
    }

    #[test]
    fn length_summary_takes_nearest_rank_quantiles() {
        let mut report = CampaignReport::new("target");
        for len in [10, 0, 30, 20, 40] {
            report.record_run(len, Some(15), &counts(&[]), &counts(&[]));
        }
        assert_eq!(
            report.length_summary(),
            LengthSummary {
                min: 0,
                p50: 20,
                p90: 40,
                max: 40,
                short_pct: Some(20.0),
            }
        );
        assert_eq!(
            CampaignReport::new("empty").length_summary(),
            LengthSummary {
                min: 0,
                p50: 0,
                p90: 0,
                max: 0,
                short_pct: None,
            }
        );
        let mut one = CampaignReport::new("one");
        one.record_run(7, None, &counts(&[]), &counts(&[]));
        let summary = one.length_summary();
        assert_eq!(
            (summary.min, summary.p50, summary.p90, summary.max),
            (7, 7, 7, 7)
        );
        assert_eq!(summary.short_pct, None);
        let text = one.format_text(&[]);
        assert!(text.contains("short inputs: n/a\n"), "{text}");
        let json = one.format_json(&[]);
        assert!(json.contains(",\"short_pct\":null,"), "{json}");
    }

    #[test]
    fn the_gate_names_every_missing_label_in_profile_order() {
        let mut report = CampaignReport::new("target");
        report.record_run(9, None, &counts(&[("a", 1), ("b", 2)]), &counts(&[]));
        assert_eq!(report.check_gate(&["b", "a", "input_normal"]), Ok(()));
        assert_eq!(report.missing(&["b", "a"]), Vec::<&str>::new());
        assert_eq!(
            report.check_gate(&["d", "a", "c", "input_empty"]),
            Err(vec!["d", "c", "input_empty"])
        );
        assert_eq!(report.check_gate(&[]), Ok(()));
        assert_eq!(
            CampaignReport::new("none").check_gate(&["a"]),
            Err(vec!["a"])
        );
    }

    fn sample_report(order: &[usize]) -> CampaignReport {
        let runs: [(usize, &[(&'static str, u64)]); 3] = [
            (0, &[("mode_n4", 1)]),
            (3, &[("mode_n4", 1), ("oracle_safety_measured", 1)]),
            (40, &[("mode_n5", 2)]),
        ];
        let mut report = CampaignReport::new("exp_\"target\"");
        for &index in order {
            let (len, reach) = runs[index];
            report.record_run(len, Some(28), &counts(reach), &counts(&[]));
        }
        report
    }

    #[test]
    fn the_formats_are_deterministic() {
        let required = ["mode_n4", "mode_n6"];
        let one = sample_report(&[0, 1, 2]);
        let other = sample_report(&[2, 0, 1]);
        assert_eq!(one.format_text(&required), other.format_text(&required));
        assert_eq!(one.format_json(&required), other.format_json(&required));
        assert_eq!(
            one.format_json(&required),
            one.clone().format_json(&required)
        );
    }

    #[test]
    fn the_json_report_has_a_fixed_shape() {
        let report = sample_report(&[0, 1, 2]);
        assert_eq!(
            report.format_json(&["mode_n4", "mode_n6"]),
            concat!(
                "{\"target\":\"exp_\\\"target\\\"\",\"runs\":3,",
                "\"lengths\":{\"min\":0,\"p50\":3,\"p90\":40,\"max\":40},",
                "\"short_inputs\":1,\"short_pct\":33.33,\"empty_inputs\":1,\"labels\":[",
                "{\"label\":\"input_empty\",\"runs_reached\":1,\"pct\":33.33,\"total_hits\":1},",
                "{\"label\":\"input_normal\",\"runs_reached\":1,\"pct\":33.33,\"total_hits\":1},",
                "{\"label\":\"input_short\",\"runs_reached\":1,\"pct\":33.33,\"total_hits\":1},",
                "{\"label\":\"mode_n4\",\"runs_reached\":2,\"pct\":66.67,\"total_hits\":2},",
                "{\"label\":\"mode_n5\",\"runs_reached\":1,\"pct\":33.33,\"total_hits\":2},",
                "{\"label\":\"oracle_safety_measured\",\"runs_reached\":1,\"pct\":33.33,\"total_hits\":1}",
                "],\"oracle_liveness_checked\":0,\"oracle_liveness_safety_only\":0,",
                "\"min_liveness_checked_pct\":null,\"liveness_floor_passed\":null,",
                "\"required\":[\"mode_n4\",\"mode_n6\"],\"missing\":[\"mode_n6\"]}",
            )
        );
    }

    #[test]
    fn the_text_report_lists_reached_and_missing_labels() {
        let text = sample_report(&[0, 1, 2]).format_text(&["mode_n4", "mode_n6"]);
        assert!(
            text.starts_with("target: exp_\"target\"\nruns: 3\n"),
            "{text}"
        );
        assert!(
            text.contains("lengths: min=0 p50=3 p90=40 max=40\n"),
            "{text}"
        );
        assert!(text.contains("short inputs: 1 (33.33%)\n"), "{text}");
        assert!(text.contains("  mode_n4 2 66.67% 2\n"), "{text}");
        assert!(text.ends_with("missing required: mode_n6\n"), "{text}");
        let all = sample_report(&[0, 1, 2]).format_text(&["mode_n5"]);
        assert!(all.ends_with("missing required: none\n"), "{all}");
    }

    #[test]
    fn json_strings_escape_quotes_backslashes_and_controls() {
        assert_eq!(json_string("a\"b\\c\nd\u{1}"), "\"a\\\"b\\\\c\\nd\\u0001\"");
        assert_eq!(json_strings(&[]), "[]");
        assert_eq!(json_strings(&["x", "y"]), "[\"x\",\"y\"]");
    }

    #[test]
    fn a_profile_requires_more_in_execute_mode() {
        let profile = RequiredProfile {
            target: "t",
            prefix_len: Some(20),
            decode_required: &["a"],
            execute_required: &["b"],
            min_liveness_checked_pct: None,
        };
        assert_eq!(profile.required(audit::Mode::Decode), vec!["a"]);
        assert_eq!(profile.required(audit::Mode::Execute), vec!["a", "b"]);
        assert_eq!(profile.prefix_plus_min_tape(), Some(20 + MIN_TAPE_LEN));
    }

    /// The floor holds at its exact share and fails one run below it, at any
    /// count; a floor above zero needs a run.
    #[test]
    fn the_liveness_floor_is_an_exact_integer_share() {
        let passed = |checked, runs, floor_pct| {
            LivenessFloor {
                checked,
                runs,
                floor_pct,
            }
            .passed()
        };
        assert!(passed(20, 100, 20));
        assert!(!passed(19, 100, 20));
        assert!(passed(1, 3, 33));
        assert!(!passed(1, 3, 34));
        assert!(passed(100, 100, 100));
        assert!(!passed(99, 100, 100));
        assert!(!passed(0, 0, 1));
        assert!(!passed(0, 5, 1));
        assert!(passed(0, 0, 0));
        assert!(passed(0, 5, 0));
        assert!(passed(u64::MAX, u64::MAX, 100));
        assert!(!passed(u64::MAX - 1, u64::MAX, 100));
        assert!(passed(u64::MAX / 2 + 1, u64::MAX, 50));
        assert!(!passed(u64::MAX / 2, u64::MAX, 50));
    }

    /// A floor applies in execute mode only, and a profile has one exactly
    /// when its execute mode requires the checked verdict.
    #[test]
    fn a_profile_has_a_floor_exactly_when_it_checks_liveness() {
        let profile = RequiredProfile {
            target: "t",
            prefix_len: None,
            decode_required: &["a"],
            execute_required: &[labels::oracle::LIVENESS_CHECKED],
            min_liveness_checked_pct: Some(30),
        };
        assert_eq!(profile.liveness_floor(audit::Mode::Decode), None);
        assert_eq!(profile.liveness_floor(audit::Mode::Execute), Some(30));
        assert_eq!(profile.validate_floor(), Ok(()));
        for (floor, expected) in [
            (
                None,
                "t requires oracle_liveness_checked and has no liveness floor",
            ),
            (Some(0), "t has a liveness floor of 0%, outside 1 to 100"),
            (
                Some(101),
                "t has a liveness floor of 101%, outside 1 to 100",
            ),
        ] {
            let floored = RequiredProfile {
                min_liveness_checked_pct: floor,
                ..profile
            };
            assert_eq!(floored.validate_floor(), Err(expected.to_string()));
        }
        let unchecked = RequiredProfile {
            execute_required: &["b"],
            min_liveness_checked_pct: None,
            ..profile
        };
        assert_eq!(unchecked.validate_floor(), Ok(()));
        let floored = RequiredProfile {
            min_liveness_checked_pct: Some(30),
            ..unchecked
        };
        assert_eq!(
            floored.validate_floor(),
            Err(
                "t has a liveness floor of 30% and does not require oracle_liveness_checked"
                    .to_string()
            )
        );
    }

    /// A report with a floor gives the share of checked runs and its verdict
    /// in both formats.
    #[test]
    fn a_report_gives_its_liveness_floor() {
        let mut report = CampaignReport::new("t");
        for verdict in [
            labels::oracle::LIVENESS_CHECKED,
            labels::oracle::LIVENESS_SAFETY_ONLY,
            labels::oracle::LIVENESS_SAFETY_ONLY,
            labels::oracle::LIVENESS_SAFETY_ONLY,
        ] {
            report.record_run(9, None, &counts(&[(verdict, 1)]), &counts(&[]));
        }
        assert_eq!(report.liveness_floor(), None);
        assert!(!report.format_text(&[]).contains("liveness floor"));
        report.liveness_floor_pct = Some(25);
        assert_eq!(
            report.liveness_floor(),
            Some(LivenessFloor {
                checked: 1,
                runs: 4,
                floor_pct: 25,
            })
        );
        let json = report.format_json(&[]);
        assert!(
            json.contains(concat!(
                ",\"oracle_liveness_checked\":1,\"oracle_liveness_safety_only\":3,",
                "\"min_liveness_checked_pct\":25,\"liveness_floor_passed\":true,\"required\":[]"
            )),
            "{json}"
        );
        let text = report.format_text(&[]);
        assert!(
            text.contains(
                "liveness floor: 1 of 4 runs (25.00%) reached oracle_liveness_checked, floor 25%: passed\nrequired: 0\n"
            ),
            "{text}"
        );
        report.liveness_floor_pct = Some(26);
        let json = report.format_json(&[]);
        assert!(
            json.contains("\"min_liveness_checked_pct\":26,\"liveness_floor_passed\":false"),
            "{json}"
        );
        let text = report.format_text(&[]);
        assert!(text.contains(", floor 26%: failed\n"), "{text}");
    }

    mod joint {
        use super::{
            super::{
                AxisValue, CampaignReport, Exclusion, ExtraCell, Gap, JointAxis, JointProfile,
                JointWitnesses, MissingCell, labels, record_audit_modes,
            },
            counts, labels_of, term,
        };
        use crate::mode_liveness::ElectorKind;
        use commonware_consensus::types::ViewDelta;
        use labels::oracle;
        use std::collections::BTreeSet;

        const fn value(name: &'static str, all: &'static [&'static str]) -> AxisValue {
            AxisValue {
                name,
                all,
                any: &[],
                none: &[],
                safety_only: false,
            }
        }

        const X0: AxisValue = value("x0", &["label_x0"]);
        const X1: AxisValue = value("x1", &["label_x1"]);
        const Y0: AxisValue = value("y0", &["label_y0"]);
        const Y1: AxisValue = AxisValue {
            name: "y1",
            all: &[],
            any: &["label_y1", "label_y1_alias"],
            none: &["label_y0"],
            safety_only: false,
        };
        const Z0: AxisValue = value("z0", &["label_z0"]);
        const Z1: AxisValue = value("z1", &["label_z1"]);
        const Z2: AxisValue = AxisValue {
            safety_only: true,
            ..value("z2", &["label_z2"])
        };

        const CHECKED: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];
        const SAFETY_ONLY: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_SAFETY_ONLY];

        static PROFILE: JointProfile = JointProfile {
            name: "test",
            axes: &[
                JointAxis {
                    name: "x",
                    values: &[X0, X1],
                },
                JointAxis {
                    name: "y",
                    values: &[Y0, Y1],
                },
                JointAxis {
                    name: "z",
                    values: &[Z0, Z1, Z2],
                },
            ],
            excluded: &[Exclusion {
                first: "x1",
                second: "z2",
                reason: "x1 has no z2",
            }],
            extra: &[ExtraCell {
                values: &[X0, Y1, Z1],
                events: &["label_event"],
            }],
            oracle: CHECKED,
            safety_only_oracle: SAFETY_ONLY,
            shown: &[oracle::LIVENESS_CHECKED],
        };

        /// The joint witnesses of runs that each reached `labels` and, when
        /// `executed` is set, the safety label and the liveness verdict its
        /// modes give: safety only beside `label_z2`, checked otherwise.
        fn witnesses(runs: &[(&[&'static str], bool)]) -> JointWitnesses {
            let mut report = CampaignReport::with_joint("test", &PROFILE);
            for (labels, executed) in runs {
                let mut reached: Vec<(&'static str, u64)> =
                    labels.iter().map(|label| (*label, 1)).collect();
                if *executed {
                    reached.push((oracle::SAFETY_MEASURED, 1));
                    reached.push(if labels.contains(&"label_z2") {
                        (oracle::LIVENESS_SAFETY_ONLY, 1)
                    } else {
                        (oracle::LIVENESS_CHECKED, 1)
                    });
                }
                report.record_run(40, None, &counts(&reached), &counts(&[]));
            }
            report.joint.expect("a joint report")
        }

        fn gap(witnesses: &JointWitnesses, values: &[&str]) -> Option<Gap> {
            witnesses
                .missing_pairs()
                .into_iter()
                .find(|cell| cell.values == values)
                .map(|cell| cell.gap)
        }

        #[test]
        fn the_test_profile_is_valid() {
            assert_eq!(PROFILE.validate(), Ok(()));
        }

        /// A run that takes `x0` alone and another that takes `y0` alone
        /// witness neither pair cell of both; one run that takes both and
        /// reaches the oracle witnesses it.
        #[test]
        fn a_pair_needs_one_run_with_both_values() {
            let apart = witnesses(&[(&["label_x0"], true), (&["label_y0"], true)]);
            assert_eq!(gap(&apart, &["x0", "y0"]), Some(Gap::NotReached));
            let together = witnesses(&[(&["label_x0", "label_y0"], true)]);
            assert_eq!(gap(&together, &["x0", "y0"]), None);
        }

        /// A run that takes both values but reaches no oracle label, as a
        /// decode audit does, leaves the cell decoded only; a run that reaches
        /// one oracle label of two leaves it unwitnessed.
        #[test]
        fn a_witness_needs_every_oracle_label() {
            let decoded = witnesses(&[(&["label_x0", "label_y0"], false)]);
            assert_eq!(gap(&decoded, &["x0", "y0"]), Some(Gap::DecodedOnly));
            for partial in [oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED] {
                let run = witnesses(&[(&["label_x0", "label_y0", partial], false)]);
                assert_eq!(
                    gap(&run, &["x0", "y0"]),
                    Some(Gap::Unwitnessed),
                    "{partial}"
                );
            }
            let both = witnesses(&[(&["label_x0", "label_y0", CHECKED[0], CHECKED[1]], false)]);
            assert_eq!(gap(&both, &["x0", "y0"]), None);
        }

        /// A cell without a safety-only value needs a checked run that takes
        /// no safety-only value, and one with `z2` a safety-only run: another
        /// verdict, an unmeasured run, or a run that takes `z2` beside a cell
        /// without it, leaves the cell unwitnessed.
        #[test]
        fn a_cell_needs_the_verdict_of_its_class() {
            let checked = |values: &'static [&'static str]| [values, CHECKED].concat();
            let safety_only = |values: &'static [&'static str]| [values, SAFETY_ONLY].concat();
            let unmeasured = |values: &'static [&'static str]| {
                [
                    values,
                    &[oracle::SAFETY_MEASURED, oracle::LIVENESS_UNMEASURED],
                ]
                .concat()
            };
            let cases: [(Vec<&'static str>, &[&str], Option<Gap>); 8] = [
                (checked(&["label_x0", "label_y0"]), &["x0", "y0"], None),
                (
                    safety_only(&["label_x0", "label_y0"]),
                    &["x0", "y0"],
                    Some(Gap::Unwitnessed),
                ),
                (
                    unmeasured(&["label_x0", "label_y0"]),
                    &["x0", "y0"],
                    Some(Gap::Unwitnessed),
                ),
                (safety_only(&["label_x0", "label_z2"]), &["x0", "z2"], None),
                (
                    checked(&["label_x0", "label_z2"]),
                    &["x0", "z2"],
                    Some(Gap::Unwitnessed),
                ),
                (
                    unmeasured(&["label_x0", "label_z2"]),
                    &["x0", "z2"],
                    Some(Gap::Unwitnessed),
                ),
                // A run that takes `z2` is safety-only, whatever its verdict:
                // it witnesses no cell without a safety-only value.
                (
                    checked(&["label_x0", "label_y0", "label_z2"]),
                    &["x0", "y0"],
                    Some(Gap::Unwitnessed),
                ),
                (
                    safety_only(&["label_x0", "label_y0", "label_z2"]),
                    &["x0", "y0"],
                    Some(Gap::Unwitnessed),
                ),
            ];
            for (labels, cell, expected) in cases {
                let run = witnesses(&[(&labels, false)]);
                assert_eq!(gap(&run, cell), expected, "{labels:?}");
            }
        }

        /// A value of `any` and `none` labels: `y1` holds with either alias
        /// and never beside `label_y0`.
        #[test]
        fn a_value_holds_on_its_label_predicate() {
            let reached =
                |labels: &'static [&'static str]| move |label: &str| labels.contains(&label);
            assert!(Y1.holds(reached(&["label_y1"])));
            assert!(Y1.holds(reached(&["label_y1_alias"])));
            assert!(!Y1.holds(reached(&[])));
            assert!(!Y1.holds(reached(&["label_y1", "label_y0"])));
            assert!(X0.holds(reached(&["label_x0", "other"])));
        }

        /// An excluded pair is never missing and prints as excluded; an extra
        /// cell needs one run with all of its values that also reached its
        /// events.
        #[test]
        fn exclusions_are_not_required_and_extra_cells_are() {
            let none = witnesses(&[]);
            let missing = none.missing_pairs();
            assert!(missing.iter().all(|cell| cell.values != ["x1", "z2"]));
            assert!(missing.contains(&MissingCell {
                values: vec!["x0", "y1", "z1"],
                gap: Gap::NotReached,
            }));
            // 2*2 + 2*3 + 2*3 pair cells, one excluded, and one extra cell.
            assert_eq!(missing.len(), 16 - 1 + 1);
            let pairs = witnesses(&[
                (&["label_x0", "label_y1"], true),
                (&["label_y1", "label_z1"], true),
                (&["label_x0", "label_z1"], true),
            ]);
            assert_eq!(gap(&pairs, &["x0", "y1"]), None);
            assert_eq!(gap(&pairs, &["x0", "y1", "z1"]), Some(Gap::NotReached));
            let triple = witnesses(&[(&["label_x0", "label_y1", "label_z1"], true)]);
            assert_eq!(gap(&triple, &["x0", "y1"]), None);
            assert_eq!(gap(&triple, &["x0", "y1", "z1"]), Some(Gap::Unwitnessed));
            let event = witnesses(&[(&["label_x0", "label_y1", "label_z1", "label_event"], true)]);
            assert_eq!(gap(&event, &["x0", "y1", "z1"]), None);
            let text = none.format_text();
            let empty = "0/0 oracle_liveness_checked=0 EMPTY";
            assert!(
                text.contains(&format!("  x1: z0 {empty} | z1 {empty} | z2 --\n")),
                "{text}"
            );
            assert!(text.contains("  x1 x z2: x1 has no z2\n"), "{text}");
            assert!(
                text.contains(&format!("  x0 x y1 x z1 [label_event]: {empty}\n")),
                "{text}"
            );
            assert!(
                text.contains("witness: oracle_safety_measured oracle_liveness_checked; with a safety-only value (z2): oracle_safety_measured oracle_liveness_safety_only\n"),
                "{text}"
            );
        }

        /// The labels of the values of `row`.
        fn row_run(row: &[&'static AxisValue]) -> Vec<&'static str> {
            row.iter()
                .flat_map(|value| value.all.iter().chain(value.any.iter().take(1)))
                .copied()
                .collect()
        }

        /// The rows of the covering array each take one value of every axis,
        /// no excluded pair and a safety-only value only beside the safety-only
        /// value of their first cell, and running each row once with the
        /// verdict of its class witnesses every valid pair cell.
        #[test]
        fn the_covering_rows_cover_every_valid_pair() {
            let rows = PROFILE.covering_rows();
            assert_eq!(rows, PROFILE.covering_rows());
            for row in &rows {
                assert_eq!(row.len(), PROFILE.axes.len());
                for (axis, value) in PROFILE.axes.iter().zip(row) {
                    assert!(axis.values.contains(value), "{row:?}");
                }
                for (index, first) in row.iter().enumerate() {
                    for second in &row[index + 1..] {
                        assert!(
                            PROFILE.exclusion(first.name, second.name).is_none(),
                            "{row:?}"
                        );
                    }
                }
            }
            let labels: Vec<Vec<&'static str>> = rows.iter().map(|row| row_run(row)).collect();
            let runs: Vec<(&[&'static str], bool)> = labels
                .iter()
                .map(|labels| (labels.as_slice(), true))
                .collect();
            let missing = witnesses(&runs).missing_pairs();
            // The extra cell is not a pair; every pair is witnessed.
            assert!(
                missing.iter().all(|cell| cell.values.len() == 3),
                "{missing:?}"
            );
            // Four checked rows take the four x by y cells; two safety-only
            // rows take z2 beside x0 and both y values.
            assert!(rows.len() <= 4 + 2 + 1, "{} rows", rows.len());
        }

        /// Axes `a`, `b` and `c` of two values and `d` of three, with
        /// `a0 x d0`, `c0 x d1` and `b0 x d2` excluded: a row that starts from
        /// `a0 x b0` and takes `c0`, the first of two values of equal gain, has
        /// no `d` value left, though `a0 x c0` lies in the row
        /// `a0 b1 c0 d2`. The rows take only values that keep a valid
        /// completion, and cover every valid pair. Without `d2`, `a0 x c0`
        /// has no valid row, and the profile is refused.
        #[test]
        fn the_covering_rows_take_only_completable_values() {
            const A: [AxisValue; 2] = [value("a0", &["a0"]), value("a1", &["a1"])];
            const B: [AxisValue; 2] = [value("b0", &["b0"]), value("b1", &["b1"])];
            const C: [AxisValue; 2] = [value("c0", &["c0"]), value("c1", &["c1"])];
            const D: [AxisValue; 3] = [
                value("d0", &["d0"]),
                value("d1", &["d1"]),
                value("d2", &["d2"]),
            ];
            const fn exclusion(first: &'static str, second: &'static str) -> Exclusion {
                Exclusion {
                    first,
                    second,
                    reason: "",
                }
            }
            static PROFILE: JointProfile = JointProfile {
                name: "dead_end",
                axes: &[
                    JointAxis {
                        name: "a",
                        values: &A,
                    },
                    JointAxis {
                        name: "b",
                        values: &B,
                    },
                    JointAxis {
                        name: "c",
                        values: &C,
                    },
                    JointAxis {
                        name: "d",
                        values: &D,
                    },
                ],
                excluded: &[
                    exclusion("a0", "d0"),
                    exclusion("c0", "d1"),
                    exclusion("b0", "d2"),
                ],
                extra: &[],
                oracle: CHECKED,
                safety_only_oracle: SAFETY_ONLY,
                shown: &[],
            };
            assert_eq!(PROFILE.validate(), Ok(()));
            let rows = PROFILE.covering_rows();
            let mut report = CampaignReport::with_joint("dead_end", &PROFILE);
            for row in &rows {
                for (index, first) in row.iter().enumerate() {
                    for second in &row[index + 1..] {
                        assert!(
                            PROFILE.exclusion(first.name, second.name).is_none(),
                            "{row:?}"
                        );
                    }
                }
                let run: Vec<(&'static str, u64)> = row_run(row)
                    .into_iter()
                    .chain(CHECKED.iter().copied())
                    .map(|label| (label, 1))
                    .collect();
                report.record_run(40, None, &counts(&run), &counts(&[]));
            }
            assert_eq!(report.missing_pairs(), Some(Vec::new()), "{rows:?}");
            static UNCOVERABLE: JointProfile = JointProfile {
                axes: &[
                    PROFILE.axes[0],
                    PROFILE.axes[1],
                    PROFILE.axes[2],
                    JointAxis {
                        name: "d",
                        values: D.split_at(2).0,
                    },
                ],
                excluded: &[exclusion("a0", "d0"), exclusion("c0", "d1")],
                ..PROFILE
            };
            assert_eq!(
                UNCOVERABLE.validate(),
                Err("a0 x c0 has no valid row".to_string())
            );
        }

        #[test]
        fn a_faulty_profile_is_refused() {
            let refused = |profile: JointProfile, expected: &str| {
                let err = profile.validate().unwrap_err();
                assert!(err.contains(expected), "{err}");
            };
            let mut faulty = PROFILE;
            faulty.excluded = &[Exclusion {
                first: "x0",
                second: "x1",
                reason: "",
            }];
            refused(faulty, "on one axis");
            faulty.excluded = &[Exclusion {
                first: "x0",
                second: "w",
                reason: "",
            }];
            refused(faulty, "unknown value");
            const X1_Z2: Exclusion = Exclusion {
                first: "x1",
                second: "z2",
                reason: "",
            };
            const Z2_X1: Exclusion = Exclusion {
                first: "z2",
                second: "x1",
                reason: "",
            };
            faulty.excluded = &[X1_Z2, X1_Z2];
            refused(faulty, "exclusion x1 x z2 twice");
            faulty.excluded = &[X1_Z2, Z2_X1];
            refused(faulty, "exclusion z2 x x1 twice");
            let mut faulty = PROFILE;
            faulty.oracle = &[];
            refused(faulty, "an empty oracle");
            let mut faulty = PROFILE;
            faulty.safety_only_oracle = &[];
            refused(faulty, "an empty safety-only oracle");
            let mut faulty = PROFILE;
            faulty.shown = &[oracle::LIVENESS_CHECKED, oracle::LIVENESS_CHECKED];
            refused(faulty, "shown label oracle_liveness_checked twice");
            let mut faulty = PROFILE;
            const OTHER_X0: AxisValue = value("x0", &["other"]);
            faulty.extra = &[ExtraCell {
                values: &[OTHER_X0],
                events: &[],
            }];
            refused(faulty, "differs");
            faulty.extra = &[ExtraCell {
                values: &[],
                events: &[],
            }];
            refused(faulty, "an extra cell without values");
            faulty.extra = &[ExtraCell {
                values: &[X1, Y0, Z2],
                events: &[],
            }];
            refused(faulty, "extra cell takes the excluded pair x1 x z2");
            faulty.extra = &[ExtraCell {
                values: &[X0, Y0, X1],
                events: &[],
            }];
            refused(faulty, "extra cell takes x0 and x1 of one axis");
            const W: AxisValue = value("w", &["label_w"]);
            faulty.extra = &[ExtraCell {
                values: &[W, Y0, W],
                events: &[],
            }];
            refused(faulty, "extra cell takes w and w of one axis");
            let mut faulty = PROFILE;
            faulty.axes = &[
                JointAxis {
                    name: "x",
                    values: &[X0, X0],
                },
                JointAxis {
                    name: "y",
                    values: &[Y0],
                },
            ];
            refused(faulty, "x0 twice");
            // `x1 x y0` is valid, but `x1` admits no `z` value of its class.
            let mut faulty = PROFILE;
            faulty.excluded = &[
                Exclusion {
                    first: "x1",
                    second: "z0",
                    reason: "",
                },
                Exclusion {
                    first: "x1",
                    second: "z1",
                    reason: "",
                },
            ];
            refused(faulty, "x1 x y0 has no valid row");
        }

        /// A report with a joint profile formats its labels as one without.
        #[test]
        fn the_joint_leaves_the_label_report_unchanged() {
            let runs: [&[(&'static str, u64)]; 2] = [
                &[("label_x0", 1), (oracle::SAFETY_MEASURED, 1)],
                &[("mode_n4", 2)],
            ];
            let mut plain = CampaignReport::new("t");
            let mut joint = CampaignReport::with_joint("t", &PROFILE);
            for run in runs {
                plain.record_run(30, Some(28), &counts(run), &counts(&[]));
                joint.record_run(30, Some(28), &counts(run), &counts(&[]));
            }
            assert_eq!(
                plain.format_text(&["mode_n4"]),
                joint.format_text(&["mode_n4"])
            );
            assert_eq!(
                plain.format_json(&["mode_n4"]),
                joint.format_json(&["mode_n4"])
            );
            assert_eq!(plain.missing_pairs(), None);
            assert!(joint.missing_pairs().is_some());
        }

        /// A run keeps only the profile's labels, and the formats do not
        /// depend on the order of the runs.
        #[test]
        fn the_joint_formats_are_deterministic() {
            let runs: [(&[&'static str], bool); 3] = [
                (&["label_x0", "label_y0", "mode_n4"], true),
                (&["label_x1", "label_z2"], false),
                (&["label_x0", "label_y1", "label_z1"], true),
            ];
            let one = witnesses(&runs);
            let other = witnesses(&[runs[2], runs[0], runs[1]]);
            assert_eq!(one.format_text(), other.format_text());
            assert_eq!(one.format_json(), other.format_json());
            assert!(one.tuples.keys().all(|tuple| !tuple.contains("mode_n4")));
            let json = one.format_json();
            assert!(json.starts_with("{\"joint\":\"test\",\"cells\":[{\"values\":[\"x0\",\"y0\"],\"excluded\":null,\"safety_only\":false,\"runs\":1,\"executed\":1,\"witnessed\":1,\"shown\":{\"oracle_liveness_checked\":1}},"), "{json}");
            assert!(json.contains("{\"values\":[\"x1\",\"z2\"],\"excluded\":\"x1 has no z2\",\"safety_only\":true,\"runs\":1,\"executed\":0,\"witnessed\":0,"), "{json}");
            assert!(
                json.contains("{\"values\":[\"x1\",\"y0\"],\"gap\":\"not_reached\"}"),
                "{json}"
            );
            assert!(
                json.contains("{\"values\":[\"x0\",\"y1\",\"z1\"],\"gap\":\"unwitnessed\"}"),
                "{json}"
            );
            assert!(json.ends_with("]}"), "{json}");
        }

        /// The audit labels name the term length, the lookahead and the
        /// elector kind, with no lookahead for a single-view term.
        #[test]
        fn the_audit_labels_name_the_exact_values() {
            use labels::audit;
            let cases = [
                (
                    1,
                    3,
                    ElectorKind::Cyclic,
                    [audit::TERM_1, audit::LOOKAHEAD_0, audit::ELECTOR_CYCLIC],
                ),
                (
                    3,
                    2,
                    ElectorKind::Dynamic,
                    [audit::TERM_3, audit::LOOKAHEAD_2, audit::ELECTOR_DYNAMIC],
                ),
                (
                    4,
                    5,
                    ElectorKind::ScheduledNonCyclic,
                    [
                        audit::TERM_4,
                        audit::LOOKAHEAD_5,
                        audit::ELECTOR_SCHEDULED_NON_CYCLIC,
                    ],
                ),
            ];
            for (length, lookahead, elector, expected) in cases {
                let labels = labels_of(|| {
                    record_audit_modes(term(length), ViewDelta::new(lookahead), elector)
                });
                assert_eq!(
                    labels,
                    expected.into_iter().collect::<BTreeSet<_>>(),
                    "{length} {lookahead}"
                );
            }
            assert_eq!(audit::term(6), None);
            assert_eq!(audit::lookahead(8), None);
        }
    }

    mod cli {
        use super::super::{
            AxisValue, JointAxis, JointProfile, RequiredProfile, audit, labels, record,
        };
        use std::{fs, path::PathBuf};

        const DECODED: &str = "decoded_label";
        const EXECUTED: &str = "executed_label";

        /// Records [`DECODED`] for an input that starts with 1.
        fn decode(data: &[u8]) {
            if data.first() == Some(&1) {
                record(DECODED);
            }
        }

        /// Records [`EXECUTED`] for every input; panics on an input that
        /// starts with 0xff.
        fn execute(data: &[u8]) {
            assert_ne!(data.first(), Some(&0xff), "planted panic");
            record(EXECUTED);
        }

        const TARGETS: [audit::Target; 1] = [audit::Target {
            profile: RequiredProfile {
                target: "fake",
                prefix_len: Some(2),
                decode_required: &[DECODED],
                execute_required: &[EXECUTED],
                min_liveness_checked_pct: None,
            },
            decode,
            execute,
        }];

        /// A fresh directory for `name` under the system's temporary one.
        fn corpus(name: &str, files: &[(&str, &[u8])]) -> PathBuf {
            let dir = std::env::temp_dir()
                .join(format!("reach-audit-core-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("subdir")).unwrap();
            for (file, data) in files {
                fs::write(dir.join(file), data).unwrap();
            }
            dir
        }

        fn run(args: &[&str]) -> (i32, String, String) {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = audit::run(&args, &TARGETS, &mut out, &mut err);
            (
                code,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        }

        #[test]
        fn corpus_files_are_sorted_regular_files() {
            let dir = corpus("sorted", &[("b", b"x"), ("a", b"y"), ("c", b"z")]);
            let names = |limit| -> Vec<String> {
                audit::corpus_files(&dir, limit)
                    .unwrap()
                    .iter()
                    .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
                    .collect()
            };
            assert_eq!(names(None), vec!["a", "b", "c"]);
            assert_eq!(names(Some(2)), vec!["a", "b"]);
            assert_eq!(names(Some(0)), Vec::<String>::new());
            fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn the_gate_fails_only_with_check_gate_and_a_missing_label() {
            let dir = corpus("gate", &[("a", &[0, 0, 0]), ("b", &[])]);
            let path = dir.to_str().unwrap();
            let (code, out, _) = run(&["--target", "fake", "--corpus", path]);
            assert_eq!(code, audit::EXIT_OK);
            assert!(out.contains("missing required: decoded_label"), "{out}");
            let (code, _, err) = run(&["--target", "fake", "--corpus", path, "--check-gate"]);
            assert_eq!(code, audit::EXIT_GATE);
            assert!(err.contains("missing decoded_label"), "{err}");
            fs::write(dir.join("c"), [1]).unwrap();
            let (code, out, _) = run(&[
                "--target",
                "fake",
                "--corpus",
                path,
                "--check-gate",
                "--json",
            ]);
            assert_eq!(code, audit::EXIT_OK, "{out}");
            assert!(out.starts_with("{\"target\":\"fake\",\"runs\":3,"), "{out}");
            assert!(out.ends_with("\"missing\":[]}\n"), "{out}");
            assert!(out.contains(&format!("\"label\":\"{}\"", labels::input::SHORT)));
            fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn execute_mode_requires_the_runtime_labels_too() {
            let dir = corpus("execute", &[("a", &[1, 0, 0])]);
            let path = dir.to_str().unwrap();
            let (code, _, err) = run(&[
                "--target",
                "fake",
                "--corpus",
                path,
                "--mode",
                "execute",
                "--check-gate",
            ]);
            assert_eq!(code, audit::EXIT_GATE);
            assert!(err.contains("missing decoded_label\n"), "{err}");
            fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn a_panicking_input_is_named_and_the_panic_goes_on() {
            let dir = corpus("panic", &[("boom", &[0xff])]);
            let args: Vec<String> = [
                "--target",
                "fake",
                "--corpus",
                dir.to_str().unwrap(),
                "--mode",
                "execute",
            ]
            .iter()
            .map(|arg| (*arg).to_string())
            .collect();
            let mut err = Vec::new();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                audit::run(&args, &TARGETS, &mut Vec::new(), &mut err)
            }));
            assert!(result.is_err());
            assert!(String::from_utf8(err).unwrap().contains("boom panicked"));
            fs::remove_dir_all(&dir).unwrap();
        }

        /// A corpus with a file above the limit gives no report: the audit
        /// reads every file or none, so a gate never passes without one.
        #[test]
        fn a_file_above_the_limit_refuses_the_corpus() {
            let limit = usize::try_from(audit::MAX_FILE_BYTES).unwrap();
            let large = vec![1u8; limit + 1];
            let at_limit = vec![1u8; limit];
            let dir = corpus("large", &[("a", &[1]), ("b", &large)]);
            let path = dir.to_str().unwrap();
            let (code, out, err) = run(&["--target", "fake", "--corpus", path, "--check-gate"]);
            assert_eq!(code, audit::EXIT_USAGE);
            assert_eq!(out, "");
            assert!(err.contains("above the 1048576-byte limit"), "{err}");
            fs::write(dir.join("b"), &at_limit).unwrap();
            let (code, out, _) = run(&["--target", "fake", "--corpus", path, "--check-gate"]);
            assert_eq!(code, audit::EXIT_OK, "{out}");
            assert!(out.contains("runs: 2\n"), "{out}");
            fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn bad_command_lines_exit_with_usage() {
            let cases: [&[&str]; 9] = [
                &[],
                &["--target", "fake"],
                &["--target", "nope", "--corpus", "."],
                &["--corpus", "."],
                &["--target", "fake", "--corpus", ".", "--mode", "replay"],
                &["--target", "fake", "--corpus", ".", "--limit", "x"],
                &["--target"],
                &["--frobnicate"],
                &[
                    "--target",
                    "fake",
                    "--corpus",
                    "/nonexistent/reach-audit-corpus",
                ],
            ];
            for args in cases {
                let (code, _, err) = run(args);
                assert_eq!(code, audit::EXIT_USAGE, "{args:?}");
                assert!(err.contains("usage: reach_audit"), "{args:?}: {err}");
            }
        }

        #[test]
        fn list_targets_prints_every_profile() {
            let (code, out, _) = run(&["--list-targets"]);
            assert_eq!(code, audit::EXIT_OK);
            assert_eq!(
                out,
                "fake prefix_len=2\n  decode_required: decoded_label\n  execute_required: executed_label\n"
            );
        }

        /// Records [`DECODED`], and the checked verdict for an input that
        /// starts with 1 or the safety-only verdict for any other.
        fn verdict(data: &[u8]) {
            record(DECODED);
            if data.first() == Some(&1) {
                record(labels::oracle::LIVENESS_CHECKED);
            } else {
                record(labels::oracle::LIVENESS_SAFETY_ONLY);
            }
        }

        /// A target that must check progress on a fifth of its runs.
        const FLOORED: [audit::Target; 1] = [audit::Target {
            profile: RequiredProfile {
                target: "floored",
                prefix_len: None,
                decode_required: &[DECODED],
                execute_required: &[labels::oracle::LIVENESS_CHECKED],
                min_liveness_checked_pct: Some(20),
            },
            decode: |_| record(DECODED),
            execute: verdict,
        }];

        fn run_floored(args: &[&str]) -> (i32, String, String) {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = audit::run(&args, &FLOORED, &mut out, &mut err);
            (
                code,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        }

        /// A planted collapse of the checked share. One checked run of twenty
        /// reaches every required label, and the floor of 20% fails the
        /// execute gate, naming the target, the share and the floor; the
        /// decode gate and a run without `--check-gate` do not fail on it.
        /// Four checked runs of twenty meet the floor; none fails both gates.
        #[test]
        fn the_liveness_floor_fails_a_corpus_below_its_share() {
            let mut files: Vec<(String, Vec<u8>)> = (0..20)
                .map(|index| (format!("input-{index:02}"), vec![2]))
                .collect();
            files[0].1 = vec![1];
            let borrowed: Vec<(&str, &[u8])> = files
                .iter()
                .map(|(name, data)| (name.as_str(), data.as_slice()))
                .collect();
            let dir = corpus("floor", &borrowed);
            let path = dir.to_str().unwrap();
            let execute = [
                "--target",
                "floored",
                "--corpus",
                path,
                "--mode",
                "execute",
                "--check-gate",
            ];
            let (code, out, err) = run_floored(&execute);
            assert_eq!(code, audit::EXIT_GATE, "{out}{err}");
            assert_eq!(
                err,
                "reach_audit: floored: liveness floor failed, 1 of 20 runs (5.00%) reached oracle_liveness_checked, floor 20%\n"
            );
            assert!(out.ends_with("missing required: none\n"), "{out}");
            let (code, out, _) = run_floored(&[&execute[..], &["--json"]].concat());
            assert_eq!(code, audit::EXIT_GATE);
            assert!(
                out.contains(concat!(
                    "\"oracle_liveness_checked\":1,\"oracle_liveness_safety_only\":19,",
                    "\"min_liveness_checked_pct\":20,\"liveness_floor_passed\":false,"
                )),
                "{out}"
            );
            let (code, _, err) = run_floored(&execute[..6]);
            assert_eq!((code, err.as_str()), (audit::EXIT_OK, ""));
            let decode = ["--target", "floored", "--corpus", path, "--check-gate"];
            let (code, out, err) = run_floored(&[&decode[..], &["--json"]].concat());
            assert_eq!((code, err.as_str()), (audit::EXIT_OK, ""), "{out}");
            assert!(
                out.contains("\"min_liveness_checked_pct\":null,\"liveness_floor_passed\":null,"),
                "{out}"
            );

            for file in &files[1..4] {
                fs::write(dir.join(&file.0), [1]).unwrap();
            }
            let (code, out, err) = run_floored(&execute);
            assert_eq!((code, err.as_str()), (audit::EXIT_OK, ""), "{out}");
            assert!(
                out.contains(
                    "liveness floor: 4 of 20 runs (20.00%) reached oracle_liveness_checked, floor 20%: passed\n"
                ),
                "{out}"
            );

            for file in &files[..4] {
                fs::write(dir.join(&file.0), [2]).unwrap();
            }
            let (code, _, err) = run_floored(&execute);
            assert_eq!(code, audit::EXIT_GATE);
            assert!(
                err.contains("reach_audit: gate failed, missing oracle_liveness_checked\n"),
                "{err}"
            );
            assert!(
                err.contains("liveness floor failed, 0 of 20 runs (0.00%)"),
                "{err}"
            );
            let (code, out, _) = run_floored(&["--list-targets"]);
            assert_eq!(code, audit::EXIT_OK);
            assert!(out.ends_with("  min_liveness_checked_pct: 20\n"), "{out}");
            fs::remove_dir_all(&dir).unwrap();
        }

        /// A target named `target` that requires `execute_required` with the
        /// floor `floor`.
        const fn profiled(
            target: &'static str,
            execute_required: &'static [&'static str],
            floor: Option<u8>,
        ) -> audit::Target {
            audit::Target {
                profile: RequiredProfile {
                    target,
                    prefix_len: None,
                    decode_required: &[DECODED],
                    execute_required,
                    min_liveness_checked_pct: floor,
                },
                decode: |_| record(DECODED),
                execute: verdict,
            }
        }

        /// A profile whose floor contradicts its labels is a usage error in
        /// either mode, before the corpus is read (here a directory that does
        /// not exist) and before any report.
        #[test]
        fn a_profile_with_a_bad_floor_is_refused() {
            const CHECKED: &[&str] = &[labels::oracle::LIVENESS_CHECKED];
            const BAD: [audit::Target; 4] = [
                profiled("floorless", CHECKED, None),
                profiled("zero", CHECKED, Some(0)),
                profiled("above", CHECKED, Some(101)),
                profiled("unchecked", &[EXECUTED], Some(10)),
            ];
            let dir = std::env::temp_dir()
                .join(format!("reach-audit-core-{}-absent", std::process::id()));
            assert!(!dir.exists());
            let path = dir.to_str().unwrap();
            for (target, problem) in [
                (
                    "floorless",
                    "floorless requires oracle_liveness_checked and has no liveness floor",
                ),
                ("zero", "zero has a liveness floor of 0%, outside 1 to 100"),
                (
                    "above",
                    "above has a liveness floor of 101%, outside 1 to 100",
                ),
                (
                    "unchecked",
                    "unchecked has a liveness floor of 10% and does not require oracle_liveness_checked",
                ),
            ] {
                for mode in ["decode", "execute"] {
                    let args: Vec<String> = [
                        "--target",
                        target,
                        "--corpus",
                        path,
                        "--mode",
                        mode,
                        "--check-gate",
                    ]
                    .iter()
                    .map(|arg| (*arg).to_string())
                    .collect();
                    let (mut out, mut err) = (Vec::new(), Vec::new());
                    let code = audit::run(&args, &BAD, &mut out, &mut err);
                    let err = String::from_utf8(err).unwrap();
                    assert_eq!(code, audit::EXIT_USAGE, "{target} {mode}: {err}");
                    assert!(out.is_empty(), "{target} {mode}");
                    assert!(
                        err.starts_with(&format!("reach_audit: {problem}\nusage: ")),
                        "{target} {mode}: {err}"
                    );
                }
            }
        }

        /// A profile over the length class of an input, witnessed by the
        /// execute-mode label.
        static JOINT: JointProfile = JointProfile {
            name: "fake_joint",
            axes: &[
                JointAxis {
                    name: "class",
                    values: &[
                        AxisValue {
                            name: "short",
                            all: &[labels::input::SHORT],
                            any: &[],
                            none: &[],
                            safety_only: false,
                        },
                        AxisValue {
                            name: "normal",
                            all: &[labels::input::NORMAL],
                            any: &[],
                            none: &[],
                            safety_only: false,
                        },
                    ],
                },
                JointAxis {
                    name: "run",
                    values: &[AxisValue {
                        name: "any",
                        all: &[],
                        any: &[],
                        none: &[],
                        safety_only: false,
                    }],
                },
            ],
            excluded: &[],
            extra: &[],
            oracle: &[EXECUTED],
            safety_only_oracle: &[EXECUTED],
            shown: &[],
        };

        const JOINTS: [audit::Joint; 1] = [audit::Joint {
            target: "fake",
            profile: &JOINT,
        }];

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

        /// With `--joint`, the report ends with the matrix, and the gate
        /// fails on a decoded-only or unreached cell, naming it.
        #[test]
        fn the_joint_gate_names_every_cell_without_a_witness() {
            let dir = corpus("joint", &[("a", &[1])]);
            let path = dir.to_str().unwrap();
            let args = [
                "--target",
                "fake",
                "--corpus",
                path,
                "--joint",
                "--check-gate",
            ];
            let (code, out, err) = run_joint(&args);
            assert_eq!(code, audit::EXIT_GATE);
            assert!(out.contains("joint: fake_joint\n"), "{out}");
            assert!(out.contains("  short: any 0/1 DECODED-ONLY\n"), "{out}");
            assert!(
                err.contains(
                    "joint gate failed, missing short x any (decoded only), normal x any (not reached)"
                ),
                "{err}"
            );
            let execute = [&args[..], &["--mode", "execute"]].concat();
            let (code, out, err) = run_joint(&execute);
            assert_eq!(code, audit::EXIT_GATE);
            assert!(out.contains("  short: any 1/1\n"), "{out}");
            assert!(
                err.contains("missing normal x any (not reached)\n"),
                "{err}"
            );
            // The fake's execute entry records no decode label, so only the
            // label gate fails once every cell has a witness.
            fs::write(dir.join("b"), [1; 16]).unwrap();
            let (code, out, err) = run_joint(&execute);
            assert_eq!(code, audit::EXIT_GATE);
            assert!(out.ends_with("missing pairs: none\n"), "{out}");
            assert!(!err.contains("joint gate"), "{err}");
            let json = [&execute[..], &["--json"]].concat();
            let (_, out, _) = run_joint(&json);
            let lines: Vec<&str> = out.lines().collect();
            assert_eq!(lines.len(), 2, "{out}");
            assert!(lines[0].starts_with("{\"target\":\"fake\","), "{out}");
            assert!(lines[1].starts_with("{\"joint\":\"fake_joint\","), "{out}");
            assert!(lines[1].ends_with("\"missing\":[]}"), "{out}");
            fs::remove_dir_all(&dir).unwrap();
        }

        /// Without `--joint` the report has no matrix, and a target without
        /// a joint profile refuses the flag.
        #[test]
        fn the_joint_is_opt_in() {
            let dir = corpus("joint-opt-in", &[("a", &[1])]);
            let path = dir.to_str().unwrap();
            let args = ["--target", "fake", "--corpus", path, "--check-gate"];
            let (code, out, _) = run_joint(&args);
            assert_eq!((code, run(&args).1), (audit::EXIT_OK, out.clone()));
            assert!(!out.contains("joint"), "{out}");
            let (code, _, err) = run(&["--target", "fake", "--corpus", path, "--joint"]);
            assert_eq!(code, audit::EXIT_USAGE);
            assert!(err.contains("fake has no joint profile"), "{err}");
            let (code, out, _) = run_joint(&["--list-targets"]);
            assert_eq!(code, audit::EXIT_OK);
            assert!(out.ends_with("  joint: fake_joint\n"), "{out}");
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
