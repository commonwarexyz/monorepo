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
use std::{cell::RefCell, collections::BTreeMap, fmt::Write as _};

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
        pub const GRAY_FAILURE_ACTIVE: &str = "fault_gray_failure_active";
        pub const ROLLBACK_ACTIVE: &str = "fault_rollback_active";
        /// Every fault label.
        pub const ALL: &[&str] = &[
            CLOG_ACTIVE,
            SLOW_ACTIVE,
            CRASH_ACTIVE,
            TORN_CRASH_ACTIVE,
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
            GRAY_FAILURE_ACTIVE,
            ROLLBACK_ACTIVE,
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
        /// Every oracle label.
        pub const ALL: &[&str] = &[
            SAFETY_MEASURED,
            LIVENESS_CHECKED,
            LIVENESS_SAFETY_ONLY,
            LIVENESS_UNMEASURED,
            QUIET_CHECKED,
        ];
    }
}

/// Records the modes and the fault plans that `input` carries, for a run under
/// the effective term length `term_length`, once per run: after the runner
/// armed its per-request handoff answers ([`block_relay::per_request_armed`])
/// and its size plan ([`crate::sizes::current`]) and fixed every field it
/// pins. `reject_cert` says whether every correct validator rejects
/// certification of one view.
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
    record_knobs(&input.knobs);
    if input.congestion.is_temporary() {
        record(fault::CONGESTION_TEMP);
    } else if input.congestion.is_persistent() {
        record(fault::CONGESTION_PERSIST);
    }
    if input.congestion.unclog_burst() {
        record(fault::UNCLOG_BURST);
    }
    record_hetero(&input.hetero);
    record_channel_cut(&input.channel_cut);
    if !input.storage_io.is_mild() {
        record(fault::STORAGE_IO_ACTIVE);
        if input.storage_io.mode == StorageIoMode::Bitflip {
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

    /// The report as text: the target, the runs, the lengths, every reached
    /// label with the runs that reached it, their share and its total hits,
    /// and the labels of `required` no run reached.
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
    /// and its labels in a fixed order.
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
fn json_string(value: &str) -> String {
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

/// The labels a target's corpus must reach: in decode mode `decode_required`,
/// in execute mode those and `execute_required`.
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

    /// `P + MIN_TAPE_LEN`: the shortest input the decoder reads literally.
    pub fn prefix_plus_min_tape(&self) -> Option<usize> {
        self.prefix_len.map(|prefix| prefix + MIN_TAPE_LEN)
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
    use super::{CampaignReport, RequiredProfile};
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
    pub const USAGE: &str = "usage: reach_audit --target <name> --corpus <dir> [--mode decode|execute] [--limit <N>] [--check-gate] [--json]\n       reach_audit --list-targets\n";

    /// The exit code of a finished audit, and of a failed gate without
    /// `--check-gate`.
    pub const EXIT_OK: i32 = 0;
    /// The exit code of `--check-gate` when a required label was not reached.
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

    /// The report of `inputs` read in `mode`.
    pub fn audit_inputs<'a>(
        target: &Target,
        mode: Mode,
        inputs: impl IntoIterator<Item = &'a [u8]>,
    ) -> CampaignReport {
        let mut report = CampaignReport::new(target.profile.target);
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
                "--list-targets" => options.list_targets = true,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        Ok(options)
    }

    fn list(targets: &[Target], out: &mut dyn Write) -> io::Result<()> {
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
        }
        Ok(())
    }

    /// Runs the command line `args` (without the program name) over
    /// `targets`, writing the report to `out` and every error to `err`, and
    /// returns the exit code ([`EXIT_OK`], [`EXIT_GATE`], [`EXIT_USAGE`]).
    /// An input that panics in execute mode is named on `err` and the panic
    /// goes on.
    pub fn run(
        args: &[String],
        targets: &[Target],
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
            return match list(targets, out) {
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
        let mut report = CampaignReport::new(target.profile.target);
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
        let text = if options.json {
            let mut json = report.format_json(&required);
            json.push('\n');
            json
        } else {
            report.format_text(&required)
        };
        if let Err(error) = out.write_all(text.as_bytes()) {
            return usage(err, &error.to_string());
        }
        match report.check_gate(&required) {
            Err(missing) if options.check_gate => {
                let _ = writeln!(
                    err,
                    "reach_audit: gate failed, missing {}",
                    missing.join(", ")
                );
                EXIT_GATE
            }
            _ => EXIT_OK,
        }
    }

    /// The `main` of a `reach_audit` tool over `targets`.
    pub fn main(targets: &[Target]) -> ExitCode {
        let args: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let code = run(
            &args,
            targets,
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
        let wrappers = [
            fault::CLOG_ACTIVE,
            fault::SLOW_ACTIVE,
            fault::CRASH_ACTIVE,
            fault::TORN_CRASH_ACTIVE,
            fault::VERIFY_DELAY_ACTIVE,
            fault::GRAY_FAILURE_ACTIVE,
            fault::ROLLBACK_ACTIVE,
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
        let lists: [(&[&str], &str); 4] = [
            (labels::input::ALL, "input_"),
            (labels::mode::ALL, "mode_"),
            (labels::fault::ALL, "fault_"),
            (labels::oracle::ALL, "oracle_"),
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
                "],\"required\":[\"mode_n4\",\"mode_n6\"],\"missing\":[\"mode_n6\"]}",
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
        };
        assert_eq!(profile.required(audit::Mode::Decode), vec!["a"]);
        assert_eq!(profile.required(audit::Mode::Execute), vec!["a", "b"]);
        assert_eq!(profile.prefix_plus_min_tape(), Some(20 + MIN_TAPE_LEN));
    }

    mod cli {
        use super::super::{RequiredProfile, audit, labels, record};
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
    }
}
