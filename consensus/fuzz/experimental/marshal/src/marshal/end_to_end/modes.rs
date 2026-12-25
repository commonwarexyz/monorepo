//! The activation labels of a marshal run ([`reach::labels`]): its modes,
//! recorded from its input, and the fault plans armed around it on this
//! thread. A runner records both once per run, before its runtime starts, and
//! an offline audit records them from the same input and the same armed plans
//! without running the cluster.

use super::{
    channel_cut, crash, hetero,
    input::{MarshalDisrupterInput, MarshalTwinsInput},
};
use commonware_consensus_fuzz_core::{
    clog, gray_failure,
    reach::{self, labels},
    rollback, slow,
};

/// Every marshal run has four validators, one of them Byzantine.
fn record_committee() {
    reach::record(labels::mode::N4);
    reach::record(labels::mode::F1);
}

/// Records the modes of a disrupter run of `input`. The degraded links are
/// those of the last validator.
pub(crate) fn record_marshal_disrupter_modes(input: &MarshalDisrupterInput) {
    record_committee();
    reach::record_handoff(input.handoff);
    reach::record_term_and_lookahead(input.term_length, input.optimistic_views);
    reach::record_partition(&input.partition);
    if input.degraded_network {
        reach::record(labels::mode::DEGRADED_ACTIVE);
        reach::record(labels::mode::DEGRADED_VICTIM_3);
    }
    reach::record_forwarding(input.forwarding);
    reach::record_strategy(&input.strategy);
}

/// Records the modes of a Twins run of `input`.
pub(crate) fn record_marshal_twins_modes(input: &MarshalTwinsInput) {
    record_committee();
    reach::record_handoff(input.handoff);
    reach::record_term_and_lookahead(input.term_length, input.optimistic_views);
    reach::record_forwarding(input.forwarding);
    reach::record_strategy(&input.strategy);
}

/// Records the fault plans armed on this thread: clogs, slow links, a crash, a
/// channel cut, heterogeneous settings, slow verification, a gray failure and
/// a rollback.
pub(crate) fn record_armed_faults() {
    use labels::fault;
    if clog::armed() {
        reach::record(fault::CLOG_ACTIVE);
    }
    if slow::armed() {
        reach::record(fault::SLOW_ACTIVE);
    }
    if crash::armed().is_some() {
        reach::record(fault::CRASH_ACTIVE);
    }
    reach::record_channel_cut(&channel_cut::armed());
    let settings = hetero::armed();
    reach::record_hetero(&settings.hetero);
    if !settings.verify_delay.is_off() {
        reach::record(fault::VERIFY_DELAY_ACTIVE);
    }
    if gray_failure::armed().is_some() {
        reach::record(fault::GRAY_FAILURE_ACTIVE);
    }
    if rollback::armed().is_some() {
        reach::record(fault::ROLLBACK_ACTIVE);
    }
}
