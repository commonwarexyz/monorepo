//! The activation labels of a marshal run ([`reach::labels`]): its modes,
//! recorded from its input, and the fault plans and the size plan armed around
//! it on this thread. A runner records both once per run, after it armed its
//! size plan and before its runtime starts, and an offline audit records them
//! from the same input and the same armed plans without running the cluster.

use super::{
    channel_cut, congestion, crash, hetero,
    input::{MarshalDisrupterInput, MarshalTwinsInput},
    storage_io,
};
use commonware_consensus_fuzz_core::{
    clog, gray_failure,
    reach::{self, labels},
    rollback, sizes, slow,
    storage_io::StorageIoMode,
};

/// Records the modes of a disrupter run of `input`: four validators, the first
/// of them a Byzantine one that runs the input's strategy, except in a
/// gray-failure or rollback run, whose four validators are honest. The
/// degraded links are those of the input's degraded victim.
pub(crate) fn record_marshal_disrupter_modes(input: &MarshalDisrupterInput) {
    let all_honest = gray_failure::armed().is_some() || rollback::armed().is_some();
    reach::record(labels::mode::N4);
    reach::record(if all_honest {
        labels::mode::F0
    } else {
        labels::mode::F1
    });
    reach::record_handoff(input.handoff);
    reach::record_term_and_lookahead(input.term_length, input.optimistic_views);
    reach::record_partition(&input.partition);
    if input.degraded_network {
        reach::record(labels::mode::DEGRADED_ACTIVE);
        if let Some(label) = labels::mode::degraded_victim(input.degraded_victim) {
            reach::record(label);
        }
    }
    reach::record_forwarding(input.forwarding);
    if !all_honest {
        reach::record_strategy(&input.strategy);
    }
}

/// Records the modes of a Twins run of `input`: four validators, one of them a
/// compromised twin pair.
pub(crate) fn record_marshal_twins_modes(input: &MarshalTwinsInput) {
    reach::record(labels::mode::N4);
    reach::record(labels::mode::F1);
    reach::record_handoff(input.handoff);
    reach::record_term_and_lookahead(input.term_length, input.optimistic_views);
    reach::record_forwarding(input.forwarding);
    reach::record_strategy(&input.strategy);
}

/// Records the plans armed on this thread: a size plan with a fuzzed size,
/// clogs, slow links, a crash, a channel cut, temporary or persistent
/// congestion and unclog bursts, heterogeneous settings, slow verification, a
/// gray failure, a rollback and a storage fault plan, and whether that plan
/// flips a bit.
pub(crate) fn record_armed_faults() {
    use labels::fault;
    if sizes::current() != sizes::Sizes::default() {
        reach::record(labels::mode::SIZES_ARMED);
    }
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
    let congestion = congestion::armed();
    if congestion.is_temporary() {
        reach::record(fault::CONGESTION_TEMP);
    } else if congestion.is_persistent() {
        reach::record(fault::CONGESTION_PERSIST);
    }
    if congestion.unclog_burst() {
        reach::record(fault::UNCLOG_BURST);
    }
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
    let storage = storage_io::armed();
    if !storage.is_mild() {
        reach::record(fault::STORAGE_IO_ACTIVE);
        if storage.mode == StorageIoMode::Bitflip {
            reach::record(fault::STORAGE_IO_BITFLIP);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus_fuzz_core::{gray_failure::GrayFailurePlan, rollback::RollbackPlan};
    use commonware_utils::FuzzRng;
    use std::collections::BTreeSet;

    /// The labels `f` records on a fresh count.
    fn labels_of(f: impl FnOnce()) -> BTreeSet<&'static str> {
        reach::reset();
        f();
        let labels = reach::snapshot().into_keys().collect();
        reach::reset();
        labels
    }

    fn input() -> MarshalDisrupterInput {
        commonware_consensus_fuzz_core::reach::decode_input(&[0]).expect("decodes")
    }

    /// A disrupter run has one Byzantine validator and its strategy; a
    /// gray-failure or rollback run has four honest validators and none.
    #[test]
    fn all_honest_runs_record_no_fault_and_no_strategy() {
        let input = input();
        let record = || record_marshal_disrupter_modes(&input);
        let disrupter = labels_of(record);
        assert!(disrupter.contains(labels::mode::F1), "{disrupter:?}");
        // The short input fills its strategy selector from a `FuzzRng` over
        // the byte XOR the disrupter extension's tag: the header scope.
        assert!(
            disrupter.contains(labels::mode::STRATEGY_HEADER),
            "{disrupter:?}"
        );
        let gray = GrayFailurePlan::draw(&mut FuzzRng::new(vec![0; 8]), 4);
        let rollback = RollbackPlan::draw(&mut FuzzRng::new(vec![0; 8]));
        for recorded in [
            labels_of(|| gray_failure::run(gray, record)),
            labels_of(|| rollback::run(rollback, record)),
        ] {
            assert!(recorded.contains(labels::mode::F0), "{recorded:?}");
            assert!(!recorded.contains(labels::mode::F1), "{recorded:?}");
            assert!(
                !recorded
                    .iter()
                    .any(|label| label.starts_with("mode_strategy_")),
                "{recorded:?}"
            );
        }
    }

    /// The victim label of a degraded run names the honest validator the
    /// runner degrades: byte 0 of a connected run with degraded draw 7 and
    /// victim selector 0, 1 or 2 degrades validator 3, 2 or 1.
    #[test]
    fn the_degraded_victim_label_follows_the_decoded_victim() {
        let victims = [
            labels::mode::DEGRADED_VICTIM_1,
            labels::mode::DEGRADED_VICTIM_2,
            labels::mode::DEGRADED_VICTIM_3,
        ];
        for (selector, victim) in [(0u8, 3usize), (1, 2), (2, 1)] {
            let mut raw = vec![0u8; 16];
            raw[0] = 0x38 | selector << 6;
            let input: MarshalDisrupterInput =
                commonware_consensus_fuzz_core::reach::decode_input(&raw).expect("decodes");
            assert!(input.degraded_network, "{selector}");
            assert_eq!(input.degraded_victim, victim, "{selector}");
            let recorded = labels_of(|| record_marshal_disrupter_modes(&input));
            assert!(
                recorded.contains(labels::mode::DEGRADED_ACTIVE),
                "{recorded:?}"
            );
            for (index, label) in victims.iter().enumerate() {
                assert_eq!(
                    recorded.contains(label),
                    index + 1 == victim,
                    "{selector}: {recorded:?}"
                );
            }
        }
    }

    /// The size label follows the plan armed on the thread.
    #[test]
    fn the_size_label_follows_the_armed_plan() {
        assert!(!labels_of(record_armed_faults).contains(labels::mode::SIZES_ARMED));
        let forced = sizes::force(sizes::Sizes::SMALLEST);
        assert!(labels_of(record_armed_faults).contains(labels::mode::SIZES_ARMED));
        drop(forced);
        assert!(!labels_of(record_armed_faults).contains(labels::mode::SIZES_ARMED));
    }

    /// The congestion labels follow the plan armed on the thread: a temporary
    /// or a persistent plan records its mode, a plan that bursts the burst;
    /// without a plan, and under a mild plan without a burst, none.
    #[test]
    fn the_congestion_labels_follow_the_armed_plan() {
        use commonware_consensus_fuzz_core::congestion::{CongestionExt, CongestionPlan};
        use labels::fault::{CONGESTION_PERSIST, CONGESTION_TEMP, UNCLOG_BURST};
        let all = [CONGESTION_TEMP, CONGESTION_PERSIST, UNCLOG_BURST];
        let off = labels_of(record_armed_faults);
        assert!(all.iter().all(|label| !off.contains(label)), "{off:?}");
        let temporary = CongestionExt { raw: [5, 0] }.resolve();
        let persistent = CongestionExt { raw: [7, 0] }.resolve();
        for (plan, expected) in [
            (CongestionPlan::OFF, vec![]),
            (CongestionPlan::BURST_ONLY, vec![UNCLOG_BURST]),
            (temporary, vec![CONGESTION_TEMP]),
            (
                CongestionPlan {
                    burst: true,
                    ..temporary
                },
                vec![CONGESTION_TEMP, UNCLOG_BURST],
            ),
            (persistent, vec![CONGESTION_PERSIST]),
        ] {
            let _armed = congestion::arm(plan);
            let recorded = labels_of(record_armed_faults);
            for label in all {
                assert_eq!(
                    recorded.contains(label),
                    expected.contains(&label),
                    "{plan}: {recorded:?}"
                );
            }
        }
    }

    /// Every storage fault plan armed on the thread records its label, and a
    /// bit flip plan records the flip label too; without a plan neither.
    #[test]
    fn the_storage_labels_follow_the_armed_plan() {
        use labels::fault::{STORAGE_IO_ACTIVE, STORAGE_IO_BITFLIP};
        let recorded = labels_of(record_armed_faults);
        assert!(!recorded.contains(STORAGE_IO_ACTIVE), "{recorded:?}");
        assert!(!recorded.contains(STORAGE_IO_BITFLIP), "{recorded:?}");
        for plan in storage_io::seams::plans() {
            let _forced = storage_io::seams::force(plan);
            let recorded = crash::Crashed {
                inner: (),
                crash: crash::Crash::draw(&[1; 16]),
            }
            .run(|()| {
                let _armed = storage_io::arm(&[]);
                labels_of(record_armed_faults)
            });
            assert!(recorded.contains(STORAGE_IO_ACTIVE), "{plan}: {recorded:?}");
            assert_eq!(
                recorded.contains(STORAGE_IO_BITFLIP),
                plan.mode == StorageIoMode::Bitflip,
                "{plan}: {recorded:?}"
            );
        }
    }
}
