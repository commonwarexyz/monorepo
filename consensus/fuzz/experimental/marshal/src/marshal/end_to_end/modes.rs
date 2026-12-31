//! The activation labels of a marshal run ([`reach::labels`]): its modes,
//! recorded from its input, and the fault plans and the size plan armed around
//! it on this thread. A runner records both once per run, after it armed its
//! size plan and before its runtime starts, and an offline audit records them
//! from the same input and the same armed plans without running the cluster.

use super::{
    app::ApplicationChoice,
    channel_cut, committee, congestion, crash, hetero,
    input::{MarshalDisrupterInput, MarshalTwinsInput, NotarizationBlockSplitScenarioInput},
    knobs,
    multi_epoch::MarshalMultiEpochInput,
    scenario::ScenarioTemplate,
    storage_io,
    twins::stack::MarshalChoice,
};
use commonware_consensus::simplex::elector::{
    Config as ElectorConfig, Elector, Mode as ElectorMode,
};
use commonware_consensus_fuzz_core::{
    SimplexBls12381ThresholdVrf, SimplexCertificateMock, clog, gray_failure,
    mode_liveness::ElectorKind,
    reach::{self, labels},
    rollback,
    simplex::{Simplex, SimplexEd25519},
    sizes, slow,
    storage_io::StorageIoMode,
};
use std::any::TypeId;

/// A disrupter run on the deferred standard marshal.
pub(crate) const VARIANT_DEFERRED: &str = "marshal_variant_deferred";
/// A disrupter run on the inline standard marshal.
pub(crate) const VARIANT_INLINE: &str = "marshal_variant_inline";
/// A disrupter run on the coding marshal.
pub(crate) const VARIANT_CODING: &str = "marshal_variant_coding";
/// A disrupter run whose honest applications accept every block.
pub(crate) const APPLICATION_ACCEPT: &str = "marshal_application_accept";
/// A disrupter run whose honest applications may omit proposals, delay
/// verification or reject blocks before GST.
pub(crate) const APPLICATION_FAULTY: &str = "marshal_application_faulty";
/// A compound run of the inline standard marshal that finished, recorded
/// after its runner returned.
pub(crate) const INLINE_COMPOUND: &str = "marshal_inline_compound";
/// A rollback run of the inline standard marshal that finished, recorded
/// after its runner returned.
pub(crate) const INLINE_ROLLBACK: &str = "marshal_inline_rollback";
/// A crash run whose victim started its marshal from `Start::Floor`, recorded
/// once that marshal was built ([`crash::start_mode`]).
pub(crate) const CRASH_START_FLOOR: &str = "marshal_crash_start_floor";
/// A crash run whose victim started its marshal from `Start::Anchor`, recorded
/// once that marshal was built ([`crash::start_mode`]).
pub(crate) const E2E_START_ANCHOR: &str = "marshal_e2e_start_anchor";

/// The marshal of a disrupter run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Variant {
    Deferred,
    Inline,
    Coding,
}

impl Variant {
    /// The variant of a standard run on `choice`.
    pub(crate) const fn standard(choice: MarshalChoice) -> Self {
        match choice {
            MarshalChoice::Deferred => Self::Deferred,
            MarshalChoice::Inline => Self::Inline,
        }
    }

    /// The label of the variant.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Deferred => VARIANT_DEFERRED,
            Self::Inline => VARIANT_INLINE,
            Self::Coding => VARIANT_CODING,
        }
    }
}

/// A disrupter run whose engines sign with the certificate mock scheme.
pub(crate) const SCHEME_CERT_MOCK: &str = "marshal_scheme_cert_mock";
/// A disrupter run whose engines sign with the production BLS12-381 threshold
/// VRF scheme.
pub(crate) const SCHEME_BLS12381_VRF: &str = "marshal_scheme_bls12381_vrf";
/// A disrupter run whose engines sign with the production ed25519 scheme.
pub(crate) const SCHEME_ED25519: &str = "marshal_scheme_ed25519";

/// The elector the engines of `P` build.
type EngineElector<P> = <<P as Simplex>::Elector as ElectorConfig<<P as Simplex>::Scheme>>::Elector;

/// The kind of the elector the engines of `P` build: cyclic when it may let
/// consensus pipeline a handoff (`ElectorMode::early`), as a round robin does,
/// and dynamic otherwise.
pub(crate) fn elector_kind<P: Simplex>() -> ElectorKind {
    let early = <<EngineElector<P> as Elector<P::Scheme>>::Mode as ElectorMode>::early::<()>();
    if early.is_some() {
        ElectorKind::Cyclic
    } else {
        ElectorKind::Dynamic
    }
}

/// The label of the scheme the engines of `P` sign with, if it is one a
/// Marshal target runs.
fn scheme_label<P: Simplex>() -> Option<&'static str> {
    let scheme = TypeId::of::<P::Scheme>();
    if scheme == TypeId::of::<<SimplexCertificateMock as Simplex>::Scheme>() {
        Some(SCHEME_CERT_MOCK)
    } else if scheme == TypeId::of::<<SimplexBls12381ThresholdVrf as Simplex>::Scheme>() {
        Some(SCHEME_BLS12381_VRF)
    } else if scheme == TypeId::of::<<SimplexEd25519 as Simplex>::Scheme>() {
        Some(SCHEME_ED25519)
    } else {
        None
    }
}

/// Records the marshal, the scheme and the elector of a disrupter run on the
/// engines of `P` ([`elector_kind`]).
pub(crate) fn record_disrupter_stack<P: Simplex>(variant: Variant) {
    reach::record(variant.label());
    if let Some(label) = scheme_label::<P>() {
        reach::record(label);
    }
    reach::record(labels::audit::elector(elector_kind::<P>()));
}

/// Records the modes of a disrupter run of `input`: the validators of the
/// armed committee ([`committee::armed`]), the first `faults` of them
/// Byzantine ones that run the input's strategy, except in a gray-failure or
/// rollback run, whose four validators are honest; the application. The
/// degraded links are those of the input's degraded victim.
pub(crate) fn record_marshal_disrupter_modes(input: &MarshalDisrupterInput) {
    let all_honest = gray_failure::armed().is_some() || rollback::armed().is_some();
    let committee = committee::armed();
    if let Some(label) = labels::mode::committee(committee.n) {
        reach::record(label);
    }
    let faults = if all_honest { 0 } else { committee.faults };
    if let Some(label) = labels::mode::faults(faults) {
        reach::record(label);
    }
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
    if faults > 0 {
        reach::record_strategy(&input.strategy);
    }
    reach::record(match input.application {
        ApplicationChoice::AlwaysAccept => APPLICATION_ACCEPT,
        ApplicationChoice::Faulty => APPLICATION_FAULTY,
    });
}

/// A run of the multi-epoch runner.
pub(crate) const MULTI_EPOCH_RUN: &str = "marshal_multi_epoch_run";
/// A multi-epoch run whose honest nodes prune the epochs they completed,
/// which makes it safety-only.
pub(crate) const MULTI_EPOCH_PRUNING: &str = "marshal_multi_epoch_pruning";
/// Heterogeneous engine settings with an aggressive value, which make the run
/// safety-only.
pub(crate) const HETERO_AGGRESSIVE: &str = "marshal_hetero_aggressive";

/// Records the modes of a multi-epoch run of `input` beside those of its
/// disrupter input: the run, and whether it prunes completed epochs.
pub(crate) fn record_multi_epoch(input: &MarshalMultiEpochInput) {
    reach::record(MULTI_EPOCH_RUN);
    if input.prune_completed_epochs {
        reach::record(MULTI_EPOCH_PRUNING);
    }
}

/// A scenario run from the split notarization/block wedge.
pub(crate) const SCENARIO_SPLIT: &str = "marshal_scenario_split_notarization";
/// A scenario run from a full mesh with no correct-message rule armed.
pub(crate) const SCENARIO_CONNECTED: &str = "marshal_scenario_connected";
/// A scenario run from a quorum-breaking split held across both pre-GST
/// stages.
pub(crate) const SCENARIO_PARTITIONED: &str = "marshal_scenario_partitioned";

/// Records the modes of a scenario run of `input`: four validators, one of
/// them Byzantine, the scenario's template and its forwarding policy.
pub(crate) fn record_marshal_scenario_modes(input: &NotarizationBlockSplitScenarioInput) {
    reach::record(labels::mode::N4);
    reach::record(labels::mode::F1);
    reach::record(match input.template {
        ScenarioTemplate::SplitNotarization => SCENARIO_SPLIT,
        ScenarioTemplate::Connected => SCENARIO_CONNECTED,
        ScenarioTemplate::Partitioned => SCENARIO_PARTITIONED,
    });
    reach::record_forwarding(input.forwarding);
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

/// Records the plans armed on this thread: the changed engine and production
/// knobs ([`knobs::MarshalKnobPlan::record`]), a size plan with a fuzzed size,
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
    knobs::armed().record();
    let settings = hetero::armed();
    reach::record_hetero(&settings.hetero);
    if !settings.hetero.is_liveness_safe() {
        reach::record(HETERO_AGGRESSIVE);
    }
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

    /// A disrupter run records the size and the Byzantine count of the
    /// armed committee, and the strategy only when it has a Byzantine
    /// validator.
    #[test]
    fn disrupter_runs_record_their_committee() {
        use commonware_consensus_fuzz_core::{N4F0C4, N4F1C3, N5F1C4, N6F1C5, N7F2C5};
        let input = input();
        for (configuration, n, f) in [
            (N4F1C3, labels::mode::N4, labels::mode::F1),
            (N4F0C4, labels::mode::N4, labels::mode::F0),
            (N5F1C4, labels::mode::N5, labels::mode::F1),
            (N6F1C5, labels::mode::N6, labels::mode::F1),
            (N7F2C5, labels::mode::N7, labels::mode::F2),
        ] {
            let _committee = committee::arm_configuration(configuration);
            let recorded = labels_of(|| record_marshal_disrupter_modes(&input));
            let committee: Vec<&str> = recorded
                .iter()
                .copied()
                .filter(|label| {
                    [
                        labels::mode::N4,
                        labels::mode::N5,
                        labels::mode::N6,
                        labels::mode::N7,
                        labels::mode::F0,
                        labels::mode::F1,
                        labels::mode::F2,
                    ]
                    .contains(label)
                })
                .collect();
            let mut expected = vec![n, f];
            expected.sort_unstable();
            assert_eq!(committee, expected, "{configuration:?}");
            assert_eq!(
                recorded
                    .iter()
                    .any(|label| label.starts_with("mode_strategy_")),
                configuration.faults > 0,
                "{configuration:?} {recorded:?}"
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

    /// A disrupter run records its marshal, the scheme its engines sign with
    /// and the kind of their elector: a round robin under the certificate mock
    /// and the ed25519 scheme, and the certificate-driven elector of the
    /// BLS12-381 threshold VRF scheme.
    #[test]
    fn the_stack_labels_follow_the_scheme() {
        use labels::audit::{ELECTOR_CYCLIC, ELECTOR_DYNAMIC};
        assert_eq!(
            labels_of(|| record_disrupter_stack::<SimplexCertificateMock>(Variant::Deferred)),
            BTreeSet::from([VARIANT_DEFERRED, SCHEME_CERT_MOCK, ELECTOR_CYCLIC])
        );
        assert_eq!(
            labels_of(|| record_disrupter_stack::<SimplexEd25519>(Variant::Inline)),
            BTreeSet::from([VARIANT_INLINE, SCHEME_ED25519, ELECTOR_CYCLIC])
        );
        assert_eq!(
            labels_of(|| record_disrupter_stack::<SimplexBls12381ThresholdVrf>(Variant::Deferred)),
            BTreeSet::from([VARIANT_DEFERRED, SCHEME_BLS12381_VRF, ELECTOR_DYNAMIC])
        );
        assert_eq!(
            elector_kind::<SimplexBls12381ThresholdVrf>(),
            ElectorKind::Dynamic
        );
        assert_eq!(
            elector_kind::<SimplexCertificateMock>(),
            ElectorKind::Cyclic
        );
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
