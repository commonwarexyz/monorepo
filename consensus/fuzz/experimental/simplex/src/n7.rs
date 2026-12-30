//! The seven-node audited Simplex profile: [`N7AuditInput`] and [`fuzz_n7_audit`].
//!
//! A seven-node cluster tolerates two Byzantine participants (quorum 5). The
//! input is the seven-node audit input of the composable format
//! ([`catalog::N7Audit`]), which also draws five and six nodes (quorum above
//! `2f + 1`); it converts to an ordinary [`crate::FuzzInput`] that the audited
//! Standard runner executes unchanged. The helpers below are shared with the
//! finalized-floor decoder.

use crate::fuzz_audit_with;
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::simplex::ForwardPolicy;
use commonware_consensus_fuzz_core::{
    FAULT_INJECTION_RATIO, MIN_NUMBER_OF_FAULTS,
    framing::{FramedInput, catalog},
    fuzz_mailbox_size, simplex,
    strategy::StrategyChoice,
};
use std::num::NonZeroUsize;

/// The most containers a seven-node input asks every honest node to finalize.
pub const N7_MAX_REQUIRED_CONTAINERS: u64 = 16;

/// A seven-node audited Simplex input: the config extensions of
/// [`catalog::N7Audit`] (25 bytes), then the runtime tape.
///
/// Its profile ([`commonware_consensus_fuzz_core::extensions::StandardN7`])
/// draws at most [`N7_MAX_REQUIRED_CONTAINERS`] containers, `N7F2C5` (two
/// Byzantine participants, five correct) for 10 of 16 configuration values,
/// `N5F1C4`, `N6F1C5`, `N7F1C6`, the `N7F0C7` quiet pair, plain `N7F0C7` and
/// `N7F5C2` (an adversarial majority: the audited runner checks its state bounds
/// and the local rules of its honest engines) for one each, and static
/// partitions of the run's nodes with at least two blocks.
pub type N7AuditInput = FramedInput<catalog::N7Audit>;

/// Fuzz the audited Standard harness on seven nodes, or five or six:
/// [`fuzz_audit_with`] on the converted input, with rejected certification of
/// the Byzantine-led view [`simplex::Simplex::audit_rejection_view`] names for
/// `N5F1C4`, `N6F1C5`, `N7F2C5` and `N7F1C6` when the input's `RejectCertExt`
/// asks for it.
pub fn fuzz_n7_audit<P: simplex::Simplex>(input: N7AuditInput) {
    let reject_cert = input.extensions.5.reject_cert;
    fuzz_audit_with::<P>(input.into_fuzz_input(), reject_cert);
}

/// Picks one arm by weight and reads exactly one byte; a missing byte picks
/// the first arm. The weights are percentages and sum to 100. The
/// finalized-floor decoder draws with it.
pub(crate) fn pick<T, const N: usize>(
    u: &mut Unstructured<'_>,
    arms: [(u32, T); N],
) -> arbitrary::Result<T> {
    debug_assert_eq!(arms.iter().map(|(weight, _)| weight).sum::<u32>(), 100);
    let mut percentile = u32::from(u8::arbitrary(u)?) * 100 / 256;
    for (weight, arm) in arms {
        if percentile < weight {
            return Ok(arm);
        }
        percentile -= weight;
    }
    unreachable!("arm weights must sum to 100")
}

/// The Byzantine strategy of a run of `required_containers` views: a fault
/// bound (the whole run when no bytes are left), a number of fault views under
/// it, then 80% `SmallScope`, 10% `FutureScope` and 10% `AnyScope`; returned
/// with the fault bound. The finalized-floor decoder draws with it.
pub(crate) fn pick_strategy(
    u: &mut Unstructured<'_>,
    required_containers: u64,
) -> arbitrary::Result<(StrategyChoice, u64)> {
    let fault_rounds_bound = required_containers - u.int_in_range(0..=required_containers - 1)?;
    let min_fault_rounds = MIN_NUMBER_OF_FAULTS.min(fault_rounds_bound);
    let max_fault_rounds = (fault_rounds_bound / FAULT_INJECTION_RATIO).max(min_fault_rounds);
    let fault_rounds = u.int_in_range(min_fault_rounds..=max_fault_rounds)?;
    let strategy = pick(
        u,
        [
            (
                80,
                StrategyChoice::SmallScope {
                    fault_rounds,
                    fault_rounds_bound,
                },
            ),
            (
                10,
                StrategyChoice::FutureScope {
                    fault_rounds,
                    fault_rounds_bound,
                },
            ),
            (10, StrategyChoice::AnyScope),
        ],
    )?;
    Ok((strategy, fault_rounds_bound))
}

/// The mailbox size ([`fuzz_mailbox_size`]) and the forwarding policy (a third
/// each) of a run. The finalized-floor decoder draws with it.
pub(crate) fn pick_delivery(
    u: &mut Unstructured<'_>,
) -> arbitrary::Result<(NonZeroUsize, ForwardPolicy)> {
    let mailbox_size = fuzz_mailbox_size(u)?;
    let forwarding = pick(
        u,
        [
            (33, ForwardPolicy::Disabled),
            (33, ForwardPolicy::SilentVoters),
            (34, ForwardPolicy::SilentLeader),
        ],
    )?;
    Ok((mailbox_size, forwarding))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FuzzInput, SimplexCertificateMockAttributable, invariants, run_audited_standard_once_with,
        tests::{
            AUDIT_REJECTED, PLANT_CORRUPT_CERTIFICATE, PLANT_HONEST_BLOCK,
            PLANT_HONEST_EQUIVOCATION, UNREACHABLE, catch_panic, failure, with_lead_in,
        },
    };
    use commonware_consensus::{
        Handoff,
        types::{TermLength, ViewDelta},
    };
    use commonware_consensus_fuzz_core::{
        BlockFilterChoice, CertifyChoice, Configuration, DEFAULT_MAILBOX_SIZE,
        MIN_REQUIRED_CONTAINERS, N4F0C4, N4F1C3, N4F3C1, N5F1C4, N6F1C5, N7F0C7, N7F1C6, N7F2C5,
        N7F5C2, ReporterWiring,
        fault_profile::{FaultProfilePlan, Profile},
        utils::{Partition, SetPartition},
    };
    use commonware_macros::test_group;

    type P = SimplexCertificateMockAttributable;

    fn decode_bytes(bytes: &[u8]) -> FuzzInput {
        N7AuditInput::decode(bytes).into_fuzz_input()
    }

    /// A hand-built seven-node input.
    fn input(configuration: Configuration, partition: Partition, required: u64) -> FuzzInput {
        FuzzInput {
            tape: Vec::new(),
            raw_bytes: vec![1, 2, 3, 4, 5, 6, 7, 8],
            required_containers: required,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            slow_certifiers: false,
            handoff: Handoff::Wait,
            degraded_network: false,
            degraded_victim: configuration.n as usize - 1,
            configuration,
            partition,
            strategy: StrategyChoice::AnyScope,
            mailbox_size: DEFAULT_MAILBOX_SIZE,
            forwarding: ForwardPolicy::Disabled,
            certify: CertifyChoice::Always,
            block_filter: BlockFilterChoice::None,
            reporting: ReporterWiring::Solo,
            sizes_enable: true,
            knobs: commonware_consensus_fuzz_core::knobs::KnobPlan::default(),
            congestion: commonware_consensus_fuzz_core::congestion::CongestionPlan::default(),
            hetero: commonware_consensus_fuzz_core::hetero::HeteroPlan::default(),
            channel_cut: commonware_consensus_fuzz_core::channel_cut::ChannelCutPlan::default(),
            storage_io: commonware_consensus_fuzz_core::storage_io::StorageIoPlan::default(),
            fault_profile: commonware_consensus_fuzz_core::fault_profile::FaultProfilePlan::default(
            ),
        }
    }

    /// The seven-node audit, without rejected certification.
    fn audit(input: FuzzInput) {
        fuzz_audit_with::<P>(input, false);
    }

    #[test]
    fn the_empty_input_decodes_to_the_mild_seven_node_root() {
        let input = decode_bytes(&[]);
        assert_eq!(input.configuration, N7F2C5);
        assert_eq!(input.partition, Partition::Connected);
        assert_eq!(input.required_containers, MIN_REQUIRED_CONTAINERS);
        assert_eq!(input.certify, CertifyChoice::Always);
        assert_eq!(input.block_filter, BlockFilterChoice::None);
        assert!(!input.degraded_network);
        assert!(!N7AuditInput::decode(&[]).extensions.5.reject_cert);
    }

    #[test]
    fn decoded_inputs_stay_in_the_seven_node_profile() {
        for seed in 0..64u8 {
            for len in [1u8, 6, 11, 18, 64] {
                let bytes: Vec<u8> = (0..len)
                    .map(|i| i.wrapping_mul(97).wrapping_add(seed.wrapping_mul(31)))
                    .collect();
                let input = decode_bytes(&bytes);
                assert_eq!(
                    format!("{input:?}"),
                    format!("{:?}", decode_bytes(&bytes)),
                    "decoding is a function of the bytes"
                );
                assert!(
                    [N7F2C5, N5F1C4, N6F1C5, N7F1C6, N7F0C7, N7F5C2].contains(&input.configuration),
                    "{:?}",
                    input.configuration
                );
                let n = input.configuration.n;
                assert!((1..=N7_MAX_REQUIRED_CONTAINERS).contains(&input.required_containers));
                if let Partition::Static(partition) = &input.partition {
                    assert_eq!(partition.nodes(), n as usize);
                    assert!(partition.block_count() >= 2);
                }
                if input.configuration.faults != 0 {
                    assert_eq!(input.certify, CertifyChoice::Always);
                }
                if let BlockFilterChoice::DropRecipient { target_idx, .. } = input.block_filter {
                    assert!(u32::from(target_idx) >= input.configuration.faults);
                    assert!(u32::from(target_idx) < n);
                }
                // The Standard decoder reads the same bytes into an input of
                // its own profile.
                let standard = FuzzInput::arbitrary(&mut Unstructured::new(&bytes)).unwrap();
                assert!(
                    [N4F1C3, N5F1C4, N6F1C5, N4F0C4].contains(&standard.configuration),
                    "{:?}",
                    standard.configuration
                );
            }
        }
    }

    /// The empty input, the first a fuzzer runs, and two inputs with a runtime
    /// tape, run through the target's entry: `N7F2C5` connected, under a
    /// seven-node static cut and under an adaptive one. Each decoded shape is
    /// asserted before its run.
    #[test]
    fn decoded_inputs_run_without_a_violation() {
        let mut inputs = vec![(N7AuditInput::decode(&[]), "connected")];
        for (partition, kind) in [(1, "static"), (2, "adaptive")] {
            let mut framed = N7AuditInput::decode(&[]);
            framed.extensions.2.partition = partition;
            framed.extensions.2.static_part_seed = 0x5a5a;
            framed.tape = (0..48u32).map(|i| (i * 37 + 11) as u8).collect();
            inputs.push((framed, kind));
        }
        for (framed, kind) in inputs {
            let input = framed.clone().into_fuzz_input();
            assert_eq!(input.configuration, N7F2C5, "{framed:?}");
            let decoded = match input.partition {
                Partition::Connected => "connected",
                Partition::Static(_) => "static",
                Partition::Adaptive(_) => "adaptive",
            };
            assert_eq!(decoded, kind, "{framed:?}");
            fuzz_n7_audit::<P>(framed);
        }
    }

    /// Five and six nodes through the target's entry: the configuration
    /// selector's five- and six-node values, connected, under a static cut of
    /// the run's nodes and under an adaptive one, with rejected certification
    /// of the Byzantine-led view asked for. Each decoded shape is asserted
    /// before its run.
    #[test]
    fn decoded_n5_and_n6_inputs_run_without_a_violation() {
        for (selector, configuration) in [(10, N5F1C4), (11, N6F1C5)] {
            for partition in 0..3 {
                let mut framed = N7AuditInput::decode(&[]);
                framed.extensions.0.containers = 3;
                framed.extensions.2.configuration = selector;
                framed.extensions.2.partition = partition;
                framed.extensions.2.static_part_seed = 0x5a5a;
                framed.extensions.5.reject_cert = true;
                framed.tape = (0..48u32).map(|i| (i * 37 + 11) as u8).collect();
                let input = framed.clone().into_fuzz_input();
                assert_eq!(input.configuration, configuration, "{framed:?}");
                assert_eq!(input.required_containers, 4, "{framed:?}");
                match (partition, &input.partition) {
                    (0, Partition::Connected) | (2, Partition::Adaptive(_)) => {}
                    (1, Partition::Static(cut)) => {
                        assert_eq!(cut.nodes(), configuration.n as usize, "{framed:?}")
                    }
                    _ => panic!("{framed:?}: {:?}", input.partition),
                }
                with_lead_in(0, || fuzz_n7_audit::<P>(framed));
            }
        }
    }

    /// The target's `RejectCertExt` byte reaches the audited runner: of two raw
    /// inputs that differ only in byte 10, decoded as the target decodes them,
    /// the one whose byte is 3 modulo 4 has an honest application reject
    /// certification of the Byzantine-led view, and with the other none rejects.
    #[test]
    fn the_reject_cert_byte_reaches_the_runner() {
        let mut framed = N7AuditInput::decode(&[]);
        // Four containers, so the run reaches the rejected view 3.
        framed.extensions.0.containers = 3;
        framed.tape = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let raw = framed.encode();
        for (byte, rejected) in [(0x04, false), (0x07, true)] {
            let mut raw = raw.clone();
            raw[10] = byte;
            let framed =
                N7AuditInput::arbitrary_take_rest(Unstructured::new(&raw)).expect("decodes");
            let input = framed.clone().into_fuzz_input();
            assert_eq!(
                (input.configuration, input.required_containers),
                (N7F2C5, 4)
            );
            AUDIT_REJECTED.set(None);
            with_lead_in(0, || fuzz_n7_audit::<P>(framed));
            assert_eq!(AUDIT_REJECTED.get(), Some(rejected), "{byte:#04x}");
        }
    }

    #[test]
    fn n7_smokes_run_without_a_violation() {
        let static_cut = Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 0, 1, 1]));
        for input in [
            input(N7F2C5, Partition::Connected, 3),
            input(N7F2C5, Partition::Adaptive(Vec::new()), 3),
            input(N7F1C6, static_cut, 2),
            input(N7F5C2, Partition::Connected, 2),
        ] {
            with_lead_in(0, || audit(input));
        }
        // A quiet pair: connected, pipelined, all honest.
        let quiet = FuzzInput {
            handoff: Handoff::Vote(()),
            slow_certifiers: true,
            ..input(N7F0C7, Partition::Connected, 4)
        };
        audit(quiet);
        // Rejected certification of the Byzantine-led view 3.
        fuzz_audit_with::<P>(input(N7F2C5, Partition::Connected, 4), true);
    }

    /// Audit runs of seven, five and six nodes under the three-family profile
    /// of clogs, slow links and a gray failure pass every check.
    #[test]
    fn a_gray_clog_slow_profile_runs_without_a_violation() {
        for configuration in [N7F2C5, N5F1C4, N6F1C5] {
            audit(FuzzInput {
                fault_profile: FaultProfilePlan {
                    profile: Profile::GrayClogSlow,
                    seed_salt: 1,
                },
                ..input(configuration, Partition::Connected, 3)
            });
        }
    }

    #[test]
    fn n7_audited_runs_repeat() {
        let connected = input(N7F2C5, Partition::Connected, 3);
        let cut = input(
            N7F2C5,
            Partition::Static(SetPartition::from_blocks(&[0, 1, 0, 1, 0, 1, 0])),
            3,
        );
        for input in [connected, cut] {
            let auditor = || {
                with_lead_in(0, || {
                    run_audited_standard_once_with::<P>(input.clone(), None, None).auditor
                })
            };
            assert_eq!(auditor(), auditor());
        }
    }

    /// A planted block of an honest peer by another fails a seven-node run with
    /// two Byzantine participants.
    #[test]
    fn an_honest_block_fails_an_n7_run() {
        let message = failure(&PLANT_HONEST_BLOCK, || {
            audit(input(N7F2C5, Partition::Connected, 2))
        });
        assert!(message.starts_with(invariants::HONEST_BLOCK), "{message}");
    }

    /// Audited runs whose Byzantine participants can form a quorum alone,
    /// `N7F5C2` and `N4F3C1`, connected and under a cut, pass the local checks
    /// of their honest engines.
    #[test]
    fn invalid_committee_runs_pass_their_local_checks() {
        let n7_cut = Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 1, 1, 1]));
        let n4_cut = Partition::Static(SetPartition::from_blocks(&[0, 0, 1, 1]));
        for input in [
            input(N7F5C2, n7_cut, 2),
            input(N4F3C1, Partition::Connected, 2),
            input(N4F3C1, n4_cut, 2),
        ] {
            with_lead_in(0, || audit(input));
        }
    }

    /// An honest participant's two notarize votes for one view fail a
    /// seven-node run with five Byzantine participants.
    #[test]
    fn an_honest_equivocation_fails_an_invalid_committee_run() {
        let message = failure(&PLANT_HONEST_EQUIVOCATION, || {
            audit(input(N7F5C2, Partition::Connected, 2))
        });
        assert!(message.starts_with(invariants::HONEST_LOCAL), "{message}");
    }

    /// A notarization an honest engine reports whose certificate does not
    /// verify fails a seven-node run with five Byzantine participants.
    #[test]
    fn a_corrupt_certificate_fails_an_invalid_committee_run() {
        let message = failure(&PLANT_CORRUPT_CERTIFICATE, || {
            audit(input(N7F5C2, Partition::Connected, 2))
        });
        assert!(message.starts_with(invariants::HONEST_LOCAL), "{message}");
    }

    /// An honest engine that returns before the run ends fails a seven-node
    /// run with five Byzantine participants.
    #[test]
    fn an_engine_return_fails_an_invalid_committee_run() {
        let _plant = invariants::plant(invariants::Plant::EngineReturned, 0);
        let message = catch_panic(|| audit(input(N7F5C2, Partition::Connected, 2)));
        assert!(
            message.starts_with(invariants::ENGINE_RETURNED),
            "{message}"
        );
    }

    /// An unreachable progress target fails a connected seven-node run within
    /// its window.
    #[test_group("slow")]
    #[test]
    fn an_unreachable_target_fails_a_connected_n7_run() {
        let message = failure(&UNREACHABLE, || {
            audit(input(N7F2C5, Partition::Connected, 1))
        });
        assert!(
            message.starts_with("simplex: no progress within"),
            "{message}"
        );
    }

    /// An unreachable progress target fails a seven-node run under a cut
    /// within its post-GST window.
    #[test_group("slow")]
    #[test]
    fn an_unreachable_target_fails_a_cut_n7_run() {
        let cut = Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 1, 1, 1]));
        let message = failure(&UNREACHABLE, || {
            with_lead_in(0, || audit(input(N7F2C5, cut, 1)))
        });
        assert!(
            message.starts_with("simplex: no progress after GST"),
            "{message}"
        );
    }
}
