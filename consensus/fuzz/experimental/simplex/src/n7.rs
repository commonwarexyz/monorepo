//! The seven-node audited Simplex profile: [`N7FuzzInput`] and [`fuzz_n7_audit`].
//!
//! A seven-node cluster tolerates two Byzantine participants (quorum 5). The
//! input decodes its own run shape, so the four-node [`FuzzInput`] decoder and
//! every corpus built on it stay as they are; the decoded value is an ordinary
//! [`FuzzInput`] that the audited Standard runner executes unchanged.

use crate::{FuzzInput, fuzz_audit};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, Configuration, FAULT_INJECTION_RATIO, HANDOFF_DECISIONS,
    MAX_RAW_BYTES, MAX_TERM_LENGTH, MIN_NUMBER_OF_FAULTS, MIN_REQUIRED_CONTAINERS, MIN_TERM_LENGTH,
    N7F0C7, N7F1C6, N7F2C5, N7F5C2, QUIET_PAIR_MIN_CONTAINERS, ReporterWiring, fuzz_mailbox_size,
    sample_optimistic_views, simplex,
    strategy::StrategyChoice,
    utils::{Partition, SetPartition},
};
use commonware_utils::{FuzzRng, NZU32};
use std::num::NonZeroUsize;

/// The most containers a seven-node input asks every honest node to finalize.
pub const N7_MAX_REQUIRED_CONTAINERS: u64 = 16;

/// A seven-node audited Simplex input.
///
/// Decodes like [`FuzzInput`], with a seven-node configuration and partition
/// and at most [`N7_MAX_REQUIRED_CONTAINERS`] containers:
///
/// - configuration: 75% `N7F2C5` (two Byzantine participants, five correct),
///   10% `N7F1C6`, 10% `N7F0C7` (half of them a quiet pair, see
///   [`FuzzInput::slow_certifiers`]) and 5% `N7F5C2` (an adversarial majority:
///   like `N4F3C1`, the audited runner checks only its state bounds);
/// - partition: 30% connected, 20% a static partition of the seven nodes with
///   at least two blocks ([`SetPartition::sample_nontrivial`]), 50% adaptive
///   (the runner draws a schedule of seven-node partitions);
/// - certification: one honest certifier that cancels or never answers only
///   under `N7F0C7`, which still leaves six certifiers for a quorum of 5.
///
/// Every selector falls back to its first, mildest arm once the bytes run out.
#[derive(Debug, Clone)]
pub struct N7FuzzInput(pub FuzzInput);

impl Arbitrary<'_> for N7FuzzInput {
    fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        decode(u).map(Self)
    }
}

/// Fuzz the audited Standard harness on seven nodes: [`fuzz_audit`] on the
/// decoded input, which samples rejected certification of the Byzantine-led
/// view [`simplex::Simplex::audit_rejection_view`] names for `N7F2C5` and
/// `N7F1C6`.
pub fn fuzz_n7_audit<P: simplex::Simplex>(input: N7FuzzInput) {
    fuzz_audit::<P>(input.0);
}

/// Picks one arm by weight and reads exactly one byte; a missing byte picks
/// the first arm. The weights are percentages and sum to 100. The seven-node
/// and the finalized-floor decoders share it.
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
/// with the fault bound. The seven-node and the finalized-floor decoders share
/// it.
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
/// each) of a run. The seven-node and the finalized-floor decoders share it.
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

/// Decodes a seven-node input in the draw order of the four-node decoder.
fn decode(u: &mut Unstructured<'_>) -> arbitrary::Result<FuzzInput> {
    // Runtime entropy peeked before any draw, so short inputs get distinct
    // runtime tapes without shifting the draws below.
    let tape = u
        .peek_bytes(u.len().min(MAX_RAW_BYTES))
        .map(<[u8]>::to_vec)
        .unwrap_or_default();

    // Run shape.
    let required_containers =
        u.int_in_range(MIN_REQUIRED_CONTAINERS..=N7_MAX_REQUIRED_CONTAINERS)?;
    let term_length = TermLength::new(NZU32!(u.int_in_range(MIN_TERM_LENGTH..=MAX_TERM_LENGTH)?));
    let optimistic_views = ViewDelta::new(sample_optimistic_views(u, term_length)?);
    let handoff = *u.choose(&HANDOFF_DECISIONS)?;

    // Network partition. The static partition's seed is drawn for every input,
    // so the bytes after it keep their position whichever arm is picked.
    let static_seed = u64::arbitrary(u)?;
    let static_partition =
        SetPartition::sample_nontrivial(7, &mut FuzzRng::new(static_seed.to_le_bytes().to_vec()));
    let partition = pick(
        u,
        [
            (30, Partition::Connected),
            (20, Partition::Static(static_partition)),
            (50, Partition::Adaptive(Vec::new())),
        ],
    )?;

    // Participants. A quiet pair is `N7F0C7` with the coercions after the last
    // draw.
    let (configuration, quiet_pair): (Configuration, bool) = pick(
        u,
        [
            (75, (N7F2C5, false)),
            (10, (N7F1C6, false)),
            (5, (N7F0C7, true)),
            (5, (N7F0C7, false)),
            (5, (N7F5C2, false)),
        ],
    )?;

    // Drawn for every input, like the static seed.
    let slow_certifiers = u.arbitrary()?;
    let degraded = pick(u, [(99, false), (1, true)])?;
    let degraded_network = degraded && partition == Partition::Connected && !quiet_pair;

    let (strategy, fault_rounds_bound) = pick_strategy(u, required_containers)?;
    let (mailbox_size, forwarding) = pick_delivery(u)?;

    // One failing certifier only without Byzantine participants: the other six
    // still certify a quorum of 5.
    let certify = if configuration == N7F0C7 {
        let target_idx = u.int_in_range(0..=configuration.n as u8 - 1)?;
        pick(
            u,
            [
                (60, CertifyChoice::Always),
                (20, CertifyChoice::SinglePending { target_idx }),
                (20, CertifyChoice::SingleCancel { target_idx }),
            ],
        )?
    } else {
        CertifyChoice::Always
    };

    // Withheld block delivery, which checks safety only.
    let withhold = pick(u, [(90, false), (10, true)])?;
    let block_filter = if withhold {
        BlockFilterChoice::DropRecipient {
            view: View::new(u.int_in_range(1..=fault_rounds_bound)?),
            target_idx: u.int_in_range(configuration.faults as u8..=configuration.n as u8 - 1)?,
        }
    } else {
        BlockFilterChoice::None
    };

    let reporting = ReporterWiring::arbitrary(u)?;

    // Remaining bytes for positional readers.
    let remaining = u.len().min(MAX_RAW_BYTES);
    let raw_bytes = u.bytes(remaining)?.to_vec();

    let mut input = FuzzInput {
        required_containers,
        term_length,
        optimistic_views,
        slow_certifiers,
        handoff,
        degraded_network,
        degraded_victim: configuration.n as usize - 1,
        configuration,
        partition,
        strategy,
        mailbox_size,
        forwarding,
        certify,
        block_filter,
        reporting,
        sizes_enable: true,
        tape,
        raw_bytes,
    };
    if quiet_pair {
        // A fault-free connected run, long and pipelined.
        input.partition = Partition::Connected;
        input.certify = CertifyChoice::Always;
        input.block_filter = BlockFilterChoice::None;
        input.slow_certifiers = true;
        input.optimistic_views = ViewDelta::new(input.optimistic_views.get().max(1));
        input.required_containers = input
            .required_containers
            .max(QUIET_PAIR_MIN_CONTAINERS.min(N7_MAX_REQUIRED_CONTAINERS));
        if term_length.get() == 1 {
            input.handoff = Handoff::Vote(());
        }
    }
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SimplexCertificateMockAttributable, invariants, run_audited_standard_once_with,
        tests::{PLANT_HONEST_BLOCK, UNREACHABLE, failure, with_lead_in},
    };
    use commonware_consensus_fuzz_core::{DEFAULT_MAILBOX_SIZE, N4F0C4, N4F1C3};

    type P = SimplexCertificateMockAttributable;

    fn decode_bytes(bytes: &[u8]) -> FuzzInput {
        N7FuzzInput::arbitrary(&mut Unstructured::new(bytes))
            .expect("every byte string decodes")
            .0
    }

    /// A hand-built seven-node input. Its first raw byte is odd, so
    /// [`fuzz_audit`] never turns it into a rejected-certification run.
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
        }
    }

    #[test]
    fn short_inputs_decode_to_the_mild_seven_node_root() {
        for bytes in [&[][..], &[0x80][..]] {
            let input = decode_bytes(bytes);
            assert_eq!(input.configuration, N7F2C5);
            assert_eq!(input.partition, Partition::Connected);
            assert_eq!(input.required_containers, MIN_REQUIRED_CONTAINERS);
            assert_eq!(input.certify, CertifyChoice::Always);
            assert_eq!(input.block_filter, BlockFilterChoice::None);
            assert!(!input.degraded_network);
        }
    }

    #[test]
    fn decoded_inputs_stay_in_the_seven_node_profile() {
        for seed in 0..64u8 {
            let bytes: Vec<u8> = (0..64u8)
                .map(|i| i.wrapping_mul(97).wrapping_add(seed.wrapping_mul(31)))
                .collect();
            let input = decode_bytes(&bytes);
            assert_eq!(
                format!("{input:?}"),
                format!("{:?}", decode_bytes(&bytes)),
                "decoding is a function of the bytes"
            );
            assert!(
                [N7F2C5, N7F1C6, N7F0C7, N7F5C2].contains(&input.configuration),
                "{:?}",
                input.configuration
            );
            assert!((1..=N7_MAX_REQUIRED_CONTAINERS).contains(&input.required_containers));
            if let Partition::Static(partition) = &input.partition {
                assert_eq!(partition.nodes(), 7);
                assert!(partition.block_count() >= 2);
            }
            if input.configuration != N7F0C7 {
                assert_eq!(input.certify, CertifyChoice::Always);
            }
            if let BlockFilterChoice::DropRecipient { target_idx, .. } = input.block_filter {
                assert!(u32::from(target_idx) >= input.configuration.faults);
                assert!(u32::from(target_idx) < 7);
            }
            // The four-node decoder reads the same bytes into a four-node input.
            let four = FuzzInput::arbitrary(&mut Unstructured::new(&bytes)).unwrap();
            assert!([N4F1C3, N4F0C4].contains(&four.configuration));
        }
    }

    /// The empty input, the first a fuzzer runs, and two short byte strings,
    /// decoded and run: `N7F2C5` under a decoded seven-node static cut and
    /// under an adaptive one, both with the default strategy and a runtime
    /// tape. Each decoded shape is asserted before its run.
    #[test]
    fn decoded_inputs_run_without_a_violation() {
        let mut adaptive: Vec<u8> = (0..48u32).map(|i| (i * 37 + 11) as u8).collect();
        // Byte 13 picks the configuration: 0 is the first arm, `N7F2C5`.
        adaptive[13] = 0;
        for (bytes, kind) in [
            (&[][..], "connected"),
            (&[0x5a; 24][..], "static"),
            (&adaptive[..], "adaptive"),
        ] {
            let input = decode_bytes(bytes);
            assert_eq!(input.configuration, N7F2C5, "{bytes:?}");
            let decoded = match input.partition {
                Partition::Connected => "connected",
                Partition::Static(_) => "static",
                Partition::Adaptive(_) => "adaptive",
            };
            assert_eq!(decoded, kind, "{bytes:?}");
            fuzz_n7_audit::<P>(N7FuzzInput(input));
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
            with_lead_in(0, || fuzz_n7_audit::<P>(N7FuzzInput(input)));
        }
        // A quiet pair: connected, pipelined, all honest.
        let quiet = FuzzInput {
            handoff: Handoff::Vote(()),
            slow_certifiers: true,
            ..input(N7F0C7, Partition::Connected, 4)
        };
        fuzz_n7_audit::<P>(N7FuzzInput(quiet));
        // A first raw byte that is a multiple of 4 rejects certification of the
        // Byzantine-led view 3.
        let rejected = FuzzInput {
            raw_bytes: vec![0, 2, 3, 4, 5, 6, 7, 8],
            ..input(N7F2C5, Partition::Connected, 4)
        };
        fuzz_n7_audit::<P>(N7FuzzInput(rejected));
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
            fuzz_n7_audit::<P>(N7FuzzInput(input(N7F2C5, Partition::Connected, 2)))
        });
        assert!(message.starts_with(invariants::HONEST_BLOCK), "{message}");
    }

    /// An unreachable progress target fails a connected seven-node run within
    /// its window.
    #[test]
    fn an_unreachable_target_fails_a_connected_n7_run() {
        let message = failure(&UNREACHABLE, || {
            fuzz_n7_audit::<P>(N7FuzzInput(input(N7F2C5, Partition::Connected, 1)))
        });
        assert!(
            message.starts_with("simplex: no progress within"),
            "{message}"
        );
    }

    /// An unreachable progress target fails a seven-node run under a cut
    /// within its post-GST window.
    #[test]
    fn an_unreachable_target_fails_a_cut_n7_run() {
        let cut = Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 1, 1, 1]));
        let message = failure(&UNREACHABLE, || {
            with_lead_in(0, || fuzz_n7_audit::<P>(N7FuzzInput(input(N7F2C5, cut, 1))))
        });
        assert!(
            message.starts_with("simplex: no progress after GST"),
            "{message}"
        );
    }
}
