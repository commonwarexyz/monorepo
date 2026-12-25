//! Libfuzzer-facing input for the marshal liveness targets.
//!
//! This samples the axes the marshal liveness harness actually uses, without
//! spending corpus bytes on unrelated simplex modes.

use super::{
    MAX_REQUIRED,
    app::{ApplicationChoice, FaultTable},
    block_disrupter::HeightOffset,
    coding_stack::FaultScope,
    scenario::{
        DropRule, MAX_ACTIONS, MAX_ADVANCE_MILLIS, MAX_LATENCY_MILLIS, PreGstAction, Role,
        ScenarioTemplate,
    },
    twins::stack::MarshalChoice,
};
use arbitrary::Arbitrary;
use commonware_consensus::{
    Handoff,
    simplex::{ForwardPolicy, marshal::mocks::harness::NUM_VALIDATORS},
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    HANDOFF_DECISIONS,
    network::ByzantinePolicy,
    sample_optimistic_views,
    strategy::{HeaderMutation, StrategyChoice},
    utils::{Partition, SetPartition},
};
use commonware_utils::{FuzzRng, NZU32};
use rand::RngExt as _;
use std::fmt;

const MIN_REQUIRED: u64 = 1;
pub(super) const MAX_TWINS_ROUNDS: u8 = 6;
const MAX_TWINS_TRAILING_BLOCKS: u8 = 3;
/// Deepest ancestry walk an application performs past the parent.
pub(super) const MAX_ANCESTRY_DEPTH: u8 = 3;
/// Highest anchor height a floor-started honest node waits for before joining.
const MAX_FLOOR_HEIGHT: u8 = 6;

fn sample_fault_rounds(
    u: &mut arbitrary::Unstructured<'_>,
    required_containers: u64,
) -> arbitrary::Result<(u64, u64)> {
    let fault_rounds_bound = u.int_in_range(1..=required_containers)?;
    let min_fault_rounds =
        commonware_consensus_fuzz_core::MIN_NUMBER_OF_FAULTS.min(fault_rounds_bound);
    let max_fault_rounds = (fault_rounds_bound
        / commonware_consensus_fuzz_core::FAULT_INJECTION_RATIO)
        .max(min_fault_rounds);
    let fault_rounds = u.int_in_range(min_fault_rounds..=max_fault_rounds)?;
    Ok((fault_rounds, fault_rounds_bound))
}

/// Mixed into every byte of the runtime tape for the header mutation of a
/// header-scoped disrupter input.
pub(crate) const HEADER_MUTATION_TAG: u8 = 0x44;

/// The parent a header-scoped fault gives an equivocating header for a draw
/// in `0..=9`: the previous parent in eight draws of ten, so the known
/// previous-parent attack stays heavily weighted, else one of the other
/// payload-preserving parents.
const fn header_mutation(draw: u8) -> HeaderMutation {
    match draw {
        0 => HeaderMutation::LastFinalizedParent,
        1 => HeaderMutation::BeforeLastNotarizedParent,
        _ => HeaderMutation::PreviousParent,
    }
}

/// Largest term length the marshal targets explore. Bounds how many consecutive
/// views a stable leader holds; the block-dissemination "views 1 and 2" case is
/// `term_length == 2`. A trusted continuation's term pin keeps to it.
const MAX_TERM_LENGTH: u32 = commonware_consensus_fuzz_core::continuation::MARSHAL_MAX_TERM_LENGTH;

#[derive(Debug, Clone)]
pub struct MarshalDisrupterInput {
    /// Runtime tape: the bytes after the configuration, or the whole input
    /// when the configuration uses every byte, so that a short input still
    /// seeds the runtime. Only the empty input has an empty tape.
    pub raw_bytes: Vec<u8>,
    pub required_containers: u64,
    /// Leadership term length every engine runs. The block-dissemination
    /// target's byzantine-first-leader elector makes index 0 a stable leader of
    /// the whole first term (views `1..=term_length`).
    pub term_length: TermLength,
    /// Optimistic lookahead every honest engine's elector is built with; zero
    /// for half the inputs.
    pub optimistic_views: ViewDelta,
    /// Handoff decision every honest application returns for a term-start
    /// proposal whose parent is not yet certified.
    pub handoff: Handoff<()>,
    /// Height the block-dissemination target's byzantine leader claims for its
    /// block, relative to the contiguous child height; the other targets
    /// ignore it.
    pub height_offset: HeightOffset,
    /// The honest application of the block-dissemination target. Under
    /// `Faulty` it rejects the byzantine leader's first view, so the block that
    /// leader disseminates is one the application rejects; the other targets
    /// always accept.
    pub application: ApplicationChoice,
    pub degraded_network: bool,
    pub partition: Partition,
    pub strategy: StrategyChoice,
    pub forwarding: ForwardPolicy,
}

/// Values of the partition draw that select a forged run: a connected, lossless
/// run to the last height of the epoch whose Byzantine leader forges block heights.
const FORGED_RUN_BAND: std::ops::RangeInclusive<u8> = 40..=49;

impl Arbitrary<'_> for MarshalDisrupterInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let input = u
            .peek_bytes(u.len().min(commonware_consensus_fuzz_core::MAX_RAW_BYTES))
            .unwrap_or_default();
        let partition_draw: u8 = u.int_in_range(0..=99)?;
        let forged_run = FORGED_RUN_BAND.contains(&partition_draw);
        let partition = match partition_draw {
            0..=49 => Partition::Connected,
            _ => Partition::Static(SetPartition::n4(u.int_in_range(1..=14)?)),
        };

        let degraded_network = partition == Partition::Connected && u.int_in_range(0..=9)? == 0;
        let required_containers = u.int_in_range(MIN_REQUIRED..=MAX_REQUIRED)?;
        let term_length = TermLength::new(NZU32!(u.int_in_range(1..=MAX_TERM_LENGTH)?));

        let mut strategy = match u.int_in_range(0..=9)? {
            0 => StrategyChoice::AnyScope,
            1 => {
                let (fault_rounds, fault_rounds_bound) =
                    sample_fault_rounds(u, required_containers)?;
                StrategyChoice::FutureScope {
                    fault_rounds,
                    fault_rounds_bound,
                }
            }
            // The mutation comes from the runtime tape below, so a header
            // scope moves no later byte of the input.
            2..=3 => {
                let (fault_rounds, fault_rounds_bound) =
                    sample_fault_rounds(u, required_containers)?;
                StrategyChoice::HeaderScope {
                    fault_rounds,
                    fault_rounds_bound,
                    mutation: HeaderMutation::PreviousParent,
                }
            }
            _ => {
                let (fault_rounds, fault_rounds_bound) =
                    sample_fault_rounds(u, required_containers)?;
                StrategyChoice::SmallScope {
                    fault_rounds,
                    fault_rounds_bound,
                }
            }
        };

        let forwarding = match u.int_in_range(0..=2)? {
            0 => ForwardPolicy::Disabled,
            1 => ForwardPolicy::SilentVoters,
            _ => ForwardPolicy::SilentLeader,
        };
        let optimistic_views = ViewDelta::new(sample_optimistic_views(u, term_length)?);
        let handoff = *u.choose(&HANDOFF_DECISIONS)?;
        let height_offset = u.arbitrary()?;
        let application = u.arbitrary()?;

        let raw_bytes = if u.is_empty() {
            input.to_vec()
        } else {
            let remaining = u.len().min(commonware_consensus_fuzz_core::MAX_RAW_BYTES);
            u.bytes(remaining)?.to_vec()
        };
        if let StrategyChoice::HeaderScope { mutation, .. } = &mut strategy {
            let tape: Vec<u8> = raw_bytes.iter().map(|b| b ^ HEADER_MUTATION_TAG).collect();
            *mutation = header_mutation(FuzzRng::new(tape).random_range(0..=9));
        }
        let (required_containers, height_offset, degraded_network) = if forged_run {
            (MAX_REQUIRED, HeightOffset::Two, false)
        } else {
            (required_containers, height_offset, degraded_network)
        };

        Ok(Self {
            raw_bytes,
            required_containers,
            term_length,
            optimistic_views,
            handoff,
            height_offset,
            application,
            degraded_network,
            partition,
            strategy,
            forwarding,
        })
    }
}

fn role(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Role> {
    Ok(match u.int_in_range(0..=3)? {
        0 => Role::HolderA,
        1 => Role::Byzantine,
        2 => Role::HolderB,
        _ => Role::Victim,
    })
}

fn drop_rule(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<DropRule> {
    Ok(if u.int_in_range(0..=1)? == 0 {
        DropRule::HolderNotarizeSplit
    } else {
        DropRule::VictimNotarizationRebroadcast
    })
}

fn pre_gst_action(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<PreGstAction> {
    Ok(match u.int_in_range(0..=99)? {
        0..=29 => PreGstAction::AdvanceTime(u.int_in_range(0..=MAX_ADVANCE_MILLIS)?),
        30..=49 => PreGstAction::RemoveLink {
            from: role(u)?,
            to: role(u)?,
        },
        50..=74 => PreGstAction::SetLink {
            from: role(u)?,
            to: role(u)?,
            latency_ms: u.int_in_range(0..=MAX_LATENCY_MILLIS)?,
        },
        75..=87 => PreGstAction::EnableDrop(drop_rule(u)?),
        _ => PreGstAction::DisableDrop(drop_rule(u)?),
    })
}

/// Structured fuzz input for the Standard Marshal notarization/block-split
/// harness.
///
/// The template and the byzantine omissions are weighted so a minimal input
/// selects the split notarization/block wedge with every omission armed and no
/// generated action; larger inputs reshape the pre-GST topology, latency, drop
/// rules, byzantine behaviour and attack timing around it.
#[derive(Debug, Clone)]
pub struct NotarizationBlockSplitScenarioInput {
    /// Byte tape used by the deterministic runtime and the application's fault
    /// sampler.
    pub raw_bytes: Vec<u8>,
    /// The scripted scenario the pre-GST program starts from.
    pub template: ScenarioTemplate,
    /// Generated pre-GST steps, spliced into the template's stages.
    pub actions: Vec<PreGstAction>,
    /// Which of the byzantine node's omissions are armed.
    pub byzantine_policy: ByzantinePolicy,
    /// Simplex forwarding policy used by every engine.
    pub forwarding: ForwardPolicy,
}

impl Arbitrary<'_> for NotarizationBlockSplitScenarioInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        // The split-notarization wedge is this target's primary quarry, so it
        // stays the default and the heavily weighted template.
        let template = match u.int_in_range(0..=9)? {
            0..=6 => ScenarioTemplate::SplitNotarization,
            7..=8 => ScenarioTemplate::Connected,
            _ => ScenarioTemplate::Partitioned,
        };

        let action_count = u.int_in_range(0..=MAX_ACTIONS)?;
        let mut actions = Vec::with_capacity(action_count);
        for _ in 0..action_count {
            actions.push(pre_gst_action(u)?);
        }

        // Every omission stays armed unless the input turns it off, so the
        // known attack survives mutation of the surrounding axes.
        let mut omission = || u.int_in_range(0..=9).map(|sample| sample != 9);
        let byzantine_policy = ByzantinePolicy {
            omit_future_notarize_votes: omission()?,
            ignore_inbound_notarize_votes: omission()?,
            omit_certificate_announcements: omission()?,
            omit_notarized_responses: omission()?,
        };

        // The attack needs the most aggressive forwarding policy to mean
        // anything: every correct node that certifies the attack view pushes
        // its block to the peers that did not vote for it, the victim included.
        let forwarding = match u.int_in_range(0..=9)? {
            0..=7 => ForwardPolicy::SilentVoters,
            8 => ForwardPolicy::SilentLeader,
            _ => ForwardPolicy::Disabled,
        };

        let remaining = u.len().min(commonware_consensus_fuzz_core::MAX_RAW_BYTES);
        let raw_bytes = u.bytes(remaining)?.to_vec();

        Ok(Self {
            raw_bytes,
            template,
            actions,
            byzantine_policy,
            forwarding,
        })
    }
}

/// An honest node held back at startup and started from `Start::Floor` once
/// the cluster has finalized its anchor.
#[derive(Debug, Clone, Copy)]
pub struct FloorStart {
    /// Position among the honest nodes, in spawn order.
    pub slot: u8,
    /// Height of the floor anchor.
    pub height: u8,
}

/// The marshal stack a Twins run builds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MarshalMode {
    /// Standard marshal behind the deferred wrapper.
    StandardDeferred,
    /// Standard marshal behind the inline wrapper.
    StandardInline,
    /// Coding marshal.
    Coding,
}

impl MarshalMode {
    /// The standard marshal wrapper of this mode; `None` for coding.
    pub(crate) const fn standard(self) -> Option<MarshalChoice> {
        match self {
            Self::StandardDeferred => Some(MarshalChoice::Deferred),
            Self::StandardInline => Some(MarshalChoice::Inline),
            Self::Coding => None,
        }
    }
}

impl From<MarshalChoice> for MarshalMode {
    fn from(choice: MarshalChoice) -> Self {
        match choice {
            MarshalChoice::Deferred => Self::StandardDeferred,
            MarshalChoice::Inline => Self::StandardInline,
        }
    }
}

impl fmt::Display for MarshalMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.standard() {
            Some(choice) => choice.fmt(formatter),
            None => formatter.write_str("coding"),
        }
    }
}

/// Input for the end-to-end marshal Twins mutators.
#[derive(Debug, Clone)]
pub struct MarshalTwinsInput {
    /// The marshal stack the run builds. Decoding gives a standard mode; the
    /// coding and split-header entries set their own mode before the run.
    pub marshal: MarshalMode,
    /// Byte tape used by the deterministic runtime and scenario sampler.
    ///
    /// The general standard and the coding Twins targets reserve the final
    /// byte as their stack selector. Focused regression targets use the
    /// complete tape.
    pub raw_bytes: Vec<u8>,
    /// Number of adversarial Twins rounds before the synchronous suffix.
    pub rounds: u8,
    /// Selects one case from the sampled Twins scenario set.
    pub case_selector: u16,
    /// Repeat one partition pattern across the adversarial prefix.
    pub sustained: bool,
    /// Byzantine message mutation strategy used by the secondary twin.
    pub strategy: StrategyChoice,
    /// Number of honest blocks required after the adversarial prefix.
    pub trailing_blocks: u8,
    /// Simplex forwarding policy used by every engine.
    pub forwarding: ForwardPolicy,
    /// Honest node that joins late from a floor instead of genesis. Only the
    /// general standard Twins target honors it.
    pub floor: Option<FloorStart>,
    /// Leadership term length every engine runs; the scripted prefix spans
    /// `rounds * term_length` views.
    pub term_length: TermLength,
    /// Optimistic lookahead every engine's elector is built with; zero for half
    /// the inputs.
    pub optimistic_views: ViewDelta,
    /// Handoff decision every honest application returns for a term-start
    /// proposal whose parent is not yet certified.
    pub handoff: Handoff<()>,
    /// The verification faults of the faulty honest application, when the stack
    /// selector picks it.
    pub fault_table: FaultTable,
    /// Which blocks the coding Twins' compromised proposer corrupts, when the
    /// stack selector gives it a fault; the standard Twins ignore it.
    pub fault_scope: FaultScope,
}

impl Arbitrary<'_> for MarshalTwinsInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        // First, so that libFuzzer's short inputs reach both wrappers.
        let marshal = if u.arbitrary()? {
            MarshalMode::StandardInline
        } else {
            MarshalMode::StandardDeferred
        };
        let rounds = u.int_in_range(1..=MAX_TWINS_ROUNDS)?;
        let case_selector = u.arbitrary()?;
        let sustained = u.arbitrary()?;
        let strategy = match u.int_in_range(0..=9)? {
            0 => StrategyChoice::AnyScope,
            1 => {
                let (fault_rounds, fault_rounds_bound) = sample_fault_rounds(u, rounds.into())?;
                StrategyChoice::FutureScope {
                    fault_rounds,
                    fault_rounds_bound,
                }
            }
            2 => {
                let (fault_rounds, fault_rounds_bound) = sample_fault_rounds(u, rounds.into())?;
                StrategyChoice::SmallScope {
                    fault_rounds,
                    fault_rounds_bound,
                }
            }
            // Header-scoped equivocation is this target's primary quarry.
            _ => {
                let (fault_rounds, fault_rounds_bound) = sample_fault_rounds(u, rounds.into())?;
                let mutation = header_mutation(u.int_in_range(0..=9)?);
                StrategyChoice::HeaderScope {
                    fault_rounds,
                    fault_rounds_bound,
                    mutation,
                }
            }
        };
        let trailing_blocks = u.int_in_range(1..=MAX_TWINS_TRAILING_BLOCKS)?;
        let forwarding = match u.int_in_range(0..=2)? {
            0 => ForwardPolicy::Disabled,
            1 => ForwardPolicy::SilentVoters,
            _ => ForwardPolicy::SilentLeader,
        };
        // Exhausted input keeps every node at genesis.
        let floor = if u.int_in_range(0..=3)? == 3 {
            Some(FloorStart {
                slot: u.int_in_range(0..=NUM_VALIDATORS as u8 - 2)?,
                height: u.int_in_range(1..=MAX_FLOOR_HEIGHT)?,
            })
        } else {
            None
        };
        let term_length = TermLength::new(NZU32!(u.int_in_range(1..=MAX_TERM_LENGTH)?));
        let optimistic_views = ViewDelta::new(sample_optimistic_views(u, term_length)?);
        let handoff = *u.choose(&HANDOFF_DECISIONS)?;
        let fault_table = u.arbitrary()?;
        let fault_scope = u.arbitrary()?;
        let remaining = u.len().min(commonware_consensus_fuzz_core::MAX_RAW_BYTES);
        let raw_bytes = if remaining == 0 {
            vec![0]
        } else {
            u.bytes(remaining)?.to_vec()
        };
        Ok(Self {
            marshal,
            raw_bytes,
            rounds,
            case_selector,
            sustained,
            strategy,
            trailing_blocks,
            forwarding,
            floor,
            term_length,
            optimistic_views,
            handoff,
            fault_table,
            fault_scope,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first byte gives the mode (its low bit picks the inline wrapper) and
    /// nothing else; an exhausted input gives the deferred one.
    #[test]
    fn twins_mode_is_decoded_from_the_first_byte() {
        let decode = |bytes: &[u8]| {
            MarshalTwinsInput::arbitrary(&mut arbitrary::Unstructured::new(bytes)).unwrap()
        };
        assert_eq!(decode(&[]).marshal, MarshalMode::StandardDeferred);
        let rest = [5, 0, 7, 1, 9, 3, 2, 8, 4, 6, 1, 0, 2, 2, 0xAB, 0xCD];
        for (first, mode) in [
            (0, MarshalMode::StandardDeferred),
            (1, MarshalMode::StandardInline),
            (2, MarshalMode::StandardDeferred),
            (0xFF, MarshalMode::StandardInline),
        ] {
            let bytes: Vec<u8> = std::iter::once(first).chain(rest).collect();
            let input = decode(&bytes);
            assert_eq!(input.marshal, mode, "first byte {first}");
            let deferred = decode(&std::iter::once(0).chain(rest).collect::<Vec<_>>());
            assert_eq!(
                format!("{input:?}").replacen(&format!("{mode:?}"), "StandardDeferred", 1),
                format!("{deferred:?}"),
                "first byte {first}"
            );
        }
    }

    fn decode_disrupter(bytes: &[u8]) -> MarshalDisrupterInput {
        MarshalDisrupterInput::arbitrary(&mut arbitrary::Unstructured::new(bytes)).unwrap()
    }

    /// The configuration of `input`, without its tape.
    fn configuration(input: &MarshalDisrupterInput) -> String {
        let mut input = input.clone();
        input.raw_bytes.clear();
        format!("{input:?}")
    }

    /// The empty input has no tape and every one-byte input has its byte as
    /// its tape.
    #[test]
    fn disrupter_short_inputs_get_a_tape() {
        assert!(decode_disrupter(&[]).raw_bytes.is_empty());
        for byte in 0..=u8::MAX {
            assert_eq!(decode_disrupter(&[byte]).raw_bytes, [byte], "byte {byte}");
        }
    }

    /// An input the configuration uses up to its last byte has the whole
    /// input as its tape; one byte more, or any longer input, has exactly the
    /// bytes past the configuration, at most `MAX_RAW_BYTES`.
    #[test]
    fn disrupter_tape_falls_back_only_when_the_configuration_uses_every_byte() {
        let max = commonware_consensus_fuzz_core::MAX_RAW_BYTES;
        for step in [1u8, 37, 101, 251] {
            let bytes: Vec<u8> = (0..max + 256)
                .map(|i| (i as u8).wrapping_mul(step).wrapping_add(step >> 1))
                .collect();
            let long = decode_disrupter(&bytes[..256]);
            let used = 256 - long.raw_bytes.len();
            assert!(used > 1, "step {step}: {used} configuration bytes");
            assert_eq!(long.raw_bytes, &bytes[used..256], "step {step}");

            let capped = decode_disrupter(&bytes);
            assert_eq!(capped.raw_bytes, &bytes[used..used + max], "step {step}");
            assert_eq!(configuration(&capped), configuration(&long));

            let boundary = decode_disrupter(&bytes[..used]);
            assert_eq!(boundary.raw_bytes, &bytes[..used], "step {step}");
            assert_eq!(configuration(&boundary), configuration(&long));

            let past = decode_disrupter(&bytes[..=used]);
            assert_eq!(past.raw_bytes, [bytes[used]], "step {step}");
            assert_eq!(configuration(&past), configuration(&long));
        }
    }

    #[test]
    fn forged_run_band_sets_its_fields_for_exactly_its_bytes() {
        for byte in 0..=u8::MAX {
            let input =
                MarshalDisrupterInput::arbitrary(&mut arbitrary::Unstructured::new(&[byte]))
                    .unwrap();
            let forged = input.required_containers == MAX_REQUIRED
                && input.height_offset == HeightOffset::Two
                && !input.degraded_network
                && input.partition == Partition::Connected;
            assert_eq!(
                forged,
                FORGED_RUN_BAND.contains(&(byte % 100)),
                "byte {byte}"
            );
        }
    }

    /// A header scope reads the bytes of a small scope: two inputs that differ
    /// only in the strategy draw (2 against 4) decode to the same fields and
    /// tape. The empty input keeps the any scope.
    #[test]
    fn a_header_scope_moves_no_later_byte() {
        assert!(matches!(
            decode_disrupter(&[]).strategy,
            StrategyChoice::AnyScope
        ));
        let mut rest = [0u8; 48];
        rand::Rng::fill_bytes(&mut commonware_utils::TestRng::new(0), &mut rest);
        // A connected partition, reliable links, the containers, the term
        // length, then the strategy draw.
        let input = |strategy: u8| decode_disrupter(&[&[0, 1, 0, 0, strategy][..], &rest].concat());
        let mut header = input(2);
        let small = input(4);
        let StrategyChoice::HeaderScope {
            fault_rounds,
            fault_rounds_bound,
            ..
        } = header.strategy
        else {
            panic!("strategy {:?}", header.strategy);
        };
        assert!(
            matches!(small.strategy, StrategyChoice::SmallScope { .. }),
            "{:?}",
            small.strategy
        );
        header.strategy = StrategyChoice::SmallScope {
            fault_rounds,
            fault_rounds_bound,
        };
        assert_eq!(format!("{header:?}"), format!("{small:?}"));
    }

    /// The disrupter input draws every strategy, the header-scoped one with
    /// every header mutation, the previous parent among them.
    #[test]
    fn disrupter_inputs_reach_every_header_mutation() {
        let mut strategies = std::collections::BTreeSet::new();
        let mut mutations = std::collections::BTreeSet::new();
        for seed in 0..512 {
            let mut bytes = [0u8; 64];
            rand::Rng::fill_bytes(&mut commonware_utils::TestRng::new(seed), &mut bytes);
            let strategy = decode_disrupter(&bytes).strategy;
            if let StrategyChoice::HeaderScope { mutation, .. } = strategy {
                mutations.insert(format!("{mutation:?}"));
            }
            let name = format!("{strategy:?}");
            strategies.insert(name.split([' ', '{']).next().unwrap_or_default().to_owned());
        }
        assert_eq!(
            strategies,
            ["AnyScope", "FutureScope", "HeaderScope", "SmallScope"]
                .map(str::to_owned)
                .into(),
        );
        assert_eq!(
            mutations,
            [
                "BeforeLastNotarizedParent",
                "LastFinalizedParent",
                "PreviousParent"
            ]
            .map(str::to_owned)
            .into(),
        );
    }
}
