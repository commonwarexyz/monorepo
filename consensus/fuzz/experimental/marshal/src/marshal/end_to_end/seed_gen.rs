//! The seed registry of the marshal fuzz targets
//! (`examples/marshal_seed_gen.rs`,
//! [`commonware_consensus_fuzz_core::seed_gen`]).
//!
//! A framed target's seeds are typed configuration extensions, encoded with
//! the extensions' own encoders, then a canonical plan slot for a
//! fault-wrapped target, then a keyed runtime tape: each field steps through
//! its own list of selectors ([`pick`]), so a batch reaches every value of
//! every field. The split-scenario seeds are typed inputs encoded with the
//! input's own encoder. An unframed target's seeds are keyed candidates its
//! own decoder reads, chosen to reach every required axis ([`select`]). The
//! axes of a seed are the labels the reach audit recorders record for it
//! before the run, and the decoded values no label names.

use super::{
    FramedCloggedDisrupter, FramedCloggedTwins, FramedCompoundDisrupter, FramedCrashedDisrupter,
    FramedMultiEpoch, FramedRingCloggedDisrupter, FramedRingCloggedTwins,
    FramedRingCompoundDisrupter, FramedSlowedDisrupter, HeightOffset, MarshalDisrupterInput,
    MarshalTwinsInput, NotarizationBlockSplitScenarioInput, RingDisrupterInput, RingTwinsInput,
    app::ApplicationChoice,
    compound,
    framing::{
        MarshalClogExt, MarshalCompoundExt, MarshalConfigTuple, MarshalCrashExt, MarshalFramed,
        MarshalPlanExt, MarshalSlottedFramed, MarshalSlowExt,
    },
    fuzz_marshal_coding_block_poison, fuzz_marshal_coding_compound, fuzz_marshal_coding_disrupter,
    fuzz_marshal_coding_gray_failure, fuzz_marshal_coding_rollback, fuzz_marshal_coding_twins,
    fuzz_marshal_coding_twins_ring, fuzz_marshal_coding_twins_ring_clog,
    fuzz_marshal_standard_block_dissemination, fuzz_marshal_standard_block_dissemination_ring,
    fuzz_marshal_standard_block_dissemination_ring_clog, fuzz_marshal_standard_certificate_poison,
    fuzz_marshal_standard_compound, fuzz_marshal_standard_deferred_cert_mock_twins_split_header,
    fuzz_marshal_standard_disrupter, fuzz_marshal_standard_disrupter_ring,
    fuzz_marshal_standard_disrupter_ring_compound, fuzz_marshal_standard_gray_failure,
    fuzz_marshal_standard_inline_cert_mock_twins_split_header,
    fuzz_marshal_standard_inline_disrupter, fuzz_marshal_standard_inline_disrupter_ring,
    fuzz_marshal_standard_inline_disrupter_ring_compound, fuzz_marshal_standard_multi_epoch,
    fuzz_marshal_standard_rollback, fuzz_marshal_standard_scenarios, fuzz_marshal_standard_twins,
    fuzz_marshal_standard_twins_ring, fuzz_marshal_standard_twins_ring_clog, gray,
    input::{MarshalDisrupterExt, MarshalTwinsExt},
    modes,
    multi_epoch::{MAX_BOUNDARIES, MAX_EPOCH_LENGTH, MIN_EPOCH_LENGTH, MarshalMultiEpochExt},
    poison_tape, rollback,
    scenario::{
        DropRule, MAX_ACTIONS, MAX_ADVANCE_MILLIS, MAX_LATENCY_MILLIS, PreGstAction, Role,
        ScenarioTemplate,
    },
};
use crate::{
    marshal::{
        AncestryStreamInput, MarshalActorStoreInput, fuzz_marshal_actor_store,
        fuzz_marshal_ancestry_stream,
    },
    scenarios::{
        MarshalScenarioPrefixInput, fuzz_marshal_scenario_prefix_deferred,
        fuzz_marshal_scenario_prefix_inline, input::MarshalScenarioPrefixExt,
    },
};
use commonware_consensus::simplex::ForwardPolicy;
use commonware_consensus_fuzz_core::{
    N4F1C3, SimplexCertificateMock, SimplexCertificateMockByzantineFirstLeader,
    fault_envelope::PLAN_SLOT_BYTES,
    gray_failure::{Direction, GrayFailureInput, GrayKind, StartTrigger},
    ingress,
    network::ByzantinePolicy,
    reach::{
        self, decode_input,
        labels::{fault, mode},
    },
    rollback::RollbackInput,
    seed_gen::{
        CONSTRUCTED_MAX_BYTES, MAX_SEED_BYTES, MIN_SEED_BYTES, SeedRng, SeedSummary, SeedTarget,
        axes::joined, framed_tape, pick, reach_axes, select, spread,
    },
    sizes,
    strategy::{HeaderMutation, StrategyChoice},
};
use std::{collections::BTreeSet, fmt::Debug, ops::RangeInclusive};

/// The byte lengths of an unframed target's candidates.
const GUIDED_LENGTHS: RangeInclusive<usize> = MIN_SEED_BYTES..=160;

/// The byte lengths of the candidates of an unframed target whose decoder
/// reads more bytes for more operations.
const LONG_LENGTHS: RangeInclusive<usize> = 96..=MAX_SEED_BYTES;

/// A seed index as a byte.
fn byte(value: usize) -> u8 {
    u8::try_from(value % 256).expect("below 256")
}

/// Container selectors: 2 to 12 containers.
const CONTAINERS: &[u8] = &[1, 4, 7, 10, 2, 5, 11];

/// Handoff bytes that step through every decision.
const HANDOFFS: &[u8] = &[0, 128, 255, 40, 100, 200, 85, 86, 170, 171, 20, 140, 230];

/// The lookahead selector of seed `i` for terms of `views` views: no
/// lookahead, one inside the term, one at it and one above it in turn. The
/// decoders take a selector with bit 3 set to `1 + (bits 0..=2)` views.
fn lookahead(i: usize, views: u8) -> u8 {
    match (i / 4) % 4 {
        0 => 0x00,
        1 => 0x08,
        2 => 0x08 | (views - 1),
        _ => 0x08 | views,
    }
}

/// The two-bit term selector of seed `i` (terms of 1 to 4 views) and its
/// views.
fn term(i: usize) -> (u8, u8) {
    let selector = byte(i % 4);
    (selector, selector + 1)
}

/// The disrupter extension of seed `i`: connected, static and forged-run
/// partitions, degraded links on connected runs, every term, lookahead,
/// handoff, forwarding policy, strategy scope, height offset and application.
fn disrupter(i: usize) -> MarshalDisrupterExt {
    let (term, views) = term(i);
    MarshalDisrupterExt {
        part_band: pick(&[0, 1, 2, 4, 5, 7, 3], i),
        degraded_draw: pick(&[7, 0, 7], i / 2),
        degraded_victim: byte(i % 4),
        static_seed: byte(i % 16),
        term,
        forwarding: pick(&[0, 1, 2, 3, 1], i),
        containers: pick(CONTAINERS, i),
        height_offset: pick(&[0, 1, 2], i / 2),
        application: byte(i / 3) % 2,
        lookahead: lookahead(i, views),
        header_mutation: pick(&[0, 12, 14], i / 2),
        strategy: pick(&[0, 1, 2, 5, 3, 7, 4, 9, 1, 0, 6], i),
        fault_bound: byte(i / 5) % 4,
        fault_rounds: byte(i / 3) % 4,
        handoff: pick(HANDOFFS, i),
    }
}

/// The Twins extension of seed `i`: both marshal modes, every round count,
/// trailing block count, fault table and scope, sustained and sampled cases
/// over the case selectors, with and without a floor start, every term,
/// lookahead, handoff, forwarding policy and strategy scope.
fn twins(i: usize) -> MarshalTwinsExt {
    let (term, views) = term(i);
    MarshalTwinsExt {
        marshal: byte(i % 2),
        rounds: byte(i / 2) % 6,
        sustained: byte(i / 3) % 2,
        trailing_blocks: byte(i / 4) % 3,
        fault_table: byte(i / 5) % 2,
        case_selector: byte(i * 11) % 64,
        forwarding: pick(&[0, 1, 2, 3, 1], i),
        strategy: pick(&[0, 1, 2, 3, 5, 7, 4], i),
        fault_bound: byte(i / 7) % 4,
        fault_rounds: byte(i / 2) % 4,
        floor_on: pick(&[3, 0, 1, 3, 2], i),
        floor_slot: byte(i % 4),
        floor_height: byte(i * 3) % 8,
        fault_scope: byte(i / 6) % 2,
        term,
        lookahead: lookahead(i, views),
        header_mutation: byte(i / 3) % 4,
        handoff: pick(HANDOFFS, i),
    }
}

/// The multi-epoch extension of seed `i`: every epoch length and boundary
/// count, every post-boundary block count, pruned and unpruned.
fn multi_epoch(i: usize) -> (MarshalMultiEpochExt, MarshalDisrupterExt) {
    let combinations = usize::from((MAX_EPOCH_LENGTH - MIN_EPOCH_LENGTH + 1) * MAX_BOUNDARIES);
    (
        MarshalMultiEpochExt {
            epochs: byte(i % combinations),
            post_boundary: byte(i / 3) % 8,
            prune: byte(i / 2) % 2,
        },
        disrupter(i),
    )
}

/// The scenario-prefix extension of seed `i`: every scenario (four seeds
/// each), every block and backfill fault, both consensus mutations, with and
/// without a Byzantine validator, every forwarding policy, connected and
/// static partitions and degraded links with every victim.
fn scenario_prefix(i: usize) -> MarshalScenarioPrefixExt {
    MarshalScenarioPrefixExt {
        scenario: byte(i % 6),
        honest: byte(i / 2) % 2,
        block_fault: byte(i / 6) % 3,
        backfill: byte(i + i / 6) % 3,
        silent: byte(i / 3) % 2,
        forwarding: pick(&[0, 1, 2, 3, 2], i),
        partition_static: pick(&[0, 1, 0], i / 2),
        static_seed: byte(i % 16),
        degraded_draw: pick(&[7, 0, 7, 3], i),
        containers: pick(CONTAINERS, i),
        degraded_victim: byte(i % 4),
        fault_bound: byte(i / 7) % 4,
        fault_rounds: byte(i / 5) % 4,
    }
}

/// A plan slot: zero for every sixth seed, else bytes that step through
/// every value.
fn slot(i: usize) -> [u8; PLAN_SLOT_BYTES] {
    if i % 6 == 0 {
        return [0; PLAN_SLOT_BYTES];
    }
    std::array::from_fn(|b| byte(i * 37 + b * 11))
}

/// `count` framed seeds of `name`: the extensions `extensions(i)`, the
/// canonical slot of `P` over [`slot`] when `P` is given, and the keyed tape.
fn framed<C: MarshalConfigTuple, P: MarshalPlanExt>(
    name: &str,
    count: usize,
    slotted: bool,
    extensions: impl Fn(usize) -> C,
) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut out = vec![0u8; C::LEN];
            extensions(i).encode_into(&mut out);
            if slotted {
                let mut canonical = [0u8; PLAN_SLOT_BYTES];
                P::decode_slot(&slot(i)).encode_slot(&mut canonical);
                out.extend_from_slice(&canonical);
            }
            let prefix = out.len();
            out.extend(framed_tape(name, prefix, i, count));
            out
        })
        .collect()
}

/// Seeds of a target without a plan slot.
fn plain<C: MarshalConfigTuple>(
    name: &str,
    count: usize,
    extensions: impl Fn(usize) -> C,
) -> Vec<Vec<u8>> {
    framed::<C, MarshalClogExt>(name, count, false, extensions)
}

/// Seeds of a target with the plan slot of `P`.
fn slotted<C: MarshalConfigTuple, P: MarshalPlanExt>(
    name: &str,
    count: usize,
    extensions: impl Fn(usize) -> C,
) -> Vec<Vec<u8>> {
    framed::<C, P>(name, count, true, extensions)
}

fn decoded<'a, T: arbitrary::Arbitrary<'a>>(data: &'a [u8]) -> Result<T, String> {
    decode_input::<T>(data).ok_or_else(|| "the decoder refuses the input".to_string())
}

/// The parameters of a framed seed: its extensions; and its raw bytes: its
/// tape.
fn frame_summary<C: MarshalConfigTuple + Debug>(data: &[u8]) -> SeedSummary {
    let frame = MarshalFramed::<C>::decode(data);
    SeedSummary::new(format!("{:?}", frame.extensions), frame.tape, [])
}

/// [`frame_summary`] for a seed with the plan slot of `P`, whose plan is
/// part of its parameters.
fn slotted_summary<C: MarshalConfigTuple + Debug, P: MarshalPlanExt + Debug>(
    data: &[u8],
) -> SeedSummary {
    let frame = MarshalSlottedFramed::<C, P>::decode(data);
    SeedSummary::new(
        format!("{:?} {:?}", frame.extensions, frame.plan),
        frame.tape,
        [],
    )
}

type DisrupterConfig = (MarshalDisrupterExt,);
type TwinsConfig = (MarshalTwinsExt,);
type MultiEpochConfig = (MarshalMultiEpochExt, MarshalDisrupterExt);
type ScenarioPrefixConfig = (MarshalScenarioPrefixExt,);

/// Records the modes and armed faults of a disrupter run of `input`, as the
/// reach audit decoders do.
fn record_disrupter(input: &MarshalDisrupterInput) {
    let _sizes = sizes::arm(&input.raw_bytes);
    modes::record_marshal_disrupter_modes(input);
    modes::record_armed_faults();
}

fn record_twins(input: &MarshalTwinsInput) {
    let _sizes = sizes::arm(&input.raw_bytes);
    modes::record_marshal_twins_modes(input);
    modes::record_armed_faults();
}

/// The decoded values of a disrupter input no label names.
fn disrupter_values(input: &MarshalDisrupterInput, forged: bool) -> [&'static str; 4] {
    [
        match input.application {
            ApplicationChoice::AlwaysAccept => "marshal_application_accept",
            ApplicationChoice::Faulty => "marshal_application_faulty",
        },
        if input.height_offset == HeightOffset::Zero {
            "marshal_height_offset_zero"
        } else {
            "marshal_height_offset_nonzero"
        },
        if forged {
            "marshal_forged_run"
        } else {
            "marshal_honest_run"
        },
        match input.strategy {
            StrategyChoice::HeaderScope { mutation, .. } => match mutation {
                HeaderMutation::PreviousParent => "marshal_header_mutation_previous_parent",
                HeaderMutation::LastFinalizedParent => {
                    "marshal_header_mutation_last_finalized_parent"
                }
                HeaderMutation::BeforeLastNotarizedParent => {
                    "marshal_header_mutation_before_last_notarized_parent"
                }
            },
            _ => "marshal_header_mutation_none",
        },
    ]
}

fn forged(data: &[u8]) -> bool {
    MarshalFramed::<DisrupterConfig>::decode(data)
        .extensions
        .0
        .forged_run()
}

fn inspect_disrupter(data: &[u8]) -> Result<SeedSummary, String> {
    let input: MarshalDisrupterInput = decoded(data)?;
    Ok(SeedSummary {
        axes: reach_axes(|| record_disrupter(&input)),
        ..frame_summary::<DisrupterConfig>(data)
    }
    .with(disrupter_values(&input, forged(data))))
}

fn inspect_ring_disrupter(data: &[u8]) -> Result<SeedSummary, String> {
    let input: RingDisrupterInput = decoded(data)?;
    Ok(SeedSummary {
        axes: reach_axes(|| record_disrupter(&input.base)),
        ..frame_summary::<DisrupterConfig>(data)
    }
    .with(disrupter_values(&input.base, forged(data))))
}

fn inspect_poison_tape(data: &[u8]) -> Result<SeedSummary, String> {
    let input: poison_tape::FuzzInput = decoded(data)?;
    Ok(SeedSummary {
        axes: reach_axes(|| record_disrupter(&input.base)),
        ..frame_summary::<DisrupterConfig>(data)
    }
    .with(disrupter_values(&input.base, forged(data))))
}

fn inspect_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedCloggedDisrupter = decoded(data)?;
    let axes = reach_axes(|| {
        framed
            .clone()
            .into_inner()
            .run(|input| record_disrupter(&input))
    });
    let input: MarshalDisrupterInput = MarshalDisrupterInput::decode(&frame_only(data));
    Ok(SeedSummary {
        axes,
        ..slotted_summary::<DisrupterConfig, MarshalClogExt>(data)
    }
    .with(disrupter_values(&input, forged(data))))
}

fn inspect_slow(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedSlowedDisrupter = decoded(data)?;
    let axes = reach_axes(|| framed.into_inner().run(|input| record_disrupter(&input)));
    let input = MarshalDisrupterInput::decode(&frame_only(data));
    Ok(SeedSummary {
        axes,
        ..slotted_summary::<DisrupterConfig, MarshalSlowExt>(data)
    }
    .with(disrupter_values(&input, forged(data))))
}

fn inspect_crash(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedCrashedDisrupter = decoded(data)?;
    let axes = reach_axes(|| framed.into_inner().run(|input| record_disrupter(&input)));
    let input = MarshalDisrupterInput::decode(&frame_only(data));
    Ok(SeedSummary {
        axes,
        ..slotted_summary::<DisrupterConfig, MarshalCrashExt>(data)
    }
    .with(disrupter_values(&input, forged(data))))
}

/// The labels of a compound seed for the stack `coding`, as the reach audit
/// decoder of the compound targets records them.
fn inspect_compound(data: &[u8], coding: bool) -> Result<SeedSummary, String> {
    let framed: FramedCompoundDisrupter = decoded(data)?;
    let axes = reach_axes(|| {
        let _ = compound::run(framed.into_inner(), coding, |input| {
            record_disrupter(&input);
        });
    });
    let input = MarshalDisrupterInput::decode(&frame_only(data));
    Ok(SeedSummary {
        axes,
        ..slotted_summary::<DisrupterConfig, MarshalCompoundExt>(data)
    }
    .with(disrupter_values(&input, forged(data))))
}

fn inspect_ring_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedRingCloggedDisrupter = decoded(data)?;
    let axes = reach_axes(|| {
        framed
            .into_inner()
            .run(|input| record_disrupter(&input.base));
    });
    let input = MarshalDisrupterInput::decode(&frame_only(data));
    Ok(SeedSummary {
        axes,
        ..slotted_summary::<DisrupterConfig, MarshalClogExt>(data)
    }
    .with(disrupter_values(&input, forged(data))))
}

fn inspect_ring_compound(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedRingCompoundDisrupter = decoded(data)?;
    let axes = reach_axes(|| {
        let _ = compound::run_with(
            framed.into_inner(),
            false,
            |input| &mut input.base,
            |input| record_disrupter(&input.base),
        );
    });
    let input = MarshalDisrupterInput::decode(&frame_only(data));
    Ok(SeedSummary {
        axes,
        ..slotted_summary::<DisrupterConfig, MarshalCompoundExt>(data)
    }
    .with(disrupter_values(&input, forged(data))))
}

/// The disrupter frame of a slotted disrupter seed: its extensions and tape
/// without the slot.
fn frame_only(data: &[u8]) -> Vec<u8> {
    let frame = MarshalSlottedFramed::<DisrupterConfig, MarshalClogExt>::decode(data);
    let mut out = vec![0u8; DisrupterConfig::LEN];
    frame.extensions.encode_into(&mut out);
    out.extend_from_slice(&frame.tape);
    out
}

fn inspect_multi_epoch(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedMultiEpoch = decoded(data)?;
    let envelope = framed.into_inner();
    let input = envelope.inner.clone();
    let axes = reach_axes(|| {
        let _ = compound::run_with(
            envelope,
            false,
            |input| &mut input.base,
            |input| record_disrupter(&input.base),
        );
    });
    let forged = MarshalSlottedFramed::<MultiEpochConfig, MarshalCompoundExt>::decode(data)
        .extensions
        .1
        .forged_run();
    Ok(SeedSummary {
        axes,
        ..slotted_summary::<MultiEpochConfig, MarshalCompoundExt>(data)
    }
    .with(disrupter_values(&input.base, forged))
    .with([if input.prune_completed_epochs {
        "multi_epoch_pruned"
    } else {
        "multi_epoch_unpruned"
    }])
    .with_axis(format!("multi_epoch_length_{}", input.epoch_length))
    .with_axis(format!("multi_epoch_boundaries_{}", input.boundaries)))
}

/// The decoded values of a Twins input no label names.
fn twins_values(input: &MarshalTwinsInput) -> SeedSummary {
    SeedSummary::default()
        .with([
            if input.sustained {
                "twins_sustained"
            } else {
                "twins_sampled"
            },
            if input.floor.is_some() {
                "twins_floor_start"
            } else {
                "twins_genesis_start"
            },
        ])
        .with_axis(format!("twins_marshal_{:?}", input.marshal))
        .with_axis(format!("twins_rounds_{}", input.rounds))
        .with_axis(format!("twins_trailing_{}", input.trailing_blocks))
}

/// `summary` with the axes of `values`.
fn with_values(summary: SeedSummary, values: SeedSummary) -> SeedSummary {
    let axes = values.axes.iter().map(String::as_str).collect::<Vec<_>>();
    summary.with(axes)
}

fn inspect_twins(data: &[u8]) -> Result<SeedSummary, String> {
    let input: MarshalTwinsInput = decoded(data)?;
    let summary = SeedSummary {
        axes: reach_axes(|| record_twins(&input)),
        ..frame_summary::<TwinsConfig>(data)
    };
    Ok(with_values(summary, twins_values(&input)))
}

fn inspect_ring_twins(data: &[u8]) -> Result<SeedSummary, String> {
    let input: RingTwinsInput = decoded(data)?;
    let summary = SeedSummary {
        axes: reach_axes(|| record_twins(&input.base)),
        ..frame_summary::<TwinsConfig>(data)
    };
    Ok(with_values(summary, twins_values(&input.base)))
}

/// The Twins frame of a slotted Twins seed: its extensions and tape without
/// the slot.
fn twins_frame_only(data: &[u8]) -> Vec<u8> {
    let frame = MarshalSlottedFramed::<TwinsConfig, MarshalClogExt>::decode(data);
    let mut out = vec![0u8; TwinsConfig::LEN];
    frame.extensions.encode_into(&mut out);
    out.extend_from_slice(&frame.tape);
    out
}

fn inspect_twins_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedCloggedTwins = decoded(data)?;
    let axes = reach_axes(|| framed.into_inner().run(|input| record_twins(&input)));
    let input = MarshalTwinsInput::decode(&twins_frame_only(data));
    let summary = SeedSummary {
        axes,
        ..slotted_summary::<TwinsConfig, MarshalClogExt>(data)
    };
    Ok(with_values(summary, twins_values(&input)))
}

fn inspect_ring_twins_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedRingCloggedTwins = decoded(data)?;
    let axes = reach_axes(|| framed.into_inner().run(|input| record_twins(&input.base)));
    let input = MarshalTwinsInput::decode(&twins_frame_only(data));
    let summary = SeedSummary {
        axes,
        ..slotted_summary::<TwinsConfig, MarshalClogExt>(data)
    };
    Ok(with_values(summary, twins_values(&input)))
}

fn inspect_scenario_prefix(data: &[u8]) -> Result<SeedSummary, String> {
    let input: MarshalScenarioPrefixInput = decoded(data)?;
    let axes = reach_axes(|| {
        reach::record_partition(&input.partition);
        reach::record_forwarding(input.forwarding);
        if input.degraded_network {
            reach::record(mode::DEGRADED_ACTIVE);
        }
    });
    Ok(SeedSummary {
        axes,
        ..frame_summary::<ScenarioPrefixConfig>(data)
    }
    .with([if input.config == N4F1C3 {
        "scenario_byzantine"
    } else {
        "scenario_all_honest"
    }])
    .with_axis(format!("scenario_kind_{:?}", input.scenario))
    .with_axis(format!(
        "scenario_block_fault_{:?}",
        input.fault_plan.block_fault
    ))
    .with_axis(format!("scenario_backfill_{:?}", input.fault_plan.backfill))
    .with_axis(format!(
        "scenario_consensus_{:?}",
        input.fault_plan.consensus
    )))
}

/// The pre-GST action `kind` of a split-scenario seed, with keyed values.
fn split_action(kind: usize, rng: &mut SeedRng) -> PreGstAction {
    let role = |rng: &mut SeedRng| {
        pick(
            &[Role::HolderA, Role::Byzantine, Role::HolderB, Role::Victim],
            rng.in_range(0..=3),
        )
    };
    let rule = |rng: &mut SeedRng| {
        pick(
            &[
                DropRule::HolderNotarizeSplit,
                DropRule::VictimNotarizationRebroadcast,
            ],
            rng.in_range(0..=1),
        )
    };
    let millis = |rng: &mut SeedRng, max: u16| {
        u16::try_from(rng.in_range(0..=usize::from(max / 2))).expect("below the maximum")
    };
    match kind % 5 {
        0 => PreGstAction::AdvanceTime(millis(rng, MAX_ADVANCE_MILLIS)),
        1 => PreGstAction::RemoveLink {
            from: role(rng),
            to: role(rng),
        },
        2 => PreGstAction::SetLink {
            from: role(rng),
            to: role(rng),
            latency_ms: millis(rng, MAX_LATENCY_MILLIS),
        },
        3 => PreGstAction::EnableDrop(rule(rng)),
        _ => PreGstAction::DisableDrop(rule(rng)),
    }
}

/// The prefix of a split-scenario seed: its header extension; the action
/// count and actions follow.
const SPLIT_PREFIX: usize = 3;

/// Split-scenario seeds: every template and forwarding policy, armed and
/// disarmed omission lanes, keyed actions of every kind, and a keyed tape
/// that brings the seeds of a batch from 64 to 192 bytes.
fn split_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut rng = SeedRng::new(&format!("{name}/actions"), i);
            let actions: Vec<PreGstAction> = (0..1 + i % MAX_ACTIONS)
                .map(|step| split_action(i + step, &mut rng))
                .collect();
            let mut input = NotarizationBlockSplitScenarioInput {
                raw_bytes: vec![0; 8],
                template: pick(
                    &[
                        ScenarioTemplate::SplitNotarization,
                        ScenarioTemplate::Connected,
                        ScenarioTemplate::Partitioned,
                    ],
                    i,
                ),
                actions,
                byzantine_policy: ByzantinePolicy {
                    omit_future_notarize_votes: i % 2 == 0,
                    ignore_inbound_notarize_votes: (i / 2) % 2 == 0,
                    omit_certificate_announcements: (i / 4) % 2 == 1,
                    omit_notarized_responses: (i / 3) % 2 == 1,
                },
                forwarding: pick(
                    &[
                        ForwardPolicy::SilentVoters,
                        ForwardPolicy::SilentLeader,
                        ForwardPolicy::Disabled,
                    ],
                    i / 3,
                ),
            };
            let header = input.encode().len() - input.raw_bytes.len();
            let total = spread(i, count, MIN_SEED_BYTES..=CONSTRUCTED_MAX_BYTES).max(header + 8);
            input.raw_bytes = SeedRng::new(name, i).bytes(total - header);
            input.encode()
        })
        .collect()
}

fn inspect_split(data: &[u8]) -> Result<SeedSummary, String> {
    let input: NotarizationBlockSplitScenarioInput = decoded(data)?;
    let policy = input.byzantine_policy;
    let lanes = [
        policy.omit_future_notarize_votes,
        policy.ignore_inbound_notarize_votes,
        policy.omit_certificate_announcements,
        policy.omit_notarized_responses,
    ];
    let mut summary = SeedSummary::new(
        format!(
            "{:?}",
            NotarizationBlockSplitScenarioInput {
                raw_bytes: Vec::new(),
                ..input.clone()
            }
        ),
        input.raw_bytes.clone(),
        [],
    )
    .with_axis(format!("split_template_{:?}", input.template))
    .with_axis(format!("split_forwarding_{:?}", input.forwarding));
    if lanes.iter().any(|armed| *armed) {
        summary = summary.with(["split_lane_armed"]);
    }
    if lanes.iter().any(|armed| !*armed) {
        summary = summary.with(["split_lane_disarmed"]);
    }
    for action in &input.actions {
        summary = summary.with([match action {
            PreGstAction::AdvanceTime(_) => "split_action_advance_time",
            PreGstAction::RemoveLink { .. } => "split_action_remove_link",
            PreGstAction::SetLink { .. } => "split_action_set_link",
            PreGstAction::EnableDrop(_) => "split_action_enable_drop",
            PreGstAction::DisableDrop(_) => "split_action_disable_drop",
        }]);
    }
    Ok(summary)
}

/// A decoded disrupter input without its raw bytes, as text.
fn params_of(input: &MarshalDisrupterInput) -> String {
    format!(
        "{:?}",
        MarshalDisrupterInput {
            raw_bytes: Vec::new(),
            ..input.clone()
        }
    )
}

fn forwarding_axes(forwarding: ForwardPolicy) -> BTreeSet<String> {
    reach_axes(|| reach::record_forwarding(forwarding))
}

fn gray_summary(data: &[u8]) -> Option<SeedSummary> {
    let (run, plan, knobs) = gray::decode(&GrayFailureInput::new(data.to_vec()));
    let kind = match plan.kind {
        GrayKind::Hold => "gray_kind_hold",
        GrayKind::Slow { .. } => "gray_kind_slow",
        GrayKind::Lossy { .. } => "gray_kind_lossy",
    };
    let direction = match plan.direction {
        Direction::Inbound => "gray_direction_inbound",
        Direction::Outbound => "gray_direction_outbound",
        Direction::Both => "gray_direction_both",
    };
    let start = match plan.start {
        StartTrigger::Genesis => "gray_start_genesis",
        StartTrigger::AfterProgress(_) => "gray_start_after_progress",
    };
    let pending = gray::PENDING_ACKS
        .iter()
        .position(|acks| *acks == knobs.max_pending_acks)?;
    Some(
        SeedSummary {
            params: format!("{plan:?} {knobs:?} {}", params_of(&run)),
            raw_bytes: data.to_vec(),
            axes: forwarding_axes(run.forwarding),
        }
        .with([
            kind,
            direction,
            start,
            if knobs.ack_delay.is_zero() {
                "gray_ack_delay_zero"
            } else {
                "gray_ack_delay_nonzero"
            },
        ])
        .with_axis(format!("gray_pending_acks_{pending}")),
    )
}

fn rollback_summary(data: &[u8]) -> Option<SeedSummary> {
    let (run, plan) = rollback::decode(&RollbackInput::new(data.to_vec()));
    Some(
        SeedSummary {
            params: format!("{plan:?} {}", params_of(&run)),
            raw_bytes: data.to_vec(),
            axes: forwarding_axes(run.forwarding),
        }
        .with([
            if plan.crash {
                "rollback_crash"
            } else {
                "rollback_no_crash"
            },
            if plan.isolate_peer {
                "rollback_isolate"
            } else {
                "rollback_no_isolate"
            },
            if plan.cut {
                "rollback_cut"
            } else {
                "rollback_hold"
            },
        ]),
    )
}

/// The most operations a store seed draws past the forced ones.
const STORE_EXTRA_OPS: RangeInclusive<usize> = 1..=35;

/// The name of an enum value's variant: its debug text up to the first
/// character that is not part of an identifier.
fn variant(value: &impl Debug) -> String {
    format!("{value:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

fn store_summary(data: &[u8]) -> Option<SeedSummary> {
    let forced = decode_input::<MarshalActorStoreInput>(&[])?.ops.len();
    let input: MarshalActorStoreInput = decoded(data).ok()?;
    let extra = &input.ops[forced..];
    if !STORE_EXTRA_OPS.contains(&extra.len()) {
        return None;
    }
    let mut summary = SeedSummary::new(
        format!("{:?} {}", extra, input.unbuffered),
        data.to_vec(),
        [if input.unbuffered {
            "store_unbuffered"
        } else {
            "store_buffered"
        }],
    );
    for op in extra {
        summary = summary.with_axis(format!("store_op_{}", variant(op)));
    }
    Some(summary)
}

fn ancestry_summary(data: &[u8]) -> Option<SeedSummary> {
    let input: AncestryStreamInput = decoded(data).ok()?;
    let mut summary = SeedSummary::new(
        format!(
            "{} {} {:?} {:?} {:?}",
            input.top, input.initial, input.plan, input.ops, input.bound
        ),
        data.to_vec(),
        [if input.bound.is_some() {
            "ancestry_bounded"
        } else {
            "ancestry_unbounded"
        }],
    )
    .with_axis(format!("ancestry_top_{}", input.top));
    for answer in &input.plan {
        summary = summary.with_axis(format!("ancestry_answer_{answer:?}"));
    }
    for op in &input.ops {
        summary = summary.with_axis(format!("ancestry_op_{}", variant(op)));
    }
    Some(summary)
}

/// `summary` as the result of an inspection.
fn found(summary: Option<SeedSummary>) -> Result<SeedSummary, String> {
    summary.ok_or_else(|| "outside the generator's bounds".to_string())
}

/// The labels of the disrupter extensions and the values no label names.
const DISRUPTER_LIST: [&str; 29] = [
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_1,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_ZERO,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_BOUNDARY,
    mode::LOOKAHEAD_ABOVE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::STRATEGY_SMALL,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_FUTURE,
    mode::STRATEGY_ANY,
    mode::PARTITION_CONNECTED,
    mode::PARTITION_STATIC,
    mode::DEGRADED_ACTIVE,
    "marshal_application_accept",
    "marshal_application_faulty",
    "marshal_height_offset_zero",
    "marshal_height_offset_nonzero",
    "marshal_forged_run",
    "marshal_honest_run",
    "marshal_header_mutation_previous_parent",
    "marshal_header_mutation_last_finalized_parent",
    "marshal_header_mutation_before_last_notarized_parent",
    "marshal_header_mutation_none",
];

const DISRUPTER_AXES: &[&str] = &DISRUPTER_LIST;

const CLOG_AXES: &[&str] = &joined::<29, 1, 30>(DISRUPTER_LIST, [fault::CLOG_ACTIVE]);

const SLOW_AXES: &[&str] = &joined::<29, 1, 30>(DISRUPTER_LIST, [fault::SLOW_ACTIVE]);

const CRASH_AXES: &[&str] = &joined::<29, 1, 30>(DISRUPTER_LIST, [fault::CRASH_ACTIVE]);

/// The fault labels of the compound decode labels of the reach audit.
const COMPOUND_FAULTS: [&str; 6] = [
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
    fault::CRASH_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::HETERO_ACTIVE,
    fault::VERIFY_DELAY_ACTIVE,
];

const COMPOUND_AXES: &[&str] = &joined::<29, 6, 35>(DISRUPTER_LIST, COMPOUND_FAULTS);

const MULTI_EPOCH_AXES: &[&str] = &joined::<35, 8, 43>(
    joined::<29, 6, 35>(DISRUPTER_LIST, COMPOUND_FAULTS),
    [
        "multi_epoch_pruned",
        "multi_epoch_unpruned",
        "multi_epoch_length_2",
        "multi_epoch_length_3",
        "multi_epoch_length_4",
        "multi_epoch_boundaries_1",
        "multi_epoch_boundaries_2",
        "multi_epoch_boundaries_3",
    ],
);

const TWINS_AXES: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_1,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_ZERO,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_BOUNDARY,
    mode::LOOKAHEAD_ABOVE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::STRATEGY_SMALL,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_FUTURE,
    mode::STRATEGY_ANY,
    "twins_sustained",
    "twins_sampled",
    "twins_floor_start",
    "twins_genesis_start",
    "twins_marshal_StandardDeferred",
    "twins_marshal_StandardInline",
    "twins_rounds_1",
    "twins_rounds_2",
    "twins_rounds_3",
    "twins_rounds_4",
    "twins_rounds_5",
    "twins_rounds_6",
    "twins_trailing_1",
    "twins_trailing_2",
    "twins_trailing_3",
];

const TWINS_CLOG_AXES: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_1,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_SMALL,
    mode::STRATEGY_HEADER,
    "twins_sustained",
    "twins_sampled",
    "twins_floor_start",
    "twins_genesis_start",
    fault::CLOG_ACTIVE,
];

const SPLIT_AXES: &[&str] = &[
    "split_template_SplitNotarization",
    "split_template_Connected",
    "split_template_Partitioned",
    "split_forwarding_SilentVoters",
    "split_forwarding_SilentLeader",
    "split_forwarding_Disabled",
    "split_lane_armed",
    "split_lane_disarmed",
    "split_action_advance_time",
    "split_action_remove_link",
    "split_action_set_link",
    "split_action_enable_drop",
    "split_action_disable_drop",
];

const SCENARIO_PREFIX_AXES: &[&str] = &[
    "scenario_kind_StandardCertifyMissingCandidateFetchesByRound",
    "scenario_kind_StandardCertifyFirstBlockFetchesGenesisParent",
    "scenario_kind_StandardVerifyHeightLieParentFetchIsRoundBound",
    "scenario_kind_StandardCertifyBumpsNotarizedFetchForPendingVerify",
    "scenario_kind_StandardVerifyMissingCandidateWaitsWithoutFetching",
    "scenario_kind_StandardGetBlockByHeightAndLatest",
    "scenario_block_fault_Omit",
    "scenario_block_fault_Partition",
    "scenario_block_fault_Equivocate",
    "scenario_backfill_Withhold",
    "scenario_backfill_ServeError",
    "scenario_backfill_Poison",
    "scenario_consensus_Corrupt",
    "scenario_consensus_Silent",
    "scenario_byzantine",
    "scenario_all_honest",
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::PARTITION_CONNECTED,
    mode::PARTITION_STATIC,
    mode::DEGRADED_ACTIVE,
];

const GRAY_AXES: &[&str] = &[
    "gray_kind_hold",
    "gray_kind_slow",
    "gray_kind_lossy",
    "gray_direction_inbound",
    "gray_direction_outbound",
    "gray_direction_both",
    "gray_start_genesis",
    "gray_start_after_progress",
    "gray_pending_acks_0",
    "gray_pending_acks_1",
    "gray_pending_acks_2",
    "gray_pending_acks_3",
    "gray_ack_delay_zero",
    "gray_ack_delay_nonzero",
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
];

const ROLLBACK_AXES: &[&str] = &[
    "rollback_crash",
    "rollback_no_crash",
    "rollback_isolate",
    "rollback_no_isolate",
    "rollback_cut",
    "rollback_hold",
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
];

const STORE_AXES: &[&str] = &[
    "store_unbuffered",
    "store_buffered",
    "store_op_SeedBlock",
    "store_op_ReportFinalization",
    "store_op_GetBlock",
    "store_op_GetInfo",
    "store_op_GetFinalization",
    "store_op_Prune",
    "store_op_SetFloor",
    "store_op_HintFinalized",
    "store_op_MessageBurst",
    "store_op_Forward",
    "store_op_Subscribe",
    "store_op_DeliverBlock",
    "store_op_Restart",
    "store_op_ObserveApplication",
    "store_op_DirectPutBlock",
    "store_op_DirectSyncBlocks",
    "store_op_DirectGetBlock",
    "store_op_DirectPruneBlocks",
    "store_op_DirectMissingBlocks",
    "store_op_DirectLastBlock",
    "store_op_DirectPutCertificate",
    "store_op_DirectSyncCertificates",
    "store_op_DirectGetCertificate",
    "store_op_DirectPruneCertificates",
    "store_op_DirectCertificateRanges",
    "store_op_DirectLastCertificate",
    "store_op_Ancestry",
    "store_op_GetVerified",
    "store_op_HoldAcks",
];

const ANCESTRY_AXES: &[&str] = &[
    "ancestry_bounded",
    "ancestry_unbounded",
    "ancestry_top_1",
    "ancestry_top_2",
    "ancestry_top_3",
    "ancestry_top_4",
    "ancestry_top_5",
    "ancestry_top_6",
    "ancestry_top_7",
    "ancestry_answer_Now",
    "ancestry_answer_Later",
    "ancestry_answer_Never",
    "ancestry_answer_End",
    "ancestry_answer_WrongHeight",
    "ancestry_answer_WrongDigest",
    "ancestry_op_Next",
    "ancestry_op_Peek",
    "ancestry_op_Release",
    "ancestry_op_Clone",
    "ancestry_op_NextClone",
    "ancestry_op_Prefix",
];

const DISRUPTER_PREFIX: usize = DisrupterConfig::LEN;
const SLOTTED_DISRUPTER_PREFIX: usize = DisrupterConfig::LEN + PLAN_SLOT_BYTES;
const TWINS_PREFIX: usize = TwinsConfig::LEN;
const SLOTTED_TWINS_PREFIX: usize = TwinsConfig::LEN + PLAN_SLOT_BYTES;

/// A constructed target of `prefix_len` prefix bytes.
const fn constructed(
    name: &'static str,
    family: &'static str,
    prefix_len: usize,
    required_axes: &'static [&'static str],
    generate: fn(usize) -> Vec<Vec<u8>>,
    inspect: fn(&[u8]) -> Result<SeedSummary, String>,
    execute: fn(&[u8]),
) -> SeedTarget {
    SeedTarget {
        name,
        family,
        prefix_len: Some(prefix_len),
        min_bytes: MIN_SEED_BYTES,
        max_bytes: CONSTRUCTED_MAX_BYTES,
        required_axes,
        generate,
        inspect,
        execute,
    }
}

/// A target whose seeds [`select`] chooses.
const fn guided(
    name: &'static str,
    family: &'static str,
    required_axes: &'static [&'static str],
    generate: fn(usize) -> Vec<Vec<u8>>,
    inspect: fn(&[u8]) -> Result<SeedSummary, String>,
    execute: fn(&[u8]),
) -> SeedTarget {
    SeedTarget {
        name,
        family,
        prefix_len: None,
        min_bytes: MIN_SEED_BYTES,
        max_bytes: MAX_SEED_BYTES,
        required_axes,
        generate,
        inspect,
        execute,
    }
}

/// Runs `data` as a target of input `T` does: nothing when it does not
/// decode.
fn run<'a, T: arbitrary::Arbitrary<'a>>(data: &'a [u8], entry: impl FnOnce(T)) {
    if let Ok(input) = decoded::<T>(data) {
        entry(input);
    }
}

fn disrupter_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    plain(name, count, |i| (disrupter(i),))
}

fn twins_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    plain(name, count, |i| (twins(i),))
}

/// Every marshal fuzz target.
pub const TARGETS: [SeedTarget; 42] = [
    guided(
        "exp_marshal_actor_standard_store_cert_mock",
        "Store",
        STORE_AXES,
        |count| {
            select(
                "exp_marshal_actor_standard_store_cert_mock",
                count,
                LONG_LENGTHS,
                STORE_AXES,
                store_summary,
            )
        },
        |data| found(store_summary(data)),
        |data| run(data, fuzz_marshal_actor_store),
    ),
    guided(
        "exp_marshal_ancestry_stream",
        "AncestryStream",
        ANCESTRY_AXES,
        |count| {
            select(
                "exp_marshal_ancestry_stream",
                count,
                GUIDED_LENGTHS,
                ANCESTRY_AXES,
                ancestry_summary,
            )
        },
        |data| found(ancestry_summary(data)),
        |data| run(data, fuzz_marshal_ancestry_stream),
    ),
    constructed(
        "exp_marshal_e2e_coding_app_cert_mock_twins_ring_clog",
        "RingCloggedTwins",
        SLOTTED_TWINS_PREFIX,
        TWINS_CLOG_AXES,
        |count| {
            slotted::<_, MarshalClogExt>(
                "exp_marshal_e2e_coding_app_cert_mock_twins_ring_clog",
                count,
                |i| (twins(i),),
            )
        },
        inspect_ring_twins_clog,
        |data| {
            run(data, |input: FramedRingCloggedTwins| {
                fuzz_marshal_coding_twins_ring_clog::<SimplexCertificateMock>(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_app_cert_mock_twins_ring",
        "RingTwins",
        TWINS_PREFIX,
        TWINS_AXES,
        |count| twins_seeds("exp_marshal_e2e_coding_app_cert_mock_twins_ring", count),
        inspect_ring_twins,
        |data| {
            run(
                data,
                fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_app_cert_mock_twins",
        "Twins",
        TWINS_PREFIX,
        TWINS_AXES,
        |count| twins_seeds("exp_marshal_e2e_coding_app_cert_mock_twins", count),
        inspect_twins,
        |data| run(data, fuzz_marshal_coding_twins::<SimplexCertificateMock>),
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_compound",
        "Compound",
        SLOTTED_DISRUPTER_PREFIX,
        COMPOUND_AXES,
        |count| {
            slotted::<_, MarshalCompoundExt>(
                "exp_marshal_e2e_coding_cert_mock_compound",
                count,
                |i| (disrupter(i),),
            )
        },
        |data| inspect_compound(data, true),
        |data| {
            run(data, |input: FramedCompoundDisrupter| {
                let _ = fuzz_marshal_coding_compound::<SimplexCertificateMock>(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_disrupter_clog",
        "CloggedDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        CLOG_AXES,
        |count| {
            slotted::<_, MarshalClogExt>(
                "exp_marshal_e2e_coding_cert_mock_disrupter_clog",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_clog,
        |data| {
            run(data, |input: FramedCloggedDisrupter| {
                input
                    .into_inner()
                    .run(fuzz_marshal_coding_disrupter::<SimplexCertificateMock>);
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_disrupter_crash",
        "CrashedDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        CRASH_AXES,
        |count| {
            slotted::<_, MarshalCrashExt>(
                "exp_marshal_e2e_coding_cert_mock_disrupter_crash",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_crash,
        |data| {
            run(data, |input: FramedCrashedDisrupter| {
                input
                    .into_inner()
                    .run(fuzz_marshal_coding_disrupter::<SimplexCertificateMock>);
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_disrupter",
        "Disrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| disrupter_seeds("exp_marshal_e2e_coding_cert_mock_disrupter", count),
        inspect_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_coding_disrupter::<SimplexCertificateMock>,
            )
        },
    ),
    guided(
        "exp_marshal_e2e_coding_cert_mock_gray_failure",
        "GrayFailure",
        GRAY_AXES,
        |count| {
            select(
                "exp_marshal_e2e_coding_cert_mock_gray_failure",
                count,
                GUIDED_LENGTHS,
                GRAY_AXES,
                gray_summary,
            )
        },
        |data| found(gray_summary(data)),
        |data| {
            run(
                data,
                fuzz_marshal_coding_gray_failure::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_poison_tape",
        "PoisonTape",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| disrupter_seeds("exp_marshal_e2e_coding_cert_mock_poison_tape", count),
        inspect_poison_tape,
        |data| run(data, poison_tape::coding::fuzz),
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_poison",
        "Disrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| disrupter_seeds("exp_marshal_e2e_coding_cert_mock_poison", count),
        inspect_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_coding_block_poison::<SimplexCertificateMock>,
            )
        },
    ),
    guided(
        "exp_marshal_e2e_coding_cert_mock_rollback",
        "Rollback",
        ROLLBACK_AXES,
        |count| {
            select(
                "exp_marshal_e2e_coding_cert_mock_rollback",
                count,
                GUIDED_LENGTHS,
                ROLLBACK_AXES,
                rollback_summary,
            )
        },
        |data| found(rollback_summary(data)),
        |data| run(data, fuzz_marshal_coding_rollback::<SimplexCertificateMock>),
    ),
    constructed(
        "exp_marshal_e2e_standard_app_cert_mock_twins_clog",
        "CloggedTwins",
        SLOTTED_TWINS_PREFIX,
        TWINS_CLOG_AXES,
        |count| {
            slotted::<_, MarshalClogExt>(
                "exp_marshal_e2e_standard_app_cert_mock_twins_clog",
                count,
                |i| (twins(i),),
            )
        },
        inspect_twins_clog,
        |data| {
            run(data, |input: FramedCloggedTwins| {
                ingress::checked(|| input.into_inner().run(fuzz_marshal_standard_twins));
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_app_cert_mock_twins_ring_clog",
        "RingCloggedTwins",
        SLOTTED_TWINS_PREFIX,
        TWINS_CLOG_AXES,
        |count| {
            slotted::<_, MarshalClogExt>(
                "exp_marshal_e2e_standard_app_cert_mock_twins_ring_clog",
                count,
                |i| (twins(i),),
            )
        },
        inspect_ring_twins_clog,
        |data| {
            run(data, |input: FramedRingCloggedTwins| {
                fuzz_marshal_standard_twins_ring_clog(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_app_cert_mock_twins_ring",
        "RingTwins",
        TWINS_PREFIX,
        TWINS_AXES,
        |count| twins_seeds("exp_marshal_e2e_standard_app_cert_mock_twins_ring", count),
        inspect_ring_twins,
        |data| run(data, fuzz_marshal_standard_twins_ring),
    ),
    constructed(
        "exp_marshal_e2e_standard_app_cert_mock_twins",
        "Twins",
        TWINS_PREFIX,
        TWINS_AXES,
        |count| twins_seeds("exp_marshal_e2e_standard_app_cert_mock_twins", count),
        inspect_twins,
        |data| run(data, fuzz_marshal_standard_twins),
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog",
        "RingCloggedDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        CLOG_AXES,
        |count| {
            slotted::<_, MarshalClogExt>(
                "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_ring_clog,
        |data| {
            run(data, |input: FramedRingCloggedDisrupter| {
                fuzz_marshal_standard_block_dissemination_ring_clog::<
                    SimplexCertificateMockByzantineFirstLeader,
                >(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring",
        "RingDisrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| {
            disrupter_seeds(
                "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring",
                count,
            )
        },
        inspect_ring_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_standard_block_dissemination_ring::<
                    SimplexCertificateMockByzantineFirstLeader,
                >,
            );
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination",
        "Disrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| {
            disrupter_seeds(
                "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination",
                count,
            )
        },
        inspect_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_standard_block_dissemination::<
                    SimplexCertificateMockByzantineFirstLeader,
                >,
            );
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_compound",
        "Compound",
        SLOTTED_DISRUPTER_PREFIX,
        COMPOUND_AXES,
        |count| {
            slotted::<_, MarshalCompoundExt>(
                "exp_marshal_e2e_standard_deferred_cert_mock_compound",
                count,
                |i| (disrupter(i),),
            )
        },
        |data| inspect_compound(data, false),
        |data| {
            run(data, |input: FramedCompoundDisrupter| {
                let _ =
                    fuzz_marshal_standard_compound::<SimplexCertificateMock>(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_clog",
        "CloggedDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        CLOG_AXES,
        |count| {
            slotted::<_, MarshalClogExt>(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_clog",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_clog,
        |data| {
            run(data, |input: FramedCloggedDisrupter| {
                ingress::checked(|| {
                    input
                        .into_inner()
                        .run(fuzz_marshal_standard_disrupter::<SimplexCertificateMock>);
                });
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_crash",
        "CrashedDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        CRASH_AXES,
        |count| {
            slotted::<_, MarshalCrashExt>(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_crash",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_crash,
        |data| {
            run(data, |input: FramedCrashedDisrupter| {
                input
                    .into_inner()
                    .run(fuzz_marshal_standard_disrupter::<SimplexCertificateMock>);
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound",
        "RingCompoundDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        COMPOUND_AXES,
        |count| {
            slotted::<_, MarshalCompoundExt>(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_ring_compound,
        |data| {
            run(data, |input: FramedRingCompoundDisrupter| {
                let _ = fuzz_marshal_standard_disrupter_ring_compound::<SimplexCertificateMock>(
                    input.into_inner(),
                );
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring",
        "RingDisrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| {
            disrupter_seeds(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring",
                count,
            )
        },
        inspect_ring_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_slow",
        "SlowedDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        SLOW_AXES,
        |count| {
            slotted::<_, MarshalSlowExt>(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_slow",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_slow,
        |data| {
            run(data, |input: FramedSlowedDisrupter| {
                input
                    .into_inner()
                    .run(fuzz_marshal_standard_disrupter::<SimplexCertificateMock>);
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
        "Disrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| {
            disrupter_seeds(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
                count,
            )
        },
        inspect_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_standard_disrupter::<SimplexCertificateMock>,
            )
        },
    ),
    guided(
        "exp_marshal_e2e_standard_deferred_cert_mock_gray_failure",
        "GrayFailure",
        GRAY_AXES,
        |count| {
            select(
                "exp_marshal_e2e_standard_deferred_cert_mock_gray_failure",
                count,
                GUIDED_LENGTHS,
                GRAY_AXES,
                gray_summary,
            )
        },
        |data| found(gray_summary(data)),
        |data| {
            run(
                data,
                fuzz_marshal_standard_gray_failure::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
        "MultiEpoch",
        MultiEpochConfig::LEN + PLAN_SLOT_BYTES,
        MULTI_EPOCH_AXES,
        |count| {
            slotted::<_, MarshalCompoundExt>(
                "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
                count,
                multi_epoch,
            )
        },
        inspect_multi_epoch,
        |data| {
            run(data, |input: FramedMultiEpoch| {
                let _ =
                    fuzz_marshal_standard_multi_epoch::<SimplexCertificateMock>(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_poison_tape",
        "PoisonTape",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| {
            disrupter_seeds(
                "exp_marshal_e2e_standard_deferred_cert_mock_poison_tape",
                count,
            )
        },
        inspect_poison_tape,
        |data| run(data, poison_tape::standard::fuzz),
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_poison",
        "Disrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| disrupter_seeds("exp_marshal_e2e_standard_deferred_cert_mock_poison", count),
        inspect_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_standard_certificate_poison::<SimplexCertificateMock>,
            );
        },
    ),
    guided(
        "exp_marshal_e2e_standard_deferred_cert_mock_rollback",
        "Rollback",
        ROLLBACK_AXES,
        |count| {
            select(
                "exp_marshal_e2e_standard_deferred_cert_mock_rollback",
                count,
                GUIDED_LENGTHS,
                ROLLBACK_AXES,
                rollback_summary,
            )
        },
        |data| found(rollback_summary(data)),
        |data| {
            run(
                data,
                fuzz_marshal_standard_rollback::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_scenarios",
        "SplitScenario",
        SPLIT_PREFIX,
        SPLIT_AXES,
        |count| {
            split_seeds(
                "exp_marshal_e2e_standard_deferred_cert_mock_scenarios",
                count,
            )
        },
        inspect_split,
        |data| {
            run(
                data,
                fuzz_marshal_standard_scenarios::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_twins_split_header",
        "Twins",
        TWINS_PREFIX,
        TWINS_AXES,
        |count| {
            twins_seeds(
                "exp_marshal_e2e_standard_deferred_cert_mock_twins_split_header",
                count,
            )
        },
        inspect_twins,
        |data| {
            run(
                data,
                fuzz_marshal_standard_deferred_cert_mock_twins_split_header,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
        "CrashedDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        CRASH_AXES,
        |count| {
            slotted::<_, MarshalCrashExt>(
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_crash,
        |data| {
            run(data, |input: FramedCrashedDisrupter| {
                input
                    .into_inner()
                    .run(fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>);
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound",
        "RingCompoundDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        COMPOUND_AXES,
        |count| {
            slotted::<_, MarshalCompoundExt>(
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_ring_compound,
        |data| {
            run(data, |input: FramedRingCompoundDisrupter| {
                let _ = fuzz_marshal_standard_inline_disrupter_ring_compound::<
                    SimplexCertificateMock,
                >(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring",
        "RingDisrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| {
            disrupter_seeds(
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring",
                count,
            )
        },
        inspect_ring_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_standard_inline_disrupter_ring::<SimplexCertificateMock>,
            );
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_inline_cert_mock_disrupter_slow",
        "SlowedDisrupter",
        SLOTTED_DISRUPTER_PREFIX,
        SLOW_AXES,
        |count| {
            slotted::<_, MarshalSlowExt>(
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter_slow",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_slow,
        |data| {
            run(data, |input: FramedSlowedDisrupter| {
                input
                    .into_inner()
                    .run(fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>);
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_inline_cert_mock_disrupter",
        "Disrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| disrupter_seeds("exp_marshal_e2e_standard_inline_cert_mock_disrupter", count),
        inspect_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_inline_cert_mock_twins_split_header",
        "Twins",
        TWINS_PREFIX,
        TWINS_AXES,
        |count| {
            twins_seeds(
                "exp_marshal_e2e_standard_inline_cert_mock_twins_split_header",
                count,
            )
        },
        inspect_twins,
        |data| {
            run(
                data,
                fuzz_marshal_standard_inline_cert_mock_twins_split_header,
            )
        },
    ),
    constructed(
        "exp_marshal_scenario_standard_deferred_cert_mock",
        "ScenarioPrefix",
        ScenarioPrefixConfig::LEN,
        SCENARIO_PREFIX_AXES,
        |count| {
            plain(
                "exp_marshal_scenario_standard_deferred_cert_mock",
                count,
                |i| (scenario_prefix(i),),
            )
        },
        inspect_scenario_prefix,
        |data| {
            run(
                data,
                fuzz_marshal_scenario_prefix_deferred::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_scenario_standard_inline_cert_mock",
        "ScenarioPrefix",
        ScenarioPrefixConfig::LEN,
        SCENARIO_PREFIX_AXES,
        |count| {
            plain(
                "exp_marshal_scenario_standard_inline_cert_mock",
                count,
                |i| (scenario_prefix(i),),
            )
        },
        inspect_scenario_prefix,
        |data| {
            run(
                data,
                fuzz_marshal_scenario_prefix_inline::<SimplexCertificateMock>,
            )
        },
    ),
];

#[cfg(test)]
mod tests {
    use super::{super::reach_audit, *};
    use commonware_consensus_fuzz_core::{
        reach::audit,
        seed_gen::{DEFAULT_COUNT, Verify, check_batch, fuzz_target_names},
    };
    use std::path::PathBuf;

    fn target(name: &str) -> &'static SeedTarget {
        TARGETS
            .iter()
            .find(|target| target.name == name)
            .expect("a registered target")
    }

    #[test]
    fn seed_gen_registers_every_fuzz_target_once() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz_targets");
        let names: BTreeSet<String> = TARGETS.iter().map(|t| t.name.to_string()).collect();
        assert_eq!(names.len(), TARGETS.len(), "a target is registered twice");
        assert_eq!(names, fuzz_target_names(&dir).unwrap());
    }

    #[test]
    fn seed_gen_is_repeatable() {
        for target in &TARGETS {
            assert_eq!(
                (target.generate)(DEFAULT_COUNT),
                (target.generate)(DEFAULT_COUNT),
                "{}",
                target.name
            );
        }
    }

    /// Every batch decodes to distinct parameters and raw bytes, lies in the
    /// size bounds and reaches every required axis.
    #[test]
    fn seed_gen_batches_pass_the_decode_checks() {
        for target in &TARGETS {
            let seeds = (target.generate)(DEFAULT_COUNT);
            assert_eq!(seeds.len(), DEFAULT_COUNT, "{}", target.name);
            let report = check_batch(target, &seeds, Verify::Decode);
            assert!(report.passed(), "{}: {:?}", target.name, report.failures);
            assert_eq!(report.unique_params, DEFAULT_COUNT, "{}", target.name);
            assert_eq!(report.unique_raw_bytes, DEFAULT_COUNT, "{}", target.name);
            assert!(report.missing_axes.is_empty(), "{}", target.name);
            for seed in &seeds {
                assert!(
                    (MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed.len()),
                    "{}",
                    target.name
                );
                assert!(seed.len() >= target.shortest(), "{}", target.name);
            }
        }
    }

    /// The batch of every profiled target passes its reach audit decode gate,
    /// without a short input.
    #[test]
    fn seed_gen_batches_pass_the_reach_audit_decode_gates() {
        for profiled in &reach_audit::TARGETS {
            let name = profiled.profile.target;
            let seeds = (target(name).generate)(DEFAULT_COUNT);
            assert_eq!(
                target(name).prefix_len,
                profiled.profile.prefix_len,
                "{name}"
            );
            let report = audit::audit_inputs(
                profiled,
                audit::Mode::Decode,
                seeds.iter().map(Vec::as_slice),
            );
            assert_eq!(report.short_inputs, 0, "{name}");
            assert_eq!(
                report.check_gate(profiled.profile.decode_required),
                Ok(()),
                "{name}: {}",
                report.format_text(profiled.profile.decode_required)
            );
        }
    }

    /// The first seed of fast targets runs through the target's entry.
    #[test]
    fn seed_gen_first_seeds_execute() {
        for name in [
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
            "exp_marshal_ancestry_stream",
        ] {
            let target = target(name);
            let seeds = (target.generate)(DEFAULT_COUNT);
            reach::reset();
            (target.execute)(&seeds[0]);
            reach::reset();
        }
    }
}
