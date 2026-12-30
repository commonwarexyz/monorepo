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
    Crash, FramedCloggedDisrupter, FramedCloggedTwins, FramedCompoundDisrupter,
    FramedCrashedDisrupter, FramedMultiEpoch, FramedRingCloggedDisrupter, FramedRingCloggedTwins,
    FramedRingCompoundDisrupter, FramedSlowedDisrupter, HeightOffset, MarshalDisrupterInput,
    MarshalTwinsInput, NotarizationBlockSplitScenarioInput, RingDisrupterInput, RingTwinsInput,
    app::ApplicationChoice,
    committee, compound, crash,
    framing::{
        FramedInput, MarshalClogExt, MarshalCompoundExt, MarshalConfigExt, MarshalConfigTuple,
        MarshalCrashExt, MarshalFramed, MarshalPlanExt, MarshalSlottedFramed, MarshalSlowExt,
    },
    fuzz_marshal_coding_block_poison, fuzz_marshal_coding_compound, fuzz_marshal_coding_disrupter,
    fuzz_marshal_coding_gray_failure, fuzz_marshal_coding_multi_epoch,
    fuzz_marshal_coding_rollback, fuzz_marshal_coding_twins, fuzz_marshal_coding_twins_ring,
    fuzz_marshal_coding_twins_ring_clog, fuzz_marshal_standard_block_dissemination,
    fuzz_marshal_standard_block_dissemination_ring,
    fuzz_marshal_standard_block_dissemination_ring_clog, fuzz_marshal_standard_certificate_poison,
    fuzz_marshal_standard_compound, fuzz_marshal_standard_deferred_cert_mock_twins_split_header,
    fuzz_marshal_standard_disrupter, fuzz_marshal_standard_disrupter_ring,
    fuzz_marshal_standard_disrupter_ring_compound, fuzz_marshal_standard_gray_failure,
    fuzz_marshal_standard_inline_cert_mock_twins_split_header,
    fuzz_marshal_standard_inline_compound, fuzz_marshal_standard_inline_disrupter,
    fuzz_marshal_standard_inline_disrupter_ring,
    fuzz_marshal_standard_inline_disrupter_ring_compound, fuzz_marshal_standard_inline_rollback,
    fuzz_marshal_standard_multi_epoch, fuzz_marshal_standard_rollback,
    fuzz_marshal_standard_scenarios, fuzz_marshal_standard_twins, fuzz_marshal_standard_twins_ring,
    fuzz_marshal_standard_twins_ring_clog, gray,
    input::{MarshalDisrupterExt, MarshalTwinsExt, NotarizationSplitExt},
    modes,
    multi_epoch::{
        self, MAX_BOUNDARIES, MAX_EPOCH_LENGTH, MIN_EPOCH_LENGTH, MarshalMultiEpochExt,
        MarshalMultiEpochInput,
    },
    poison_tape, reach_audit, rollback,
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
    N4F1C3, SimplexBls12381ThresholdVrf, SimplexCertificateMock,
    SimplexCertificateMockByzantineFirstLeader,
    fault_envelope::{CRASH_TAG, FaultEnvelope, PLAN_SLOT_BYTES},
    framing::MIN_TAPE_LEN,
    gray_failure::{Direction, GrayFailureInput, GrayKind, StartTrigger},
    ingress,
    network::ByzantinePolicy,
    reach::{
        self, AxisValue, decode_input,
        labels::{fault, mode},
    },
    rollback::RollbackInput,
    seed_gen::{
        CONSTRUCTED_MAX_BYTES, MAX_SEED_BYTES, MIN_SEED_BYTES, SeedRng, SeedSummary, SeedTarget,
        axes::joined, framed_tape, pick, reach_axes, select, spread,
    },
    simplex::SimplexEd25519,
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
    if i.is_multiple_of(6) {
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
            let mut out = vec![0u8; MarshalFramed::<C>::PREFIX_LEN];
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

/// Arms the committee the certificate-mock entry of a disrupter run draws
/// from `input`'s tape ([`committee::arm`]).
fn drawn(input: &mut MarshalDisrupterInput) -> committee::Armed {
    committee::arm::<SimplexCertificateMock>(input)
}

/// The most keys [`drawing`] tries for a tape.
const COMMITTEE_KEYS: usize = 256;

/// The seeds `seeds` of a target whose entry draws its committee from the
/// tape after its first `prefix` bytes ([`committee::Draw::of`]), with every
/// committee drawn when there are five seeds or more: for each committee no
/// seed draws, the last seed whose committee another seed also draws takes,
/// at its length, the first tape keyed `{name}/1`, `{name}/2` and on that
/// draws it. Every other seed keeps its bytes.
fn drawing(name: &str, prefix: usize, mut seeds: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let draws = |seed: &[u8]| committee::Draw::of(&seed[prefix..]).configuration;
    if seeds.len() < committee::COMMITTEES.len() {
        return seeds;
    }
    for wanted in committee::COMMITTEES {
        if seeds.iter().any(|seed| draws(seed) == wanted) {
            continue;
        }
        let shared = |i: &usize| {
            let drawn = draws(&seeds[*i]);
            seeds.iter().filter(|seed| draws(seed) == drawn).count() > 1
        };
        let i = (0..seeds.len())
            .rev()
            .find(shared)
            .expect("five seeds over four committees share one");
        let len = seeds[i].len() - prefix;
        let tape = (1..=COMMITTEE_KEYS)
            .map(|key| SeedRng::new(&format!("{name}/{key}"), i).bytes(len))
            .find(|tape| committee::Draw::of(tape).configuration == wanted)
            .expect("a keyed tape draws every committee");
        seeds[i].truncate(prefix);
        seeds[i].extend(tape);
    }
    seeds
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

/// The summary of a framed seed: the resolved run parameters `params` and
/// `extra`, the decoded values the runner reads beside them, and the frame's
/// tape as the raw bytes.
fn resolved(params: String, extra: impl Debug, tape: Vec<u8>) -> SeedSummary {
    SeedSummary::new(format!("{params} {extra:?}"), tape, [])
}

/// The tape of a framed seed.
fn frame_tape<C: MarshalConfigTuple>(data: &[u8]) -> Vec<u8> {
    MarshalFramed::<C>::decode(data).tape
}

/// The tape of a slotted seed, after its slot.
fn slotted_tape<C: MarshalConfigTuple, P: MarshalPlanExt>(data: &[u8]) -> Vec<u8> {
    MarshalSlottedFramed::<C, P>::decode(data).tape
}

/// The parameters of a Twins input: every decoded value but the tape.
fn twins_params(input: &MarshalTwinsInput) -> String {
    format!(
        "{:?}",
        MarshalTwinsInput {
            raw_bytes: Vec::new(),
            ..input.clone()
        }
    )
}

/// The parameters of a fault envelope around an input whose parameters are
/// `inner`: the axes, the plans and the crash of the third axis, as the
/// compound runner draws it, without the envelope's tail bytes.
fn envelope_params<I>(envelope: &FaultEnvelope<I>, inner: String) -> String {
    let crash = envelope
        .third(CRASH_TAG)
        .and_then(|stream| Crash::draw(&stream));
    format!(
        "{inner} {:?} {:?} {:?} {crash:?}",
        envelope.axes, envelope.clogs, envelope.slow
    )
}

type DisrupterConfig = <MarshalDisrupterInput as FramedInput>::Config;
type TwinsConfig = <MarshalTwinsInput as FramedInput>::Config;
type MultiEpochConfig = <MarshalMultiEpochInput as FramedInput>::Config;
type ScenarioPrefixConfig = <MarshalScenarioPrefixInput as FramedInput>::Config;

/// Records the modes and armed faults of a disrupter run of `input`, as the
/// reach audit decoders do, without a knob plan: targets that draw none share
/// it, so seed inspection reports no knob label, and the reach audit decoders
/// record the knob labels of the targets that draw a plan.
fn record_disrupter(input: &MarshalDisrupterInput) {
    let _sizes = sizes::arm(&input.raw_bytes);
    modes::record_marshal_disrupter_modes(input);
    modes::record_armed_faults();
}

/// [`record_disrupter`] of the run of `input` on a runner that forges heights
/// when `FORGES`, which runs it forged ([`MarshalDisrupterInput::forge`]).
fn record_run<const FORGES: bool>(input: &MarshalDisrupterInput) {
    if FORGES {
        record_disrupter(&input.clone().forge());
    } else {
        record_disrupter(input);
    }
}

fn record_twins(input: &MarshalTwinsInput) {
    let _sizes = sizes::arm(&input.raw_bytes);
    modes::record_marshal_twins_modes(input);
    modes::record_armed_faults();
}

/// The decoded values of a disrupter input for the seed axes: the application,
/// which the runner also records (`marshal_application_*`), and the height
/// offset, whether the run forges and the strategy's header mutation, which
/// no label names.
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

/// The seed summary of a disrupter input on a runner that forges heights
/// when `FORGES`, on the committee its entry draws when `DRAWS`
/// ([`committee::arm`]).
fn inspect_disrupter<const FORGES: bool, const DRAWS: bool>(
    data: &[u8],
) -> Result<SeedSummary, String> {
    let input: MarshalDisrupterInput = decoded(data)?;
    let mut run = input.clone();
    let _committee = DRAWS.then(|| drawn(&mut run));
    Ok(SeedSummary {
        axes: reach_axes(|| record_run::<FORGES>(&run)),
        ..resolved(params_of(&input), (), frame_tape::<DisrupterConfig>(data))
    }
    .with(disrupter_values(&input, forged(data))))
}

/// The seed summary of a disrupter input on the BLS12-381 VRF target: its
/// parameters as the target decodes them, and the axes of the input its
/// engines run ([`MarshalDisrupterInput::for_engines`]).
fn inspect_vrf_disrupter(data: &[u8]) -> Result<SeedSummary, String> {
    let input: MarshalDisrupterInput = decoded(data)?;
    let engines = input.clone().for_engines::<SimplexBls12381ThresholdVrf>();
    Ok(SeedSummary {
        axes: reach_axes(|| record_disrupter(&engines)),
        ..resolved(params_of(&input), (), frame_tape::<DisrupterConfig>(data))
    }
    .with(disrupter_values(&engines, forged(data))))
}

fn inspect_ring_disrupter<const FORGES: bool>(data: &[u8]) -> Result<SeedSummary, String> {
    let input: RingDisrupterInput = decoded(data)?;
    Ok(SeedSummary {
        axes: reach_axes(|| record_run::<FORGES>(&input.base)),
        ..resolved(
            params_of(&input.base),
            (),
            frame_tape::<DisrupterConfig>(data),
        )
    }
    .with(disrupter_values(&input.base, forged(data))))
}

fn inspect_poison_tape(data: &[u8]) -> Result<SeedSummary, String> {
    let input: poison_tape::FuzzInput = decoded(data)?;
    // The runner replaces the configuration's tape with the whole-input tape.
    let base = MarshalDisrupterInput {
        raw_bytes: input.raw_bytes,
        ..input.base
    };
    Ok(SeedSummary {
        axes: reach_axes(|| record_disrupter(&base)),
        ..resolved(params_of(&base), (), base.raw_bytes.clone())
    }
    .with(disrupter_values(&base, forged(data))))
}

fn inspect_clog<const FORGES: bool>(data: &[u8]) -> Result<SeedSummary, String> {
    let clogged = decoded::<FramedCloggedDisrupter>(data)?.into_inner();
    let summary = resolved(
        params_of(&clogged.inner),
        &clogged.plan,
        slotted_tape::<DisrupterConfig, MarshalClogExt>(data),
    );
    let input = clogged.inner.clone();
    let axes = reach_axes(|| {
        clogged.run(|mut input| {
            let _committee = drawn(&mut input);
            record_run::<FORGES>(&input);
        });
    });
    Ok(SeedSummary { axes, ..summary }.with(disrupter_values(&input, forged(data))))
}

fn inspect_slow(data: &[u8]) -> Result<SeedSummary, String> {
    let slowed = decoded::<FramedSlowedDisrupter>(data)?.into_inner();
    let summary = resolved(
        params_of(&slowed.inner),
        &slowed.plan,
        slotted_tape::<DisrupterConfig, MarshalSlowExt>(data),
    );
    let input = slowed.inner.clone();
    let axes = reach_axes(|| {
        slowed.run(|mut input| {
            let _committee = drawn(&mut input);
            record_disrupter(&input);
        });
    });
    Ok(SeedSummary { axes, ..summary }.with(disrupter_values(&input, forged(data))))
}

fn inspect_crash<const FORGES: bool>(data: &[u8]) -> Result<SeedSummary, String> {
    let crashed = decoded::<FramedCrashedDisrupter>(data)?.into_inner();
    let summary = resolved(
        params_of(&crashed.inner),
        crashed.crash,
        slotted_tape::<DisrupterConfig, MarshalCrashExt>(data),
    );
    let input = crashed.inner.clone();
    let axes = reach_axes(|| {
        crashed.run(|mut input| {
            let _committee = drawn(&mut input);
            record_run::<FORGES>(&input);
        });
    });
    Ok(SeedSummary { axes, ..summary }
        .with(disrupter_values(&input, forged(data)))
        .with([start_axis(&input.raw_bytes)]))
}

/// The axis of the start of a crash victim's marshal over the input bytes
/// `raw_bytes` ([`crash::start_mode`]).
fn start_axis(raw_bytes: &[u8]) -> &'static str {
    match crash::start_mode(raw_bytes).0 {
        crash::CrashStartMode::Genesis => "crash_start_genesis",
        crash::CrashStartMode::Floor => "crash_start_floor",
        crash::CrashStartMode::Anchor => "crash_start_anchor",
    }
}

/// The labels of a compound seed, as the reach audit decoder of the compound
/// targets records them.
fn inspect_compound<const FORGES: bool>(data: &[u8]) -> Result<SeedSummary, String> {
    let mut envelope = decoded::<FramedCompoundDisrupter>(data)?.into_inner();
    let summary = resolved(
        envelope_params(&envelope, params_of(&envelope.inner)),
        (),
        slotted_tape::<DisrupterConfig, MarshalCompoundExt>(data),
    );
    let input = envelope.inner.clone();
    let _committee = drawn(&mut envelope.inner);
    let envelope = if FORGES {
        compound::forged(envelope)
    } else {
        envelope
    };
    let axes = reach_axes(|| {
        let _ = compound::run(envelope, |input| {
            record_run::<FORGES>(&input);
        });
    });
    Ok(SeedSummary { axes, ..summary }.with(disrupter_values(&input, forged(data))))
}

fn inspect_ring_clog<const FORGES: bool>(data: &[u8]) -> Result<SeedSummary, String> {
    let clogged = decoded::<FramedRingCloggedDisrupter>(data)?.into_inner();
    let summary = resolved(
        params_of(&clogged.inner.base),
        &clogged.plan,
        slotted_tape::<DisrupterConfig, MarshalClogExt>(data),
    );
    let input = clogged.inner.base.clone();
    let axes = reach_axes(|| clogged.run(|input| record_run::<FORGES>(&input.base)));
    Ok(SeedSummary { axes, ..summary }.with(disrupter_values(&input, forged(data))))
}

fn inspect_ring_compound(data: &[u8]) -> Result<SeedSummary, String> {
    let envelope = decoded::<FramedRingCompoundDisrupter>(data)?.into_inner();
    let summary = resolved(
        envelope_params(&envelope, params_of(&envelope.inner.base)),
        (),
        slotted_tape::<DisrupterConfig, MarshalCompoundExt>(data),
    );
    let input = envelope.inner.base.clone();
    let axes = reach_axes(|| {
        let _ = compound::run_with(
            envelope,
            |input| &mut input.base,
            |input| record_disrupter(&input.base),
        );
    });
    Ok(SeedSummary { axes, ..summary }.with(disrupter_values(&input, forged(data))))
}

/// The labels of a multi-epoch seed, as the reach audit decoder of the
/// multi-epoch targets records them; on a runner that forges heights when
/// `FORGES`, which runs the disrupter input forged ([`multi_epoch::forged`]).
fn inspect_multi_epoch<const FORGES: bool>(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedMultiEpoch = decoded(data)?;
    let mut envelope = framed.into_inner();
    let input = envelope.inner.clone();
    let inner = MarshalMultiEpochInput {
        base: MarshalDisrupterInput {
            raw_bytes: Vec::new(),
            ..input.base.clone()
        },
        ..input.clone()
    };
    let params = envelope_params(&envelope, format!("{inner:?}"));
    let _committee = drawn(&mut envelope.inner.base);
    let envelope = if FORGES {
        multi_epoch::forged(envelope)
    } else {
        envelope
    };
    let axes = reach_axes(|| {
        let _ = compound::run_with(
            envelope,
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
        ..resolved(
            params,
            (),
            slotted_tape::<MultiEpochConfig, MarshalCompoundExt>(data),
        )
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
        ..resolved(twins_params(&input), (), frame_tape::<TwinsConfig>(data))
    };
    Ok(with_values(summary, twins_values(&input)))
}

fn inspect_ring_twins(data: &[u8]) -> Result<SeedSummary, String> {
    let input: RingTwinsInput = decoded(data)?;
    let summary = SeedSummary {
        axes: reach_axes(|| record_twins(&input.base)),
        ..resolved(
            twins_params(&input.base),
            (),
            frame_tape::<TwinsConfig>(data),
        )
    };
    Ok(with_values(summary, twins_values(&input.base)))
}

fn inspect_twins_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let clogged = decoded::<FramedCloggedTwins>(data)?.into_inner();
    let summary = resolved(
        twins_params(&clogged.inner),
        &clogged.plan,
        slotted_tape::<TwinsConfig, MarshalClogExt>(data),
    );
    let input = clogged.inner.clone();
    let axes = reach_axes(|| clogged.run(|input| record_twins(&input)));
    let summary = SeedSummary { axes, ..summary };
    Ok(with_values(summary, twins_values(&input)))
}

fn inspect_ring_twins_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let clogged = decoded::<FramedRingCloggedTwins>(data)?.into_inner();
    let summary = resolved(
        twins_params(&clogged.inner.base),
        &clogged.plan,
        slotted_tape::<TwinsConfig, MarshalClogExt>(data),
    );
    let input = clogged.inner.base.clone();
    let axes = reach_axes(|| clogged.run(|input| record_twins(&input.base)));
    let summary = SeedSummary { axes, ..summary };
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
    let params = format!(
        "{:?}",
        MarshalScenarioPrefixInput {
            raw_bytes: Vec::new(),
            ..input.clone()
        }
    );
    Ok(SeedSummary {
        axes,
        ..resolved(params, (), frame_tape::<ScenarioPrefixConfig>(data))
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
const SPLIT_PREFIX: usize = NotarizationSplitExt::LEN;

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
                raw_bytes: vec![0; MIN_TAPE_LEN],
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
            let total =
                spread(i, count, MIN_SEED_BYTES..=CONSTRUCTED_MAX_BYTES).max(header + MIN_TAPE_LEN);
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
        input.raw_bytes.clone(),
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
        input.raw_bytes.clone(),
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

/// [`DISRUPTER_LIST`] without the multi-view terms, their lookaheads and the
/// pipelined handoffs, which the engines of a dynamic elector never run
/// ([`MarshalDisrupterInput::for_engines`]).
const VRF_DISRUPTER_AXES: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::TERM_1,
    mode::LOOKAHEAD_ZERO,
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

const CLOG_AXES: &[&str] = &joined::<29, 1, 30>(DISRUPTER_LIST, [fault::CLOG_ACTIVE]);

const SLOW_AXES: &[&str] = &joined::<29, 1, 30>(DISRUPTER_LIST, [fault::SLOW_ACTIVE]);

const CRASH_AXES: &[&str] = &joined::<30, 3, 33>(
    joined::<29, 1, 30>(DISRUPTER_LIST, [fault::CRASH_ACTIVE]),
    [
        "crash_start_genesis",
        "crash_start_floor",
        "crash_start_anchor",
    ],
);

/// The fault labels of the compound decode labels of the reach audit.
const COMPOUND_FAULTS: [&str; 7] = [
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
    fault::CRASH_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::HETERO_ACTIVE,
    fault::VERIFY_DELAY_ACTIVE,
    fault::CONGESTION_TEMP,
];

const COMPOUND_AXES: &[&str] = &joined::<29, 7, 36>(DISRUPTER_LIST, COMPOUND_FAULTS);

const MULTI_EPOCH_AXES: &[&str] = &joined::<36, 8, 44>(
    joined::<29, 7, 36>(DISRUPTER_LIST, COMPOUND_FAULTS),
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

const TWINS_LIST: [&str; 31] = [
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

const TWINS_AXES: &[&str] = &TWINS_LIST;

const TWINS_CLOG_AXES: &[&str] = &joined::<31, 1, 32>(TWINS_LIST, [fault::CLOG_ACTIVE]);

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

// The prefix of each framed input, from the frame its decoder reads: the
// tape starts here.
const DISRUPTER_PREFIX: usize = MarshalFramed::<DisrupterConfig>::PREFIX_LEN;
const TWINS_PREFIX: usize = MarshalFramed::<TwinsConfig>::PREFIX_LEN;
const SCENARIO_PREFIX: usize = MarshalFramed::<ScenarioPrefixConfig>::PREFIX_LEN;
const CLOG_PREFIX: usize = MarshalSlottedFramed::<DisrupterConfig, MarshalClogExt>::PREFIX_LEN;
const SLOW_PREFIX: usize = MarshalSlottedFramed::<DisrupterConfig, MarshalSlowExt>::PREFIX_LEN;
const CRASH_PREFIX: usize = MarshalSlottedFramed::<DisrupterConfig, MarshalCrashExt>::PREFIX_LEN;
const COMPOUND_PREFIX: usize =
    MarshalSlottedFramed::<DisrupterConfig, MarshalCompoundExt>::PREFIX_LEN;
const TWINS_CLOG_PREFIX: usize = MarshalSlottedFramed::<TwinsConfig, MarshalClogExt>::PREFIX_LEN;
const MULTI_EPOCH_PREFIX: usize =
    MarshalSlottedFramed::<MultiEpochConfig, MarshalCompoundExt>::PREFIX_LEN;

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
pub const TARGETS: [SeedTarget; 47] = [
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
        TWINS_CLOG_PREFIX,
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
        COMPOUND_PREFIX,
        COMPOUND_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_coding_cert_mock_compound",
                COMPOUND_PREFIX,
                slotted::<_, MarshalCompoundExt>(
                    "exp_marshal_e2e_coding_cert_mock_compound",
                    count,
                    |i| (disrupter(i),),
                ),
            )
        },
        inspect_compound::<true>,
        |data| {
            run(data, |input: FramedCompoundDisrupter| {
                let _ = fuzz_marshal_coding_compound::<SimplexCertificateMock>(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_disrupter_clog",
        "CloggedDisrupter",
        CLOG_PREFIX,
        CLOG_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_coding_cert_mock_disrupter_clog",
                CLOG_PREFIX,
                slotted::<_, MarshalClogExt>(
                    "exp_marshal_e2e_coding_cert_mock_disrupter_clog",
                    count,
                    |i| (disrupter(i),),
                ),
            )
        },
        inspect_clog::<true>,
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
        CRASH_PREFIX,
        CRASH_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_coding_cert_mock_disrupter_crash",
                CRASH_PREFIX,
                slotted::<_, MarshalCrashExt>(
                    "exp_marshal_e2e_coding_cert_mock_disrupter_crash",
                    count,
                    |i| (disrupter(i),),
                ),
            )
        },
        inspect_crash::<true>,
        |data| {
            run(data, |input: FramedCrashedDisrupter| {
                input
                    .into_inner()
                    .run_with_starts(fuzz_marshal_coding_disrupter::<SimplexCertificateMock>);
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_disrupter",
        "Disrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_coding_cert_mock_disrupter",
                DISRUPTER_PREFIX,
                disrupter_seeds("exp_marshal_e2e_coding_cert_mock_disrupter", count),
            )
        },
        inspect_disrupter::<true, true>,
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
        inspect_disrupter::<false, false>,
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
        TWINS_CLOG_PREFIX,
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
        TWINS_CLOG_PREFIX,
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
        CLOG_PREFIX,
        CLOG_AXES,
        |count| {
            slotted::<_, MarshalClogExt>(
                "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog",
                count,
                |i| (disrupter(i),),
            )
        },
        inspect_ring_clog::<true>,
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
        inspect_ring_disrupter::<true>,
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
        inspect_disrupter::<true, false>,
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
        COMPOUND_PREFIX,
        COMPOUND_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_standard_deferred_cert_mock_compound",
                COMPOUND_PREFIX,
                slotted::<_, MarshalCompoundExt>(
                    "exp_marshal_e2e_standard_deferred_cert_mock_compound",
                    count,
                    |i| (disrupter(i),),
                ),
            )
        },
        inspect_compound::<false>,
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
        CLOG_PREFIX,
        CLOG_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_clog",
                CLOG_PREFIX,
                slotted::<_, MarshalClogExt>(
                    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_clog",
                    count,
                    |i| (disrupter(i),),
                ),
            )
        },
        inspect_clog::<false>,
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
        CRASH_PREFIX,
        CRASH_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_crash",
                CRASH_PREFIX,
                slotted::<_, MarshalCrashExt>(
                    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_crash",
                    count,
                    |i| (disrupter(i),),
                ),
            )
        },
        inspect_crash::<false>,
        |data| {
            run(data, |input: FramedCrashedDisrupter| {
                input
                    .into_inner()
                    .run_with_starts(fuzz_marshal_standard_disrupter::<SimplexCertificateMock>);
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound",
        "RingCompoundDisrupter",
        COMPOUND_PREFIX,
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
        inspect_ring_disrupter::<false>,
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
        SLOW_PREFIX,
        SLOW_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_slow",
                SLOW_PREFIX,
                slotted::<_, MarshalSlowExt>(
                    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_slow",
                    count,
                    |i| (disrupter(i),),
                ),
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
            drawing(
                "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
                DISRUPTER_PREFIX,
                disrupter_seeds(
                    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
                    count,
                ),
            )
        },
        inspect_disrupter::<false, true>,
        |data| {
            run(
                data,
                fuzz_marshal_standard_disrupter::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_bls12381_vrf_disrupter",
        "Disrupter",
        DISRUPTER_PREFIX,
        VRF_DISRUPTER_AXES,
        |count| {
            disrupter_seeds(
                "exp_marshal_e2e_standard_deferred_bls12381_vrf_disrupter",
                count,
            )
        },
        inspect_vrf_disrupter,
        |data| {
            run(
                data,
                fuzz_marshal_standard_disrupter::<SimplexBls12381ThresholdVrf>,
            )
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_deferred_ed25519_disrupter",
        "Disrupter",
        DISRUPTER_PREFIX,
        DISRUPTER_AXES,
        |count| disrupter_seeds("exp_marshal_e2e_standard_deferred_ed25519_disrupter", count),
        inspect_disrupter::<false, false>,
        |data| run(data, fuzz_marshal_standard_disrupter::<SimplexEd25519>),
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
        MULTI_EPOCH_PREFIX,
        MULTI_EPOCH_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
                MULTI_EPOCH_PREFIX,
                slotted::<_, MarshalCompoundExt>(
                    "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
                    count,
                    multi_epoch,
                ),
            )
        },
        inspect_multi_epoch::<false>,
        |data| {
            run(data, |input: FramedMultiEpoch| {
                let _ =
                    fuzz_marshal_standard_multi_epoch::<SimplexCertificateMock>(input.into_inner());
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_coding_cert_mock_multi_epoch",
        "MultiEpoch",
        MULTI_EPOCH_PREFIX,
        MULTI_EPOCH_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_coding_cert_mock_multi_epoch",
                MULTI_EPOCH_PREFIX,
                slotted::<_, MarshalCompoundExt>(
                    "exp_marshal_e2e_coding_cert_mock_multi_epoch",
                    count,
                    multi_epoch,
                ),
            )
        },
        inspect_multi_epoch::<true>,
        |data| {
            run(data, |input: FramedMultiEpoch| {
                let _ =
                    fuzz_marshal_coding_multi_epoch::<SimplexCertificateMock>(input.into_inner());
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
        inspect_disrupter::<false, false>,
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
        "exp_marshal_e2e_standard_inline_cert_mock_compound",
        "Compound",
        COMPOUND_PREFIX,
        COMPOUND_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_standard_inline_cert_mock_compound",
                COMPOUND_PREFIX,
                slotted::<_, MarshalCompoundExt>(
                    "exp_marshal_e2e_standard_inline_cert_mock_compound",
                    count,
                    |i| (disrupter(i),),
                ),
            )
        },
        inspect_compound::<false>,
        |data| {
            run(data, |input: FramedCompoundDisrupter| {
                let _ = fuzz_marshal_standard_inline_compound::<SimplexCertificateMock>(
                    input.into_inner(),
                );
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
        "CrashedDisrupter",
        CRASH_PREFIX,
        CRASH_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
                CRASH_PREFIX,
                slotted::<_, MarshalCrashExt>(
                    "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
                    count,
                    |i| (disrupter(i),),
                ),
            )
        },
        inspect_crash::<false>,
        |data| {
            run(data, |input: FramedCrashedDisrupter| {
                input.into_inner().run_with_starts(
                    fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>,
                );
            });
        },
    ),
    constructed(
        "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound",
        "RingCompoundDisrupter",
        COMPOUND_PREFIX,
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
        inspect_ring_disrupter::<false>,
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
        SLOW_PREFIX,
        SLOW_AXES,
        |count| {
            drawing(
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter_slow",
                SLOW_PREFIX,
                slotted::<_, MarshalSlowExt>(
                    "exp_marshal_e2e_standard_inline_cert_mock_disrupter_slow",
                    count,
                    |i| (disrupter(i),),
                ),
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
        |count| {
            drawing(
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter",
                DISRUPTER_PREFIX,
                disrupter_seeds("exp_marshal_e2e_standard_inline_cert_mock_disrupter", count),
            )
        },
        inspect_disrupter::<false, true>,
        |data| {
            run(
                data,
                fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>,
            )
        },
    ),
    guided(
        "exp_marshal_e2e_standard_inline_cert_mock_rollback",
        "Rollback",
        ROLLBACK_AXES,
        |count| {
            select(
                "exp_marshal_e2e_standard_inline_cert_mock_rollback",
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
                fuzz_marshal_standard_inline_rollback::<SimplexCertificateMock>,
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
        SCENARIO_PREFIX,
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
        SCENARIO_PREFIX,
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

/// One row of the covering array of the Marshal mode space
/// ([`reach_audit::MARSHAL_MODES`]) and its framed seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveringSeed {
    /// The target that runs the seed: the row's variant's target of its fault
    /// family.
    pub target: &'static str,
    /// The row: one value of each axis.
    pub values: Vec<&'static AxisValue>,
    pub data: Vec<u8>,
}

/// The rows of the covering array: the 2-wise covering rows of
/// [`reach_audit::MARSHAL_MODES`] ([`reach::JointProfile::covering_rows`]),
/// so every valid cell has a row of its class.
pub fn covering_rows() -> Vec<Vec<&'static AxisValue>> {
    reach_audit::MARSHAL_MODES.covering_rows()
}

/// Whether `row` takes `value`.
fn takes(row: &[&AxisValue], value: &AxisValue) -> bool {
    row.iter().any(|taken| taken.name == value.name)
}

/// The kind of framed input a covering target decodes.
#[derive(Clone, Copy)]
enum CoveringKind {
    /// The disrupter extension and the tape.
    Plain,
    /// The disrupter extension, the canonical slot of a crash, clog or slow
    /// plan, and the tape.
    Plan(fn(&[u8; PLAN_SLOT_BYTES]) -> [u8; PLAN_SLOT_BYTES]),
    /// The disrupter extension, a compound slot and the tape.
    Compound,
    /// The epoch and disrupter extensions, a compound slot and the tape.
    MultiEpoch,
}

/// The canonical slot of the plan extension `P` drawn from `raw`.
fn canonical<P: MarshalPlanExt>(raw: &[u8; PLAN_SLOT_BYTES]) -> [u8; PLAN_SLOT_BYTES] {
    let mut out = [0u8; PLAN_SLOT_BYTES];
    P::decode_slot(raw).encode_slot(&mut out);
    out
}

/// The target of `row` and the kind of input it decodes: the target of the
/// row's variant that runs its fault family. A multi-epoch run runs on the
/// variant's multi-epoch target, a compound extra on the variant's compound
/// target, and so do the clogs of the inline marshal and
/// the slow links of the coding marshal, which no other target runs.
fn covering_target(row: &[&AxisValue]) -> (&'static str, CoveringKind) {
    use reach_audit::{
        CHANNEL_CUT, CLOG, CODING, CONGESTION, CRASH, HETERO, INLINE, MULTI_EPOCH, SLOW, STORAGE_IO,
    };
    let extra = [CONGESTION, HETERO, CHANNEL_CUT]
        .iter()
        .any(|value| takes(row, value));
    let crash = takes(row, &CRASH) || takes(row, &STORAGE_IO);
    let clog = takes(row, &CLOG);
    let slow = takes(row, &SLOW);
    let crashed = CoveringKind::Plan(canonical::<MarshalCrashExt>);
    let clogged = CoveringKind::Plan(canonical::<MarshalClogExt>);
    let slowed = CoveringKind::Plan(canonical::<MarshalSlowExt>);
    if takes(row, &CODING) {
        if takes(row, &MULTI_EPOCH) {
            (
                "exp_marshal_e2e_coding_cert_mock_multi_epoch",
                CoveringKind::MultiEpoch,
            )
        } else if extra || slow {
            (
                "exp_marshal_e2e_coding_cert_mock_compound",
                CoveringKind::Compound,
            )
        } else if crash {
            ("exp_marshal_e2e_coding_cert_mock_disrupter_crash", crashed)
        } else if clog {
            ("exp_marshal_e2e_coding_cert_mock_disrupter_clog", clogged)
        } else {
            (
                "exp_marshal_e2e_coding_cert_mock_disrupter",
                CoveringKind::Plain,
            )
        }
    } else if takes(row, &INLINE) {
        if extra || clog {
            (
                "exp_marshal_e2e_standard_inline_cert_mock_compound",
                CoveringKind::Compound,
            )
        } else if crash {
            (
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
                crashed,
            )
        } else if slow {
            (
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter_slow",
                slowed,
            )
        } else {
            (
                "exp_marshal_e2e_standard_inline_cert_mock_disrupter",
                CoveringKind::Plain,
            )
        }
    } else if takes(row, &MULTI_EPOCH) {
        (
            "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
            CoveringKind::MultiEpoch,
        )
    } else if extra {
        (
            "exp_marshal_e2e_standard_deferred_cert_mock_compound",
            CoveringKind::Compound,
        )
    } else if crash {
        (
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_crash",
            crashed,
        )
    } else if clog {
        (
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_clog",
            clogged,
        )
    } else if slow {
        (
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_slow",
            slowed,
        )
    } else {
        (
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
            CoveringKind::Plain,
        )
    }
}

/// The disrupter extension of `row`: a connected network, a static partition
/// or degraded links, its application, two-view or single-view terms without
/// a lookahead, its handoff, three containers and the any-scope strategy.
fn covering_disrupter(row: &[&AxisValue]) -> MarshalDisrupterExt {
    MarshalDisrupterExt {
        part_band: if takes(row, &reach_audit::STATIC_PARTITION) {
            4
        } else {
            0
        },
        degraded_draw: if takes(row, &reach_audit::DEGRADED) {
            7
        } else {
            0
        },
        term: u8::from(takes(row, &reach_audit::TERM_MULTI)),
        containers: 2,
        application: u8::from(takes(row, &reach_audit::FAULTY)),
        handoff: if takes(row, &reach_audit::HANDOFF_STAGE) {
            128
        } else if takes(row, &reach_audit::HANDOFF_VOTE) {
            255
        } else {
            0
        },
        ..MarshalDisrupterExt::default()
    }
}

/// The most candidates [`covering_seed`] tries for one row.
const MAX_COVERING_CANDIDATES: usize = 4096;

/// Whether the decode-time labels `counts` take exactly the values of `row`,
/// one on each axis of the Marshal mode space.
fn takes_row(counts: &std::collections::BTreeMap<&'static str, u64>, row: &[&AxisValue]) -> bool {
    let reached = |label: &str| counts.get(label).is_some_and(|hits| *hits > 0);
    reach_audit::MARSHAL_MODES.axes.iter().all(|axis| {
        let mut held = axis.values.iter().filter(|value| value.holds(reached));
        matches!(
            (held.next(), held.next()),
            (Some(value), None) if takes(row, value)
        )
    })
}

/// The seed of row `row_index` of `rows`, `row`, on its target: the row's
/// extensions (with the epoch knobs of a single run that keeps its epochs on
/// the multi-epoch target), then a keyed plan slot on a slotted target, then
/// a keyed tape. The fault plans the slot and the tape draw decide which
/// family a run takes, so the seed is the first keyed candidate whose
/// decode-time labels take exactly the row's values.
///
/// # Panics
///
/// Panics if none of `MAX_COVERING_CANDIDATES` candidates takes the row.
pub fn covering_seed(row_index: usize, rows: usize, row: Vec<&'static AxisValue>) -> CoveringSeed {
    let (target, kind) = covering_target(&row);
    let audited = reach_audit::TARGETS
        .iter()
        .find(|audited| audited.profile.target == target)
        .expect("a profiled target");
    let disrupter = covering_disrupter(&row);
    let extensions = match kind {
        CoveringKind::MultiEpoch => {
            let mut out = vec![0u8; MarshalFramed::<MultiEpochConfig>::PREFIX_LEN];
            (MarshalMultiEpochExt::default(), disrupter).encode_into(&mut out);
            out
        }
        _ => {
            let mut out = vec![0u8; DISRUPTER_PREFIX];
            (disrupter,).encode_into(&mut out);
            out
        }
    };
    for candidate in 0..MAX_COVERING_CANDIDATES {
        let key = format!("{target}/covering/{row_index}/{candidate}");
        let raw: [u8; PLAN_SLOT_BYTES] = SeedRng::new(&key, 0)
            .bytes(PLAN_SLOT_BYTES)
            .try_into()
            .expect("a slot");
        let mut data = extensions.clone();
        match kind {
            CoveringKind::Plain => {}
            CoveringKind::Plan(canonical) => data.extend_from_slice(&canonical(&raw)),
            CoveringKind::Compound | CoveringKind::MultiEpoch => {
                data.extend_from_slice(&canonical::<MarshalCompoundExt>(&raw));
            }
        }
        let prefix = data.len();
        data.extend(framed_tape(&key, prefix, row_index, rows));
        let (counts, _) = reach::audit::run_one(audited, reach::audit::Mode::Decode, &data);
        if takes_row(&counts, &row) {
            return CoveringSeed {
                target,
                values: row,
                data,
            };
        }
    }
    panic!("no candidate of {target} takes covering row {row_index}");
}

/// The seeds of every row of [`covering_rows`], in row order.
pub fn covering_seeds() -> Vec<CoveringSeed> {
    let rows = covering_rows();
    let count = rows.len();
    rows.into_iter()
        .enumerate()
        .map(|(index, row)| covering_seed(index, count, row))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{super::reach_audit, *};
    use commonware_consensus_fuzz_core::{
        reach::audit,
        seed_gen::{
            BATCH_COUNTS, DEFAULT_COUNT, MAX_COUNT, Verify, check_batch, fuzz_target_names,
        },
    };
    use std::{collections::BTreeMap, path::PathBuf};

    fn target(name: &str) -> &'static SeedTarget {
        TARGETS
            .iter()
            .find(|target| target.name == name)
            .expect("a registered target")
    }

    /// Counts the panic reports in the `.rs` files under `dir` and lists the
    /// files where one is printed with a macro other than `eprintln!`.
    fn scan_panic_reports(dir: &std::path::Path, found: &mut usize, on_stdout: &mut Vec<PathBuf>) {
        let needle = concat!("\"Panicked", " with raw_bytes");
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan_panic_reports(&path, found, on_stdout);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for (at, _) in text.match_indices(needle) {
                    *found += 1;
                    if !text[..at].trim_end().ends_with("eprintln!(") {
                        on_stdout.push(path.clone());
                    }
                }
            }
        }
    }

    /// The registry's prefix of every framed target is where its decoder's
    /// tape starts: the tape an inspector reports, or for a poison-tape target
    /// its frame's tape, is the seed past the prefix. The split header is the
    /// encoder's, and the action count follows it.
    #[test]
    fn seed_gen_prefixes_match_the_decoders() {
        const SPLIT: &str = "exp_marshal_e2e_standard_deferred_cert_mock_scenarios";
        for target in &TARGETS {
            let Some(prefix) = target.prefix_len else {
                continue;
            };
            for seed in (target.generate)(DEFAULT_COUNT) {
                if target.name == SPLIT {
                    let input = NotarizationBlockSplitScenarioInput::decode(&seed);
                    assert_eq!(usize::from(seed[prefix]), input.actions.len());
                    continue;
                }
                let tape = if target.name.ends_with("_poison_tape") {
                    // The runner reads the whole input as its tape; the
                    // frame's own tape starts at the prefix.
                    decoded::<poison_tape::FuzzInput>(&seed)
                        .unwrap()
                        .base
                        .raw_bytes
                } else {
                    (target.inspect)(&seed).unwrap().raw_bytes
                };
                assert_eq!(tape, seed[prefix..], "{}", target.name);
            }
        }
        let seeds = (target(SPLIT).generate)(DEFAULT_COUNT);
        let mut input = NotarizationBlockSplitScenarioInput::decode(&seeds[0]);
        input.actions.clear();
        input.raw_bytes = vec![0; MIN_TAPE_LEN];
        // The header, a zero action count and the tape.
        assert_eq!(input.encode().len(), SPLIT_PREFIX + 1 + MIN_TAPE_LEN);
    }

    /// The fuzz entries print their panic reports to stderr, so a panicking
    /// seed under `--json --verify execute` leaves stdout as JSON lines.
    #[test]
    fn panic_reports_go_to_stderr() {
        let (mut found, mut on_stdout) = (0, Vec::new());
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        scan_panic_reports(&src, &mut found, &mut on_stdout);
        assert!(found > 0, "no panic report under {}", src.display());
        assert!(on_stdout.is_empty(), "{on_stdout:?}");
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

    /// Every batch of every upload size, and the largest batch, decodes to
    /// distinct parameters and raw bytes, lies in the size bounds and reaches
    /// every required axis, with the committees its tapes draw.
    #[test]
    fn seed_gen_batches_pass_the_decode_checks() {
        let _draw = super::super::committee::seams::draw();
        for count in BATCH_COUNTS.chain([MAX_COUNT]) {
            for target in &TARGETS {
                let name = format!("{} at {count}", target.name);
                let seeds = (target.generate)(count);
                assert_eq!(seeds.len(), count, "{name}");
                let report = check_batch(target, &seeds, Verify::Decode);
                assert!(report.passed(), "{name}: {:?}", report.failures);
                assert_eq!(report.unique_params, count, "{name}");
                assert_eq!(report.unique_raw_bytes, count, "{name}");
                assert!(report.missing_axes.is_empty(), "{name}");
                for seed in &seeds {
                    assert!(
                        (MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed.len()),
                        "{name}"
                    );
                    assert!(seed.len() >= target.shortest(), "{name}");
                }
            }
        }
    }

    /// An inspector returns for an input of any length, even one too short to
    /// hold its prefix or plan slot, with the committee its tape draws.
    #[test]
    fn seed_gen_inspectors_take_short_inputs() {
        let _draw = super::super::committee::seams::draw();
        for target in &TARGETS {
            for len in [0, 1, 4, 5, 16, 20, 21, 32] {
                let _ = (target.inspect)(&vec![0; len]);
                let _ = (target.inspect)(&vec![0xff; len]);
            }
        }
    }

    /// The batch of every profiled target passes its reach audit decode gate,
    /// without a short input.
    #[test]
    fn seed_gen_batches_pass_the_reach_audit_decode_gates() {
        let _draw = super::super::committee::seams::draw();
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

    /// The decode-mode labels of `seed` on `profiled` that its execute-mode
    /// run does not record.
    fn dropped_labels(profiled: &audit::Target, seed: &[u8]) -> Vec<&'static str> {
        let (decoded, _) = audit::run_one(profiled, audit::Mode::Decode, seed);
        let (executed, _) = audit::run_one(profiled, audit::Mode::Execute, seed);
        assert!(
            executed.contains_key(reach::labels::oracle::SAFETY_MEASURED),
            "{}: {executed:?}",
            profiled.profile.target
        );
        decoded
            .keys()
            .copied()
            .filter(|label| !executed.contains_key(label))
            .collect()
    }

    /// Every decoder records what its runner records before the run: on the
    /// first seed of each profiled target, every decode-mode label is an
    /// execute-mode label too, and the run measured safety. No label is
    /// dropped. Planted control: a decoder that records one label its runner
    /// does not drops exactly that label.
    #[test]
    fn every_decoder_records_what_its_runner_records() {
        const PLANTED: &str = "planted_decode_only_label";
        for profiled in &reach_audit::TARGETS {
            let name = profiled.profile.target;
            let seed = &(target(name).generate)(DEFAULT_COUNT)[0];
            assert_eq!(dropped_labels(profiled, seed), Vec::<&str>::new(), "{name}");
        }
        let planted = audit::Target {
            decode: |data| {
                (reach_audit::TARGETS[0].decode)(data);
                reach::record(PLANTED);
            },
            ..reach_audit::TARGETS[0]
        };
        let seed = &(target(planted.profile.target).generate)(DEFAULT_COUNT)[0];
        assert_eq!(dropped_labels(&planted, seed), vec![PLANTED]);
    }

    /// The reach and Byzantine counts of one run of a covering seed.
    type Counts = (BTreeMap<&'static str, u64>, BTreeMap<&'static str, u64>);

    /// The reach audit target of `seed`.
    fn audit_target(seed: &CoveringSeed) -> &'static audit::Target {
        reach_audit::TARGETS
            .iter()
            .find(|target| target.profile.target == seed.target)
            .expect("a profiled target")
    }

    /// The joint witnesses over `profile` of the runs `runs` of the covering
    /// seeds.
    fn witnesses(profile: &'static reach::JointProfile, runs: &[Counts]) -> reach::CampaignReport {
        let mut report = reach::CampaignReport::with_joint("covering", profile);
        for (counts, byzantine) in runs {
            report.record_run(0, None, counts, byzantine);
        }
        report
    }

    /// The valid cells of the mode space `profile`, as the names of their
    /// values.
    fn valid_cells(profile: &'static reach::JointProfile) -> BTreeSet<Vec<&'static str>> {
        reach::JointWitnesses::new(profile)
            .cells()
            .into_iter()
            .filter(|cell| cell.excluded.is_none())
            .map(|cell| cell.values)
            .collect()
    }

    /// The seeds of every covering row of the `N4F1C3` subspace of the
    /// Marshal mode space ([`reach_audit::MARSHAL_N4F1C3_MODES`]), whose
    /// tapes decode at `N4F1C3` under the committee the crate's tests arm.
    fn n4f1c3_covering_seeds() -> Vec<CoveringSeed> {
        let rows = reach_audit::MARSHAL_N4F1C3_MODES.covering_rows();
        let count = rows.len();
        rows.into_iter()
            .enumerate()
            .map(|(index, row)| covering_seed(index, count, row))
            .collect()
    }

    /// Each covering seed decodes, through its target's decoder, to a run
    /// that takes exactly the values of its row, one on each axis of the
    /// Marshal mode space, every committee included. The seeds are the same
    /// on every call.
    #[test]
    fn every_marshal_covering_seed_decodes_to_its_row() {
        let _draw = super::super::committee::seams::draw();
        let seeds = covering_seeds();
        assert_eq!(seeds, covering_seeds());
        for seed in &seeds {
            let (counts, _) = audit::run_one(audit_target(seed), audit::Mode::Decode, &seed.data);
            let reached = |label: &str| counts.get(label).is_some_and(|hits| *hits > 0);
            for axis in reach_audit::MARSHAL_MODES.axes {
                let held: Vec<&str> = axis
                    .values
                    .iter()
                    .filter(|value| value.holds(reached))
                    .map(|value| value.name)
                    .collect();
                let expected: Vec<&str> = seed
                    .values
                    .iter()
                    .filter(|value| axis.values.contains(value))
                    .map(|value| value.name)
                    .collect();
                assert_eq!(held, expected, "{}: {}", seed.target, axis.name);
            }
        }
    }

    /// A decode audit of the covering seeds reaches every valid cell of the
    /// Marshal mode space and witnesses none: a decoded run reaches no oracle.
    #[test]
    fn a_decode_audit_of_the_marshal_covering_seeds_witnesses_no_cell() {
        let _draw = super::super::committee::seams::draw();
        let runs: Vec<Counts> = covering_seeds()
            .iter()
            .map(|seed| audit::run_one(audit_target(seed), audit::Mode::Decode, &seed.data))
            .collect();
        let profile = &reach_audit::MARSHAL_MODES;
        let missing = witnesses(profile, &runs)
            .missing_pairs()
            .expect("a joint report");
        assert!(
            missing
                .iter()
                .all(|cell| cell.gap == reach::Gap::DecodedOnly),
            "{missing:?}"
        );
        let missing: BTreeSet<Vec<&str>> = missing.into_iter().map(|cell| cell.values).collect();
        assert_eq!(missing, valid_cells(profile));
    }

    /// Every covering seed of the `N4F1C3` subspace of the Marshal mode space
    /// runs through its target's entry, and each valid cell of that subspace
    /// has a run that took it and reached its oracle: the end-of-run safety
    /// checks and the liveness verdict of its class. The report prints the
    /// pair matrix.
    ///
    /// Planted controls on a liveness-checked row and a safety-only row, each
    /// witnessing cells of its class no other row witnesses: without the
    /// row's run the audit names exactly those cells, not reached, or
    /// unwitnessed when a row of the other class takes one; with the row's
    /// liveness verdict swapped for the other class's, or its safety label
    /// suppressed, it names exactly those cells as unwitnessed.
    #[test]
    fn every_valid_marshal_cell_has_an_oracle_witness() {
        use reach::{
            Gap,
            labels::oracle::{LIVENESS_CHECKED, LIVENESS_SAFETY_ONLY, SAFETY_MEASURED},
        };
        let profile = &reach_audit::MARSHAL_N4F1C3_MODES;
        let seeds = n4f1c3_covering_seeds();
        let runs: Vec<Counts> = seeds
            .iter()
            .map(|seed| audit::run_one(audit_target(seed), audit::Mode::Execute, &seed.data))
            .collect();
        let report = witnesses(profile, &runs);
        let joint = report.joint.as_ref().expect("a joint report");
        println!("{} covering rows\n{}", seeds.len(), joint.format_text());
        assert_eq!(report.missing_pairs(), Some(Vec::new()));

        let safety_only = |row: &[&AxisValue]| row.iter().any(|value| value.safety_only);
        let pairs = |row: &[&'static AxisValue]| -> Vec<Vec<&'static str>> {
            let mut pairs = Vec::new();
            for (a, first) in row.iter().enumerate() {
                for second in &row[a + 1..] {
                    pairs.push(vec![first.name, second.name]);
                }
            }
            pairs
        };
        let takes_cell = |row: &[&AxisValue], cell: &[&str]| {
            cell.iter()
                .all(|name| row.iter().any(|value| value.name == *name))
        };
        let safety_only_cell = |cell: &[&str]| cell.contains(&reach_audit::FAULTY.name);
        // The cells row `row` witnesses and no other row does, and their gaps
        // without the row's run. A row witnesses the cells it takes whose
        // class (safety-only or liveness-checked) is its own.
        let alone = |row: usize| -> Vec<(Vec<&'static str>, Gap)> {
            let class = safety_only(&seeds[row].values);
            pairs(&seeds[row].values)
                .into_iter()
                .filter(|cell| {
                    valid_cells(profile).contains(cell) && safety_only_cell(cell) == class
                })
                .filter_map(|cell| {
                    let mut witnessed = false;
                    let mut reached = false;
                    for (other, seed) in seeds.iter().enumerate() {
                        if other != row && takes_cell(&seed.values, &cell) {
                            reached = true;
                            witnessed |= safety_only(&seed.values) == class;
                        }
                    }
                    let gap = if reached {
                        Gap::Unwitnessed
                    } else {
                        Gap::NotReached
                    };
                    (!witnessed).then_some((cell, gap))
                })
                .collect()
        };
        let missing = |runs: &[Counts]| -> BTreeMap<Vec<&'static str>, Gap> {
            witnesses(profile, runs)
                .missing_pairs()
                .expect("a joint report")
                .into_iter()
                .map(|cell| (cell.values, cell.gap))
                .collect()
        };
        for class in [false, true] {
            let row = (0..seeds.len())
                .find(|row| safety_only(&seeds[*row].values) == class && !alone(*row).is_empty())
                .expect("a row that takes a cell alone in its class");
            let cells = alone(row);
            let without: Vec<Counts> = runs
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != row)
                .map(|(_, run)| run.clone())
                .collect();
            assert_eq!(
                missing(&without),
                cells.iter().cloned().collect(),
                "row {row}"
            );
            let unwitnessed: BTreeMap<_, _> = cells
                .iter()
                .map(|(cell, _)| (cell.clone(), Gap::Unwitnessed))
                .collect();
            let (verdict, other) = if class {
                (LIVENESS_SAFETY_ONLY, LIVENESS_CHECKED)
            } else {
                (LIVENESS_CHECKED, LIVENESS_SAFETY_ONLY)
            };
            let mut swapped = runs.clone();
            assert!(swapped[row].0.remove(verdict).is_some(), "row {row}");
            swapped[row].0.insert(other, 1);
            assert_eq!(missing(&swapped), unwitnessed, "row {row}");
            let mut unsafe_run = runs.clone();
            assert!(
                unsafe_run[row].0.remove(SAFETY_MEASURED).is_some(),
                "row {row}"
            );
            assert_eq!(missing(&unsafe_run), unwitnessed, "row {row}");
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
