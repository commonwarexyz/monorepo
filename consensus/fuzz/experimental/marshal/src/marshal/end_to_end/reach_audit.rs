//! The targets of the marshal `reach_audit` tool
//! (`examples/marshal_reach_audit.rs`,
//! [`commonware_consensus_fuzz_core::reach::audit`]): the required labels of
//! each target, the decoder that records the labels its runner records before
//! the run, and the entry that runs it.
//!
//! Each target decodes its framed input as its fuzz target does: the
//! configuration extensions, the 16-byte fault-plan slot of a compound, crash,
//! clog, slow-link or multi-epoch target, then the runtime tape. Its profile's `prefix_len` is
//! that prefix, so a nonempty input shorter than the prefix and
//! `MIN_TAPE_LEN`, whose missing bytes the decoder fills, counts as short. A
//! decoded input records its modes, the committee and the knob plan its entry
//! arms, the size
//! plan a run without a continuation arms and the fault plans its compound
//! preparation arms, with
//! the runners' own recorders
//! (`record_marshal_disrupter_modes`, `record_disrupter_stack`,
//! `record_marshal_twins_modes`, `record_marshal_scenario_modes`,
//! `record_armed_faults`) in place of the run.
//!
//! The gray-failure and rollback targets decode their unframed input
//! ([`GrayFailureInput`], [`RollbackInput`]) as their entries do
//! ([`gray::decode`], [`rollback::decode`]), so their profiles have no
//! prefix, and record its modes under the plan their entries arm.
//!
//! The disrupter targets carry a joint profile ([`JOINTS`]): a run of one
//! witnesses the cells of the Marshal mode space ([`MARSHAL_MODES`]) it took,
//! with its oracles. The BLS12-381 VRF disrupter target, whose engines elect
//! each leader from the certificate that unlocks its view, has a space of its
//! own ([`VRF_DISRUPTER_MODES`]); the ed25519 disrupter target takes the
//! cells of the deferred disrupter target at `N4F1C3`
//! ([`ED25519_DISRUPTER_MODES`]).

use super::{
    committee, compound,
    framing::{
        FramedCloggedDisrupter, FramedCompoundDisrupter, FramedCrashedDisrupter, FramedInput,
        FramedMultiEpoch, FramedRingCompoundDisrupter, FramedSlowedDisrupter, MarshalClogExt,
        MarshalCompoundExt, MarshalConfigExt, MarshalCrashExt, MarshalFramed, MarshalSlottedFramed,
        MarshalSlowExt,
    },
    gray,
    input::{
        MarshalDisrupterInput, MarshalTwinsInput, NotarizationBlockSplitScenarioInput,
        NotarizationSplitExt,
    },
    invariants::{PREPARE_STAGE, PREPARE_VOTE, PREPARE_WAIT},
    knobs::{self, Stack},
    modes::{self, Variant},
    multi_epoch::{self, MarshalMultiEpochInput},
    release,
    ring::fuzz_marshal_standard_inline_disrupter_ring_compound,
    rollback,
    runner::{
        POST_GST_MEASURED, fuzz_marshal_coding_disrupter, fuzz_marshal_standard_disrupter,
        fuzz_marshal_standard_inline_disrupter,
    },
    scenario::fuzz_marshal_standard_scenarios,
    storage_io,
    twins::{fuzz_marshal_coding_twins, fuzz_marshal_standard_twins},
};
use commonware_consensus_fuzz_core::{
    SimplexBls12381ThresholdVrf, SimplexCertificateMock,
    gray_failure::{self, GrayFailureInput},
    ingress,
    reach::{
        AxisValue, Exclusion, JointAxis, JointProfile, RequiredProfile,
        audit::{Joint, Target},
        decode_input,
        labels::{audit, fault, mode, oracle},
    },
    rollback::RollbackInput,
    simplex::{Simplex, SimplexEd25519},
    sizes,
};

/// The decode-time labels of every profiled target.
const DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_SMALL,
];

/// [`DECODE`] and the fault plans of the compound and multi-epoch targets.
const COMPOUND_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_SMALL,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
    fault::CRASH_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::HETERO_ACTIVE,
    fault::VERIFY_DELAY_ACTIVE,
    fault::CONGESTION_TEMP,
];

/// [`DECODE`] and a crash, which every nonempty input of a crash target arms.
const CRASH_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_SMALL,
    fault::CRASH_ACTIVE,
];

/// [`DECODE`] and clogs.
const CLOG_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_SMALL,
    fault::CLOG_ACTIVE,
];

/// [`DECODE`] and slow links.
const SLOW_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_SMALL,
    fault::SLOW_ACTIVE,
];

/// The knob labels a batch of a standard-stack target that draws a knob plan
/// reaches: liveness-safe engine and production knobs and a changed resolver
/// knob.
const STANDARD_KNOBS: [&str; 3] = [
    fault::KNOBS_SAFE,
    knobs::PRODUCTION_SAFE,
    knobs::RESOLVER_KNOBS,
];

/// [`STANDARD_KNOBS`] and a changed shard knob, on the coding stack.
const CODING_KNOBS: [&str; 4] = [
    fault::KNOBS_SAFE,
    knobs::PRODUCTION_SAFE,
    knobs::RESOLVER_KNOBS,
    knobs::SHARD_KNOBS,
];

/// The labels of `base`, then those of `knobs`.
const fn with_knobs<const N: usize>(
    base: &[&'static str],
    knobs: &[&'static str],
) -> [&'static str; N] {
    assert!(base.len() + knobs.len() == N);
    let mut labels = [""; N];
    let mut at = 0;
    while at < base.len() {
        labels[at] = base[at];
        at += 1;
    }
    while at < N {
        labels[at] = knobs[at - base.len()];
        at += 1;
    }
    labels
}

/// The committee labels a batch of a target whose entry draws its committee
/// reaches beside `N4F1C3`'s ([`committee::arm`]): the sizes of `N5F1C4`,
/// `N6F1C5` and `N7F2C5` and the Byzantine counts of `N4F0C4` and `N7F2C5`.
const COMMITTEE_LABELS: [&str; 5] = [mode::N5, mode::N6, mode::N7, mode::F0, mode::F2];

/// The decode-time labels of the disrupter, compound, multi-epoch, crash,
/// clog and slow-link targets: those of their fault plans and the knob labels
/// of their stack, then, on the targets that draw their committee, the
/// committee labels.
const STANDARD_DISRUPTER_DECODE: [&str; 11] = with_knobs(DECODE, &STANDARD_KNOBS);
const STANDARD_DISRUPTER_COMMITTEE_DECODE: [&str; 16] =
    with_knobs(&STANDARD_DISRUPTER_DECODE, &COMMITTEE_LABELS);
const CODING_DISRUPTER_DECODE: [&str; 17] =
    with_knobs(&with_knobs::<12>(DECODE, &CODING_KNOBS), &COMMITTEE_LABELS);
const STANDARD_COMPOUND_DECODE: [&str; 18] = with_knobs(COMPOUND_DECODE, &STANDARD_KNOBS);
const STANDARD_COMPOUND_COMMITTEE_DECODE: [&str; 23] =
    with_knobs(&STANDARD_COMPOUND_DECODE, &COMMITTEE_LABELS);
const CODING_COMPOUND_DECODE: [&str; 24] = with_knobs(
    &with_knobs::<19>(COMPOUND_DECODE, &CODING_KNOBS),
    &COMMITTEE_LABELS,
);
const STANDARD_CRASH_DECODE: [&str; 17] = with_knobs(
    &with_knobs::<12>(CRASH_DECODE, &STANDARD_KNOBS),
    &COMMITTEE_LABELS,
);
const CODING_CRASH_DECODE: [&str; 18] = with_knobs(
    &with_knobs::<13>(CRASH_DECODE, &CODING_KNOBS),
    &COMMITTEE_LABELS,
);
const STANDARD_CLOG_DECODE: [&str; 17] = with_knobs(
    &with_knobs::<12>(CLOG_DECODE, &STANDARD_KNOBS),
    &COMMITTEE_LABELS,
);
const CODING_CLOG_DECODE: [&str; 18] = with_knobs(
    &with_knobs::<13>(CLOG_DECODE, &CODING_KNOBS),
    &COMMITTEE_LABELS,
);
const STANDARD_SLOW_DECODE: [&str; 17] = with_knobs(
    &with_knobs::<12>(SLOW_DECODE, &STANDARD_KNOBS),
    &COMMITTEE_LABELS,
);

/// The decode-time labels of the scenario target: its three templates and the
/// two forwarding policies at least one input in ten draws.
const SCENARIO_DECODE: &[&str] = &[
    modes::SCENARIO_SPLIT,
    modes::SCENARIO_CONNECTED,
    modes::SCENARIO_PARTITIONED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
];

/// The decode-time labels of the BLS12-381 VRF disrupter target: its dynamic
/// elector runs every input at single-view terms with no lookahead and the
/// `Wait` handoff ([`MarshalDisrupterInput::for_engines`]), with the strategy
/// scopes and forwarding policy of [`DECODE`].
const VRF_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::TERM_1,
    mode::LOOKAHEAD_ZERO,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_SMALL,
];

/// [`VRF_DECODE`] and the knob labels of the standard stack.
const VRF_DISRUPTER_DECODE: [&str; 9] = with_knobs(VRF_DECODE, &STANDARD_KNOBS);

/// The decode-time labels of the inline, deferred and coding rollback
/// targets: their stack, their armed plan and the three forwarding policies
/// their base stream draws.
const INLINE_ROLLBACK_DECODE: &[&str] = &[
    modes::VARIANT_INLINE,
    fault::ROLLBACK_ACTIVE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
];
const DEFERRED_ROLLBACK_DECODE: &[&str] = &[
    modes::VARIANT_DEFERRED,
    fault::ROLLBACK_ACTIVE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
];
const CODING_ROLLBACK_DECODE: &[&str] = &[
    modes::VARIANT_CODING,
    fault::ROLLBACK_ACTIVE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
];

/// The decode-time labels of the deferred and coding gray-failure targets:
/// their stack, their armed plan, and the three handoff decisions, the terms
/// of more than one view, a lookahead inside the term and the three
/// forwarding policies their base stream draws.
const DEFERRED_GRAY_DECODE: &[&str] = &[
    modes::VARIANT_DEFERRED,
    fault::GRAY_FAILURE_ACTIVE,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
];
const CODING_GRAY_DECODE: &[&str] = &[
    modes::VARIANT_CODING,
    fault::GRAY_FAILURE_ACTIVE,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
];

/// The runtime labels of every profiled target.
const EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
];

/// [`EXECUTE`] and a measured post-GST phase, which the disrupter liveness
/// phases record and the Twins post-prefix wait and the multi-epoch phases do
/// not. The crash targets require these labels too: a crash victim's floor
/// or anchor start ([`modes::CRASH_START_FLOOR`], [`modes::E2E_START_ANCHOR`])
/// is recorded but not required, since the run's schedule, not its decoded
/// input, decides whether the victim can join at the finalization it found.
const DISRUPTER_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
    POST_GST_MEASURED,
];

/// [`DISRUPTER_EXECUTE`] and the scheme and elector of the ed25519 disrupter
/// target.
const ED25519_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
    POST_GST_MEASURED,
    modes::SCHEME_ED25519,
    audit::ELECTOR_CYCLIC,
];

/// The runtime labels of the BLS12-381 VRF disrupter target: its safety
/// checks, both liveness verdicts and a measured post-GST phase, with its
/// scheme and its dynamic elector. Its elector never pipelines a handoff, so
/// no honest application answers one.
const VRF_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    oracle::LIVENESS_SAFETY_ONLY,
    POST_GST_MEASURED,
    modes::SCHEME_BLS12381_VRF,
    audit::ELECTOR_DYNAMIC,
];

/// [`DISRUPTER_EXECUTE`] and the label the inline compound entry records once
/// its runner returned.
const INLINE_COMPOUND_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
    POST_GST_MEASURED,
    modes::INLINE_COMPOUND,
];

/// The decode-time labels of the release-restart target: the partition its
/// network takes until GST, connected on the baseline.
const RELEASE_DECODE: &[&str] = &[mode::PARTITION_CONNECTED, mode::PARTITION_STATIC];

/// The runtime labels of the release-restart target: its safety checks, then
/// its liveness check.
const RELEASE_EXECUTE: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];

/// The runtime labels of the deferred and coding rollback targets: their
/// safety checks, their two liveness phases with the check that no validator
/// blocked another, and the answer of the honest applications to the handoff
/// requests of their `Wait` handoff.
const ROLLBACK_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
];

/// [`ROLLBACK_EXECUTE`] and the label the inline rollback entry records once
/// its runner returned.
const INLINE_ROLLBACK_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    modes::INLINE_ROLLBACK,
];

/// The runtime labels of the gray-failure targets: their safety checks, their
/// two liveness phases with the check that no validator blocked another, and
/// the three answers of the honest applications to the handoff requests of
/// the terms, lookaheads and handoffs their inputs draw.
const GRAY_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
];

/// [`EXECUTE`] and the epoch events of the multi-epoch targets.
const MULTI_EPOCH_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
    multi_epoch::PRUNED,
    multi_epoch::HINTED,
];

/// The prefix of a framed disrupter input: its configuration extension.
const DISRUPTER_PREFIX: usize =
    MarshalFramed::<<MarshalDisrupterInput as FramedInput>::Config>::PREFIX_LEN;

/// The prefix of a framed compound disrupter input: its configuration
/// extension and its fault-plan slot.
const COMPOUND_PREFIX: usize = MarshalSlottedFramed::<
    <MarshalDisrupterInput as FramedInput>::Config,
    MarshalCompoundExt,
>::PREFIX_LEN;

/// The prefix of a framed multi-epoch input: its configuration extensions and
/// its fault-plan slot.
const MULTI_EPOCH_PREFIX: usize = MarshalSlottedFramed::<
    <MarshalMultiEpochInput as FramedInput>::Config,
    MarshalCompoundExt,
>::PREFIX_LEN;

/// The prefix of a framed Twins input: its configuration extension.
const TWINS_PREFIX: usize = MarshalFramed::<<MarshalTwinsInput as FramedInput>::Config>::PREFIX_LEN;

/// The prefixes of a framed crash, clog and slow-link disrupter input: its
/// configuration extension and its fault-plan slot.
const CRASH_PREFIX: usize = MarshalSlottedFramed::<
    <MarshalDisrupterInput as FramedInput>::Config,
    MarshalCrashExt,
>::PREFIX_LEN;
const CLOG_PREFIX: usize = MarshalSlottedFramed::<
    <MarshalDisrupterInput as FramedInput>::Config,
    MarshalClogExt,
>::PREFIX_LEN;
const SLOW_PREFIX: usize = MarshalSlottedFramed::<
    <MarshalDisrupterInput as FramedInput>::Config,
    MarshalSlowExt,
>::PREFIX_LEN;

/// The prefix of a scenario input: its configuration extension.
const SCENARIO_PREFIX: usize = NotarizationSplitExt::LEN;

const fn profile(
    target: &'static str,
    prefix_len: usize,
    decode_required: &'static [&'static str],
    execute_required: &'static [&'static str],
    min_liveness_checked_pct: u8,
) -> RequiredProfile {
    RequiredProfile {
        target,
        prefix_len: Some(prefix_len),
        decode_required,
        execute_required,
        min_liveness_checked_pct: Some(min_liveness_checked_pct),
    }
}

/// The profile of a target whose input is unframed: its plan and its base run
/// share its bytes, so it has no prefix.
const fn unframed(
    target: &'static str,
    decode_required: &'static [&'static str],
    execute_required: &'static [&'static str],
    min_liveness_checked_pct: u8,
) -> RequiredProfile {
    RequiredProfile {
        target,
        prefix_len: None,
        decode_required,
        execute_required,
        min_liveness_checked_pct: Some(min_liveness_checked_pct),
    }
}

/// Records the decode-time labels of a disrupter input on the runner of
/// `variant`.
fn decode_disrupter(data: &[u8], variant: Variant) {
    if let Some(input) = decode_input::<MarshalDisrupterInput>(data) {
        record_entry(input, variant);
    }
}

/// The knob stack of the runner of `variant`.
const fn stack(variant: Variant) -> Stack {
    match variant {
        Variant::Deferred | Variant::Inline => Stack::Standard,
        Variant::Coding => Stack::Coding,
    }
}

/// [`record_run`] of `input` under the committee and the knob plan the entry
/// of `variant` arms over it ([`committee::arm`], [`knobs::arm`]).
fn record_entry(mut input: MarshalDisrupterInput, variant: Variant) {
    let _committee = committee::arm::<SimplexCertificateMock>(&mut input);
    let _knobs = knobs::arm(&input, stack(variant));
    record_run(input, variant);
}

/// Records the decode-time labels of a disrupter run of `input` on
/// `variant`, with the size plan a run without a continuation arms over its
/// runtime tape and the storage plan a run off hosts arms over its bytes.
fn record_disrupter(input: &MarshalDisrupterInput, variant: Variant) {
    record_disrupter_on::<SimplexCertificateMock>(input, variant);
}

/// [`record_disrupter`] on the engines of `P`, which run the input as
/// [`MarshalDisrupterInput::for_engines`] gives it.
fn record_disrupter_on<P: Simplex>(input: &MarshalDisrupterInput, variant: Variant) {
    let input = input.clone().for_engines::<P>();
    let _sizes = sizes::arm(&input.raw_bytes);
    let _storage_io = storage_io::arm(&input.raw_bytes);
    modes::record_marshal_disrupter_modes(&input);
    modes::record_disrupter_stack::<P>(variant);
    modes::record_armed_faults();
}

/// Records the decode-time labels of a disrupter input on the deferred
/// runner over the engines of `P`, under the knob plan its entry arms over
/// it ([`knobs::arm`]).
fn decode_disrupter_on<P: Simplex>(data: &[u8]) {
    if let Some(input) = decode_input::<MarshalDisrupterInput>(data) {
        let _knobs = knobs::arm(&input, Stack::Standard);
        record_disrupter_on::<P>(&input, Variant::Deferred);
    }
}

/// [`record_disrupter`] of `input` as the runner of `variant` runs it: the
/// coding runner forges heights, so it runs the input forged
/// ([`MarshalDisrupterInput::forge`]).
fn record_run(input: MarshalDisrupterInput, variant: Variant) {
    let input = if variant == Variant::Coding {
        input.forge()
    } else {
        input
    };
    record_disrupter(&input, variant);
}

/// Records the decode-time labels of a compound input, decoded as its target
/// decodes it ([`FramedCompoundDisrupter`]), on the runner of `variant`.
fn decode_compound(data: &[u8], variant: Variant) {
    if let Some(framed) = decode_input::<FramedCompoundDisrupter>(data) {
        let mut envelope = framed.into_inner();
        let _committee = committee::arm::<SimplexCertificateMock>(&mut envelope.inner);
        let _knobs = knobs::arm(&envelope.inner, stack(variant));
        let envelope = if variant == Variant::Coding {
            compound::forged(envelope)
        } else {
            envelope
        };
        let _ = compound::run(envelope, |input| record_run(input, variant));
    }
}

/// Records the decode-time labels of a ring compound input, decoded as its
/// target decodes it ([`FramedRingCompoundDisrupter`]), on the runner of
/// `variant`: the ring runner runs the input's disrupter input.
fn decode_ring_compound(data: &[u8], variant: Variant) {
    if let Some(framed) = decode_input::<FramedRingCompoundDisrupter>(data) {
        let envelope = framed.into_inner();
        let _knobs = knobs::arm(&envelope.inner.base, stack(variant));
        let _ = compound::run_with(
            envelope,
            |input| &mut input.base,
            |input| record_run(input.base, variant),
        );
    }
}

/// Records the decode-time labels of a crash input under its crash and its
/// drawn start, armed as the crash targets arm them (`run_with_starts`), on
/// the runner of `variant`.
fn decode_crash(data: &[u8], variant: Variant) {
    if let Some(framed) = decode_input::<FramedCrashedDisrupter>(data) {
        framed
            .into_inner()
            .run_with_starts(|input| record_entry(input, variant));
    }
}

/// Records the decode-time labels of a clogged input under its clogs, on the
/// runner of `variant`.
fn decode_clog(data: &[u8], variant: Variant) {
    if let Some(framed) = decode_input::<FramedCloggedDisrupter>(data) {
        framed
            .into_inner()
            .run(|input| record_entry(input, variant));
    }
}

/// Records the decode-time labels of a slowed input under its slow links, on
/// the runner of `variant`.
fn decode_slow(data: &[u8], variant: Variant) {
    if let Some(framed) = decode_input::<FramedSlowedDisrupter>(data) {
        framed
            .into_inner()
            .run(|input| record_entry(input, variant));
    }
}

/// Records the decode-time labels of a scenario input.
fn decode_scenario(data: &[u8]) {
    if let Some(input) = decode_input::<NotarizationBlockSplitScenarioInput>(data) {
        modes::record_marshal_scenario_modes(&input);
    }
}

/// Records the decode-time labels of a rollback input, decoded as its target
/// decodes it ([`RollbackInput`]), on the runner of `variant`, with its plan
/// armed as the run arms it.
fn decode_rollback(data: &[u8], variant: Variant) {
    if let Some(input) = decode_input::<RollbackInput>(data) {
        let (input, plan) = rollback::decode(&input);
        commonware_consensus_fuzz_core::rollback::run(plan, || record_run(input, variant));
    }
}

/// Records the decode-time labels of a gray-failure input, decoded as its
/// target decodes it ([`GrayFailureInput`]), on the runner of `variant`, with
/// its plan armed as the run arms it. Its knobs record no label.
fn decode_gray(data: &[u8], variant: Variant) {
    if let Some(input) = decode_input::<GrayFailureInput>(data) {
        let (input, plan, _knobs) = gray::decode(&input);
        gray_failure::run(plan, || record_run(input, variant));
    }
}

/// Records the decode-time labels of a multi-epoch input, decoded as its
/// target decodes it ([`FramedMultiEpoch`]), on the runner of `variant`; the
/// coding entry forges the disrupter input first ([`multi_epoch::forged`]).
/// Its entry also moves a pruning
/// run's budget to safety only after the preparation, before it asks for the
/// congestion plan. That arms no other plan, and the budget grants a
/// temporary congestion plan in either phase.
fn decode_multi_epoch(data: &[u8], variant: Variant) {
    if let Some(framed) = decode_input::<FramedMultiEpoch>(data) {
        let mut envelope = framed.into_inner();
        let _committee = committee::arm::<SimplexCertificateMock>(&mut envelope.inner.base);
        let _knobs = knobs::arm(&envelope.inner.base, stack(variant));
        let envelope = if variant == Variant::Coding {
            multi_epoch::forged(envelope)
        } else {
            envelope
        };
        let _ = compound::run_with(
            envelope,
            |input| &mut input.base,
            |input| {
                let _sizes = sizes::arm(&input.base.raw_bytes);
                let _storage_io = storage_io::arm(&input.base.raw_bytes);
                modes::record_marshal_disrupter_modes(&input.base);
                modes::record_disrupter_stack::<SimplexCertificateMock>(variant);
                modes::record_multi_epoch(&input);
                modes::record_armed_faults();
            },
        );
    }
}

/// Records the decode-time labels of a Twins input.
fn decode_twins(data: &[u8]) {
    if let Some(input) = decode_input::<MarshalTwinsInput>(data) {
        let _sizes = sizes::arm(&input.raw_bytes);
        modes::record_marshal_twins_modes(&input);
        modes::record_armed_faults();
    }
}

/// Every target the marshal `reach_audit` tool knows.
pub const TARGETS: [Target; 27] = [
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
            DISRUPTER_PREFIX,
            &STANDARD_DISRUPTER_COMMITTEE_DECODE,
            DISRUPTER_EXECUTE,
            30,
        ),
        decode: |data| decode_disrupter(data, Variant::Deferred),
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_bls12381_vrf_disrupter",
            DISRUPTER_PREFIX,
            &VRF_DISRUPTER_DECODE,
            VRF_EXECUTE,
            15,
        ),
        decode: decode_disrupter_on::<SimplexBls12381ThresholdVrf>,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_standard_disrupter::<SimplexBls12381ThresholdVrf>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_ed25519_disrupter",
            DISRUPTER_PREFIX,
            &STANDARD_DISRUPTER_DECODE,
            ED25519_EXECUTE,
            25,
        ),
        decode: decode_disrupter_on::<SimplexEd25519>,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_standard_disrupter::<SimplexEd25519>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_compound",
            COMPOUND_PREFIX,
            &STANDARD_COMPOUND_COMMITTEE_DECODE,
            DISRUPTER_EXECUTE,
            15,
        ),
        decode: |data| decode_compound(data, Variant::Deferred),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCompoundDisrupter>(data) {
                let _ = compound::fuzz_marshal_standard_compound::<SimplexCertificateMock>(
                    framed.into_inner(),
                );
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
            MULTI_EPOCH_PREFIX,
            &STANDARD_COMPOUND_COMMITTEE_DECODE,
            MULTI_EPOCH_EXECUTE,
            1,
        ),
        decode: |data| decode_multi_epoch(data, Variant::Deferred),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedMultiEpoch>(data) {
                let _ = multi_epoch::fuzz_marshal_standard_multi_epoch::<SimplexCertificateMock>(
                    framed.into_inner(),
                );
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_coding_cert_mock_multi_epoch",
            MULTI_EPOCH_PREFIX,
            &CODING_COMPOUND_DECODE,
            MULTI_EPOCH_EXECUTE,
            1,
        ),
        decode: |data| decode_multi_epoch(data, Variant::Coding),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedMultiEpoch>(data) {
                let _ = multi_epoch::fuzz_marshal_coding_multi_epoch::<SimplexCertificateMock>(
                    framed.into_inner(),
                );
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_coding_cert_mock_disrupter",
            DISRUPTER_PREFIX,
            &CODING_DISRUPTER_DECODE,
            DISRUPTER_EXECUTE,
            15,
        ),
        decode: |data| decode_disrupter(data, Variant::Coding),
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_coding_cert_mock_compound",
            COMPOUND_PREFIX,
            &CODING_COMPOUND_DECODE,
            DISRUPTER_EXECUTE,
            10,
        ),
        decode: |data| decode_compound(data, Variant::Coding),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCompoundDisrupter>(data) {
                let _ = compound::fuzz_marshal_coding_compound::<SimplexCertificateMock>(
                    framed.into_inner(),
                );
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_app_cert_mock_twins",
            TWINS_PREFIX,
            DECODE,
            EXECUTE,
            80,
        ),
        decode: decode_twins,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_standard_twins(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_inline_cert_mock_disrupter",
            DISRUPTER_PREFIX,
            &STANDARD_DISRUPTER_COMMITTEE_DECODE,
            DISRUPTER_EXECUTE,
            25,
        ),
        decode: |data| decode_disrupter(data, Variant::Inline),
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_crash",
            CRASH_PREFIX,
            &STANDARD_CRASH_DECODE,
            DISRUPTER_EXECUTE,
            20,
        ),
        decode: |data| decode_crash(data, Variant::Deferred),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCrashedDisrupter>(data) {
                framed
                    .into_inner()
                    .run_with_starts(fuzz_marshal_standard_disrupter::<SimplexCertificateMock>);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
            CRASH_PREFIX,
            &STANDARD_CRASH_DECODE,
            DISRUPTER_EXECUTE,
            20,
        ),
        decode: |data| decode_crash(data, Variant::Inline),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCrashedDisrupter>(data) {
                framed.into_inner().run_with_starts(
                    fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>,
                );
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_coding_cert_mock_disrupter_crash",
            CRASH_PREFIX,
            &CODING_CRASH_DECODE,
            DISRUPTER_EXECUTE,
            15,
        ),
        decode: |data| decode_crash(data, Variant::Coding),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCrashedDisrupter>(data) {
                framed
                    .into_inner()
                    .run_with_starts(fuzz_marshal_coding_disrupter::<SimplexCertificateMock>);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_clog",
            CLOG_PREFIX,
            &STANDARD_CLOG_DECODE,
            DISRUPTER_EXECUTE,
            25,
        ),
        decode: |data| decode_clog(data, Variant::Deferred),
        // As its fuzz target, the run checks RD-2 (`ingress::checked`).
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCloggedDisrupter>(data) {
                ingress::checked(|| {
                    framed
                        .into_inner()
                        .run(fuzz_marshal_standard_disrupter::<SimplexCertificateMock>);
                });
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_coding_cert_mock_disrupter_clog",
            CLOG_PREFIX,
            &CODING_CLOG_DECODE,
            DISRUPTER_EXECUTE,
            25,
        ),
        decode: |data| decode_clog(data, Variant::Coding),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCloggedDisrupter>(data) {
                framed
                    .into_inner()
                    .run(fuzz_marshal_coding_disrupter::<SimplexCertificateMock>);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_slow",
            SLOW_PREFIX,
            &STANDARD_SLOW_DECODE,
            DISRUPTER_EXECUTE,
            25,
        ),
        decode: |data| decode_slow(data, Variant::Deferred),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedSlowedDisrupter>(data) {
                framed
                    .into_inner()
                    .run(fuzz_marshal_standard_disrupter::<SimplexCertificateMock>);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_inline_cert_mock_disrupter_slow",
            SLOW_PREFIX,
            &STANDARD_SLOW_DECODE,
            DISRUPTER_EXECUTE,
            20,
        ),
        decode: |data| decode_slow(data, Variant::Inline),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedSlowedDisrupter>(data) {
                framed
                    .into_inner()
                    .run(fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound",
            COMPOUND_PREFIX,
            &STANDARD_COMPOUND_DECODE,
            DISRUPTER_EXECUTE,
            5,
        ),
        decode: |data| decode_ring_compound(data, Variant::Inline),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedRingCompoundDisrupter>(data) {
                let _ = fuzz_marshal_standard_inline_disrupter_ring_compound::<
                    SimplexCertificateMock,
                >(framed.into_inner());
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_inline_cert_mock_compound",
            COMPOUND_PREFIX,
            &STANDARD_COMPOUND_COMMITTEE_DECODE,
            INLINE_COMPOUND_EXECUTE,
            10,
        ),
        decode: |data| decode_compound(data, Variant::Inline),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCompoundDisrupter>(data) {
                let _ = compound::fuzz_marshal_standard_inline_compound::<SimplexCertificateMock>(
                    framed.into_inner(),
                );
            }
        },
    },
    Target {
        profile: unframed(
            "exp_marshal_e2e_standard_inline_cert_mock_rollback",
            INLINE_ROLLBACK_DECODE,
            INLINE_ROLLBACK_EXECUTE,
            90,
        ),
        decode: |data| decode_rollback(data, Variant::Inline),
        execute: |data| {
            if let Some(input) = decode_input::<RollbackInput>(data) {
                rollback::fuzz_marshal_standard_inline_rollback::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: unframed(
            "exp_marshal_e2e_standard_deferred_cert_mock_rollback",
            DEFERRED_ROLLBACK_DECODE,
            ROLLBACK_EXECUTE,
            90,
        ),
        decode: |data| decode_rollback(data, Variant::Deferred),
        execute: |data| {
            if let Some(input) = decode_input::<RollbackInput>(data) {
                rollback::fuzz_marshal_standard_rollback::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: unframed(
            "exp_marshal_e2e_coding_cert_mock_rollback",
            CODING_ROLLBACK_DECODE,
            ROLLBACK_EXECUTE,
            90,
        ),
        decode: |data| decode_rollback(data, Variant::Coding),
        execute: |data| {
            if let Some(input) = decode_input::<RollbackInput>(data) {
                rollback::fuzz_marshal_coding_rollback::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: unframed(
            "exp_marshal_e2e_standard_deferred_cert_mock_gray_failure",
            DEFERRED_GRAY_DECODE,
            GRAY_EXECUTE,
            90,
        ),
        decode: |data| decode_gray(data, Variant::Deferred),
        execute: |data| {
            if let Some(input) = decode_input::<GrayFailureInput>(data) {
                gray::fuzz_marshal_standard_gray_failure::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: unframed(
            "exp_marshal_e2e_coding_cert_mock_gray_failure",
            CODING_GRAY_DECODE,
            GRAY_EXECUTE,
            90,
        ),
        decode: |data| decode_gray(data, Variant::Coding),
        execute: |data| {
            if let Some(input) = decode_input::<GrayFailureInput>(data) {
                gray::fuzz_marshal_coding_gray_failure::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_coding_app_cert_mock_twins",
            TWINS_PREFIX,
            DECODE,
            EXECUTE,
            85,
        ),
        decode: decode_twins,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_coding_twins::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_scenarios",
            SCENARIO_PREFIX,
            SCENARIO_DECODE,
            &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED],
            65,
        ),
        decode: decode_scenario,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_standard_scenarios::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        // The input is unframed: the network faults until GST, then the
        // runtime tape.
        profile: RequiredProfile {
            target: "exp_marshal_e2e_standard_deferred_ed25519_release_restart",
            prefix_len: None,
            decode_required: RELEASE_DECODE,
            execute_required: RELEASE_EXECUTE,
            min_liveness_checked_pct: Some(90),
        },
        decode: |data| {
            if let Some(input) = decode_input(data) {
                commonware_consensus_fuzz_core::release::record_modes(&input);
            }
        },
        execute: |data| {
            if let Some(input) = decode_input(data) {
                release::fuzz(input);
            }
        },
    },
];

const fn when(name: &'static str, all: &'static [&'static str]) -> AxisValue {
    AxisValue {
        name,
        all,
        any: &[],
        none: &[],
        safety_only: false,
    }
}

/// A fault family: a run takes it when it reached `all` and none of the
/// labels of the other families it may not run with.
const fn family(
    name: &'static str,
    all: &'static [&'static str],
    none: &'static [&'static str],
) -> AxisValue {
    AxisValue {
        name,
        all,
        any: &[],
        none,
        safety_only: false,
    }
}

const fn exclusion(first: &AxisValue, second: &AxisValue, reason: &'static str) -> Exclusion {
    Exclusion {
        first: first.name,
        second: second.name,
        reason,
    }
}

/// The deferred standard marshal.
pub const DEFERRED: AxisValue = when("deferred", &[modes::VARIANT_DEFERRED]);
/// The inline standard marshal.
pub const INLINE: AxisValue = when("inline", &[modes::VARIANT_INLINE]);
/// The coding marshal.
pub const CODING: AxisValue = when("coding", &[modes::VARIANT_CODING]);
/// Honest applications that accept every block.
pub const ALWAYS_ACCEPT: AxisValue = when("always_accept", &[modes::APPLICATION_ACCEPT]);
/// Honest applications that may omit proposals, delay verification or reject
/// blocks before GST. Every such run checks safety only.
pub const FAULTY: AxisValue = AxisValue {
    name: "faulty",
    all: &[modes::APPLICATION_FAULTY],
    any: &[],
    none: &[],
    safety_only: true,
};
/// Four validators, one of them Byzantine: the committee of every Marshal run
/// whose entry draws none.
pub const N4F1C3: AxisValue = when("n4f1c3", &[mode::N4, mode::F1]);
/// Four honest validators.
pub const N4F0C4: AxisValue = when("n4f0c4", &[mode::N4, mode::F0]);
/// Five validators, one of them Byzantine.
pub const N5F1C4: AxisValue = when("n5f1c4", &[mode::N5, mode::F1]);
/// Six validators, one of them Byzantine.
pub const N6F1C5: AxisValue = when("n6f1c5", &[mode::N6, mode::F1]);
/// Seven validators, two of them Byzantine.
pub const N7F2C5: AxisValue = when("n7f2c5", &[mode::N7, mode::F2]);
/// A cyclic elector, the round robin of every Marshal run but those of the
/// BLS12-381 VRF disrupter target.
pub const ROUND_ROBIN: AxisValue = when("round_robin", &[audit::ELECTOR_CYCLIC]);
/// The dynamic elector of the BLS12-381 VRF disrupter target, which derives
/// each leader from the certificate that unlocks its view.
pub const DYNAMIC: AxisValue = when("dynamic", &[audit::ELECTOR_DYNAMIC]);
/// The labels of the fault plans a compound preparation draws beside its
/// clogs, slow links and crash.
const COMPOUND_EXTRAS: [&str; 6] = [
    fault::CONGESTION_TEMP,
    fault::CONGESTION_PERSIST,
    fault::HETERO_ACTIVE,
    fault::VERIFY_DELAY_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::CHANNEL_CUT_PERSIST,
];

/// The labels of a run whose engine or production knobs are aggressive: it
/// checks safety only, so it takes no fault family.
const AGGRESSIVE_KNOBS: [&str; 2] = [fault::KNOBS_AGGRESSIVE, knobs::PRODUCTION_AGGRESSIVE];

/// The labels a run of a network family takes none of: the fault plans, the
/// compound extras, a multi-epoch run and aggressive knobs.
const NOT_NETWORK: [&str; 12] = [
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
    fault::CRASH_ACTIVE,
    COMPOUND_EXTRAS[0],
    COMPOUND_EXTRAS[1],
    COMPOUND_EXTRAS[2],
    COMPOUND_EXTRAS[3],
    COMPOUND_EXTRAS[4],
    COMPOUND_EXTRAS[5],
    modes::MULTI_EPOCH_RUN,
    AGGRESSIVE_KNOBS[0],
    AGGRESSIVE_KNOBS[1],
];

/// The labels a run of a connected network takes none of: degraded links
/// and [`NOT_NETWORK`].
const NOT_CONNECTED: [&str; 13] = [
    mode::DEGRADED_ACTIVE,
    NOT_NETWORK[0],
    NOT_NETWORK[1],
    NOT_NETWORK[2],
    NOT_NETWORK[3],
    NOT_NETWORK[4],
    NOT_NETWORK[5],
    NOT_NETWORK[6],
    NOT_NETWORK[7],
    NOT_NETWORK[8],
    NOT_NETWORK[9],
    NOT_NETWORK[10],
    NOT_NETWORK[11],
];

/// A connected network without another fault of the axis.
pub const CONNECTED: AxisValue = family("connected", &[mode::PARTITION_CONNECTED], &NOT_CONNECTED);
/// A static partition that heals at GST.
pub const STATIC_PARTITION: AxisValue =
    family("static_partition", &[mode::PARTITION_STATIC], &NOT_NETWORK);
/// Degraded links to one honest validator.
pub const DEGRADED: AxisValue = family("degraded", &[mode::DEGRADED_ACTIVE], &NOT_NETWORK);
/// Clogs alone.
pub const CLOG: AxisValue = family(
    "clog",
    &[fault::CLOG_ACTIVE],
    &[
        fault::SLOW_ACTIVE,
        fault::CRASH_ACTIVE,
        COMPOUND_EXTRAS[0],
        COMPOUND_EXTRAS[1],
        COMPOUND_EXTRAS[2],
        COMPOUND_EXTRAS[3],
        COMPOUND_EXTRAS[4],
        COMPOUND_EXTRAS[5],
        modes::MULTI_EPOCH_RUN,
        AGGRESSIVE_KNOBS[0],
        AGGRESSIVE_KNOBS[1],
    ],
);
/// Slow links alone.
pub const SLOW: AxisValue = family(
    "slow",
    &[fault::SLOW_ACTIVE],
    &[
        fault::CLOG_ACTIVE,
        fault::CRASH_ACTIVE,
        COMPOUND_EXTRAS[0],
        COMPOUND_EXTRAS[1],
        COMPOUND_EXTRAS[2],
        COMPOUND_EXTRAS[3],
        COMPOUND_EXTRAS[4],
        COMPOUND_EXTRAS[5],
        modes::MULTI_EPOCH_RUN,
        AGGRESSIVE_KNOBS[0],
        AGGRESSIVE_KNOBS[1],
    ],
);
/// A crash of one honest node behind a cut, and its restart, on storage
/// without faults.
pub const CRASH: AxisValue = family(
    "crash",
    &[fault::CRASH_ACTIVE],
    &[
        fault::CLOG_ACTIVE,
        fault::SLOW_ACTIVE,
        fault::STORAGE_IO_ACTIVE,
        COMPOUND_EXTRAS[0],
        COMPOUND_EXTRAS[1],
        COMPOUND_EXTRAS[2],
        COMPOUND_EXTRAS[3],
        COMPOUND_EXTRAS[4],
        COMPOUND_EXTRAS[5],
        modes::MULTI_EPOCH_RUN,
        AGGRESSIVE_KNOBS[0],
        AGGRESSIVE_KNOBS[1],
    ],
);
/// A crash with storage faults on the victim's storage, which Marshal runs
/// only with a crash. A flip checks safety only when it changed the victim's
/// storage, which the run decides, so a run with one takes no family.
pub const STORAGE_IO: AxisValue = family(
    "storage_io",
    &[fault::CRASH_ACTIVE, fault::STORAGE_IO_ACTIVE],
    &[
        fault::STORAGE_IO_BITFLIP,
        fault::CLOG_ACTIVE,
        fault::SLOW_ACTIVE,
        COMPOUND_EXTRAS[0],
        COMPOUND_EXTRAS[1],
        COMPOUND_EXTRAS[2],
        COMPOUND_EXTRAS[3],
        COMPOUND_EXTRAS[4],
        COMPOUND_EXTRAS[5],
        modes::MULTI_EPOCH_RUN,
        AGGRESSIVE_KNOBS[0],
        AGGRESSIVE_KNOBS[1],
    ],
);
/// Temporary congestion on a compound run, without another compound extra.
pub const CONGESTION: AxisValue = family(
    "congestion",
    &[fault::CONGESTION_TEMP],
    &[
        fault::STORAGE_IO_BITFLIP,
        fault::HETERO_ACTIVE,
        fault::VERIFY_DELAY_ACTIVE,
        fault::CHANNEL_CUT_TEMP,
        fault::CHANNEL_CUT_PERSIST,
        modes::MULTI_EPOCH_RUN,
        AGGRESSIVE_KNOBS[0],
        AGGRESSIVE_KNOBS[1],
    ],
);
/// Liveness-safe heterogeneous engine settings or a slow verification on a
/// compound run, without another compound extra.
pub const HETERO: AxisValue = AxisValue {
    name: "hetero",
    all: &[],
    any: &[fault::HETERO_ACTIVE, fault::VERIFY_DELAY_ACTIVE],
    none: &[
        fault::STORAGE_IO_BITFLIP,
        modes::HETERO_AGGRESSIVE,
        fault::CONGESTION_TEMP,
        fault::CONGESTION_PERSIST,
        fault::CHANNEL_CUT_TEMP,
        fault::CHANNEL_CUT_PERSIST,
        modes::MULTI_EPOCH_RUN,
        AGGRESSIVE_KNOBS[0],
        AGGRESSIVE_KNOBS[1],
    ],
    safety_only: false,
};
/// A temporary channel cut on a compound run, without another compound extra.
pub const CHANNEL_CUT: AxisValue = family(
    "channel_cut",
    &[fault::CHANNEL_CUT_TEMP],
    &[
        fault::STORAGE_IO_BITFLIP,
        fault::CONGESTION_TEMP,
        fault::CONGESTION_PERSIST,
        fault::HETERO_ACTIVE,
        fault::VERIFY_DELAY_ACTIVE,
        modes::MULTI_EPOCH_RUN,
        AGGRESSIVE_KNOBS[0],
        AGGRESSIVE_KNOBS[1],
    ],
);
/// A multi-epoch run that keeps its completed epochs, without a fault that
/// makes it safety-only.
pub const MULTI_EPOCH: AxisValue = family(
    "multi_epoch",
    &[modes::MULTI_EPOCH_RUN],
    &[
        fault::STORAGE_IO_BITFLIP,
        modes::MULTI_EPOCH_PRUNING,
        modes::HETERO_AGGRESSIVE,
        fault::CONGESTION_PERSIST,
        fault::CHANNEL_CUT_PERSIST,
        AGGRESSIVE_KNOBS[0],
        AGGRESSIVE_KNOBS[1],
    ],
);
/// Single-view terms.
pub const TERM_1: AxisValue = when("term_1", &[mode::TERM_1]);
/// Terms of more than one view.
pub const TERM_MULTI: AxisValue = when("term_multi", &[mode::TERM_MULTI]);
/// The handoff decisions.
pub const HANDOFF_WAIT: AxisValue = when("handoff_wait", &[mode::HANDOFF_WAIT]);
pub const HANDOFF_STAGE: AxisValue = when("handoff_stage", &[mode::HANDOFF_STAGE]);
pub const HANDOFF_VOTE: AxisValue = when("handoff_vote", &[mode::HANDOFF_VOTE]);

const APPLICATION: JointAxis = JointAxis {
    name: "application",
    values: &[ALWAYS_ACCEPT, FAULTY],
};
/// The committees of a target whose entry draws its committee
/// ([`committee::arm`]).
const COMMITTEE: JointAxis = JointAxis {
    name: "committee",
    values: &[N4F1C3, N4F0C4, N5F1C4, N6F1C5, N7F2C5],
};
/// The committee of a target whose entry draws none.
const PINNED_COMMITTEE: JointAxis = JointAxis {
    name: "committee",
    values: &[N4F1C3],
};
const ELECTOR: JointAxis = JointAxis {
    name: "elector",
    values: &[ROUND_ROBIN],
};
const TERM: JointAxis = JointAxis {
    name: "term",
    values: &[TERM_1, TERM_MULTI],
};
const HANDOFF: JointAxis = JointAxis {
    name: "handoff",
    values: &[HANDOFF_WAIT, HANDOFF_STAGE, HANDOFF_VOTE],
};

/// The fault families no Marshal target runs on a variant.
const NO_TARGET_EXCLUSIONS: &[Exclusion] = &[exclusion(
    &INLINE,
    &MULTI_EPOCH,
    "only the deferred and coding marshals run multi-epoch",
)];

/// The fault families of a compound run: its plans alone or one compound
/// extra over them.
macro_rules! compound_families {
    () => {
        [
            CLOG,
            SLOW,
            CRASH,
            STORAGE_IO,
            CONGESTION,
            HETERO,
            CHANNEL_CUT,
        ]
    };
}

/// A witness of a cell of liveness-checked values ran the end-of-run safety
/// checks and checked progress after GST.
const WITNESS: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];

/// A witness of a cell with a safety-only value ([`FAULTY`]) ran the
/// end-of-run safety checks under a safety-only heal.
const SAFETY_ONLY_WITNESS: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_SAFETY_ONLY];

/// The runs of each cell by liveness verdict, those whose honest applications
/// answered a handoff request with `Stage` or `Vote`, and those with a
/// measured post-GST phase.
const SHOWN: &[&str] = &[
    oracle::LIVENESS_CHECKED,
    oracle::LIVENESS_SAFETY_ONLY,
    PREPARE_STAGE,
    PREPARE_VOTE,
    POST_GST_MEASURED,
];

/// The joint profile of the variants `variants` and the array of fault
/// families `faults`, with the exclusions `excluded`, named `name`, over the
/// drawn committees ([`COMMITTEE`]) or the committee axis `committee`.
macro_rules! marshal_modes {
    ($name:literal, [$($variant:expr),+], $faults:expr, $excluded:expr) => {
        marshal_modes!($name, [$($variant),+], $faults, $excluded, COMMITTEE)
    };
    ($name:literal, [$($variant:expr),+], $faults:expr, $excluded:expr, $committee:expr) => {
        JointProfile {
            name: $name,
            axes: &[
                JointAxis {
                    name: "variant",
                    values: &[$($variant),+],
                },
                APPLICATION,
                $committee,
                ELECTOR,
                JointAxis {
                    name: "fault",
                    values: &$faults,
                },
                TERM,
                HANDOFF,
            ],
            excluded: $excluded,
            extra: &[],
            oracle: WITNESS,
            safety_only_oracle: SAFETY_ONLY_WITNESS,
            shown: SHOWN,
        }
    };
}

/// The Marshal mode space of the disrupter runs: the deferred, inline and
/// coding marshals, the always-accepting and the faulty application, the
/// committees the certificate-mock entries draw (`N4F1C3`, `N4F0C4`,
/// `N5F1C4`, `N6F1C5` and `N7F2C5`) and the round-robin elector (the only one
/// these targets run; the BLS12-381 VRF disrupter target has a space of its
/// own, [`VRF_DISRUPTER_MODES`]), the fault families (a connected network, a static partition,
/// degraded links, clogs, slow links, a crash, a crash with storage faults,
/// congestion, heterogeneous settings, a channel cut and a multi-epoch run),
/// single-view and longer terms, and the three handoff decisions. The inline
/// marshal runs no multi-epoch target. A faulty application makes a run
/// safety-only, so its cells take safety-only witnesses and every other cell
/// a run that checked progress. Gray-failure and rollback runs are not in the
/// space: no joint profile names their targets, whose four validators are
/// honest and whose decoders fix the application; the rollback decoder also
/// fixes single-view terms, no lookahead and handoff `Wait`, which the
/// gray-failure decoder draws.
pub static MARSHAL_MODES: JointProfile = marshal_modes!(
    "marshal_modes",
    [DEFERRED, INLINE, CODING],
    [
        CONNECTED,
        STATIC_PARTITION,
        DEGRADED,
        CLOG,
        SLOW,
        CRASH,
        STORAGE_IO,
        CONGESTION,
        HETERO,
        CHANNEL_CUT,
        MULTI_EPOCH
    ],
    NO_TARGET_EXCLUSIONS
);

/// [`MARSHAL_MODES`] at `N4F1C3` alone: the mode space of a run whose entry
/// draws no committee, or of a test that forces `N4F1C3`
/// ([`committee::force`]).
#[cfg(test)]
pub(crate) static MARSHAL_N4F1C3_MODES: JointProfile = marshal_modes!(
    "marshal_modes_n4f1c3",
    [DEFERRED, INLINE, CODING],
    [
        CONNECTED,
        STATIC_PARTITION,
        DEGRADED,
        CLOG,
        SLOW,
        CRASH,
        STORAGE_IO,
        CONGESTION,
        HETERO,
        CHANNEL_CUT,
        MULTI_EPOCH
    ],
    NO_TARGET_EXCLUSIONS,
    PINNED_COMMITTEE
);

/// The cells of [`MARSHAL_MODES`] each disrupter target takes: its variant,
/// the fault families it runs and, on a target whose entry draws none, the
/// `N4F1C3` committee alone.
pub static DEFERRED_MODES: JointProfile = marshal_modes!(
    "marshal_modes_deferred",
    [DEFERRED],
    [CONNECTED, STATIC_PARTITION, DEGRADED],
    &[]
);
/// The cells of [`DEFERRED_MODES`] at `N4F1C3`, which the production ed25519
/// scheme runs.
pub static ED25519_DISRUPTER_MODES: JointProfile = marshal_modes!(
    "marshal_modes_ed25519_disrupter",
    [DEFERRED],
    [CONNECTED, STATIC_PARTITION, DEGRADED],
    &[],
    PINNED_COMMITTEE
);
pub static INLINE_MODES: JointProfile = marshal_modes!(
    "marshal_modes_inline",
    [INLINE],
    [CONNECTED, STATIC_PARTITION, DEGRADED],
    &[]
);
pub static CODING_MODES: JointProfile = marshal_modes!(
    "marshal_modes_coding",
    [CODING],
    [CONNECTED, STATIC_PARTITION, DEGRADED],
    &[]
);
pub static DEFERRED_CRASH_MODES: JointProfile = marshal_modes!(
    "marshal_modes_deferred_crash",
    [DEFERRED],
    [CRASH, STORAGE_IO],
    &[]
);
pub static INLINE_CRASH_MODES: JointProfile = marshal_modes!(
    "marshal_modes_inline_crash",
    [INLINE],
    [CRASH, STORAGE_IO],
    &[]
);
pub static CODING_CRASH_MODES: JointProfile = marshal_modes!(
    "marshal_modes_coding_crash",
    [CODING],
    [CRASH, STORAGE_IO],
    &[]
);
pub static DEFERRED_COMPOUND_MODES: JointProfile = marshal_modes!(
    "marshal_modes_deferred_compound",
    [DEFERRED],
    compound_families!(),
    &[]
);
pub static CODING_COMPOUND_MODES: JointProfile = marshal_modes!(
    "marshal_modes_coding_compound",
    [CODING],
    compound_families!(),
    &[]
);
pub static INLINE_COMPOUND_MODES: JointProfile = marshal_modes!(
    "marshal_modes_inline_compound",
    [INLINE],
    compound_families!(),
    &[]
);
pub static INLINE_RING_COMPOUND_MODES: JointProfile = marshal_modes!(
    "marshal_modes_inline_ring_compound",
    [INLINE],
    compound_families!(),
    &[],
    PINNED_COMMITTEE
);
pub static MULTI_EPOCH_MODES: JointProfile =
    marshal_modes!("marshal_modes_multi_epoch", [DEFERRED], [MULTI_EPOCH], &[]);
/// The mode space of the BLS12-381 VRF disrupter target: the cells of
/// [`DEFERRED_MODES`] at `N4F1C3` with the dynamic elector in place of the
/// round robin, and the single-view terms and `Wait` handoff its engines run
/// (`MarshalDisrupterInput::for_engines`).
pub static VRF_DISRUPTER_MODES: JointProfile = JointProfile {
    name: "marshal_modes_vrf_disrupter",
    axes: &[
        JointAxis {
            name: "variant",
            values: &[DEFERRED],
        },
        APPLICATION,
        PINNED_COMMITTEE,
        JointAxis {
            name: "elector",
            values: &[DYNAMIC],
        },
        JointAxis {
            name: "fault",
            values: &[CONNECTED, STATIC_PARTITION, DEGRADED],
        },
        JointAxis {
            name: "term",
            values: &[TERM_1],
        },
        JointAxis {
            name: "handoff",
            values: &[HANDOFF_WAIT],
        },
    ],
    excluded: &[],
    extra: &[],
    oracle: WITNESS,
    safety_only_oracle: SAFETY_ONLY_WITNESS,
    shown: SHOWN,
};
pub static CODING_MULTI_EPOCH_MODES: JointProfile = marshal_modes!(
    "marshal_modes_coding_multi_epoch",
    [CODING],
    [MULTI_EPOCH],
    &[]
);
pub static DEFERRED_CLOG_MODES: JointProfile =
    marshal_modes!("marshal_modes_deferred_clog", [DEFERRED], [CLOG], &[]);
pub static CODING_CLOG_MODES: JointProfile =
    marshal_modes!("marshal_modes_coding_clog", [CODING], [CLOG], &[]);
pub static DEFERRED_SLOW_MODES: JointProfile =
    marshal_modes!("marshal_modes_deferred_slow", [DEFERRED], [SLOW], &[]);
pub static INLINE_SLOW_MODES: JointProfile =
    marshal_modes!("marshal_modes_inline_slow", [INLINE], [SLOW], &[]);

/// The joint profile of each target that has one, for `--joint`.
pub const JOINTS: [Joint; 18] = [
    Joint {
        target: "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
        profile: &DEFERRED_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_deferred_bls12381_vrf_disrupter",
        profile: &VRF_DISRUPTER_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_deferred_ed25519_disrupter",
        profile: &ED25519_DISRUPTER_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_inline_cert_mock_disrupter",
        profile: &INLINE_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_coding_cert_mock_disrupter",
        profile: &CODING_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_crash",
        profile: &DEFERRED_CRASH_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
        profile: &INLINE_CRASH_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_coding_cert_mock_disrupter_crash",
        profile: &CODING_CRASH_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_clog",
        profile: &DEFERRED_CLOG_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_coding_cert_mock_disrupter_clog",
        profile: &CODING_CLOG_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_slow",
        profile: &DEFERRED_SLOW_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_inline_cert_mock_disrupter_slow",
        profile: &INLINE_SLOW_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_deferred_cert_mock_compound",
        profile: &DEFERRED_COMPOUND_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_coding_cert_mock_compound",
        profile: &CODING_COMPOUND_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_inline_cert_mock_compound",
        profile: &INLINE_COMPOUND_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound",
        profile: &INLINE_RING_COMPOUND_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
        profile: &MULTI_EPOCH_MODES,
    },
    Joint {
        target: "exp_marshal_e2e_coding_cert_mock_multi_epoch",
        profile: &CODING_MULTI_EPOCH_MODES,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::end_to_end::hetero;
    use commonware_consensus_fuzz_core::{
        fault_envelope::FaultEnvelope,
        reach::{self, CampaignReport, audit, labels::input},
    };
    use commonware_utils::TestRng;
    use rand::Rng as _;
    use std::{collections::BTreeSet, fs, path::PathBuf};

    /// Inputs in a batch.
    const BATCH: usize = 64;

    /// Bytes of a batch input: enough for every field of every decoder.
    const INPUT_LEN: usize = 96;

    /// The campaign manifest schedules and configures every target of this
    /// tool, gates each joint profile, and lists every other fuzz target of
    /// the package as unaudited.
    #[test]
    fn the_campaign_manifest_covers_every_target() {
        use commonware_consensus_fuzz_core::campaign_gate::{CAMPAIGN_MANIFEST, Manifest};
        let manifest = Manifest::parse(CAMPAIGN_MANIFEST).unwrap();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz_targets");
        let mut fuzz_targets: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|file| file.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
            .map(|path| path.file_stem().unwrap().to_string_lossy().into_owned())
            .collect();
        fuzz_targets.sort();
        let fuzz_targets: Vec<&str> = fuzz_targets.iter().map(String::as_str).collect();
        let targets: Vec<&str> = TARGETS.iter().map(|target| target.profile.target).collect();
        let joints: Vec<&str> = JOINTS.iter().map(|joint| joint.target).collect();
        let problems = manifest.suite_problems("marshal", &fuzz_targets, &targets, &joints);
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// Every gray-failure and rollback fuzz target of the package is
    /// profiled: unframed, with its stack and its plan as its first
    /// decode-time labels, and with its liveness phases required.
    #[test]
    fn every_gray_failure_and_rollback_target_is_profiled() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz_targets");
        let mut profiled = 0;
        for file in fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            if !path.extension().is_some_and(|extension| extension == "rs") {
                continue;
            }
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let plan = if name.ends_with("_gray_failure") {
                fault::GRAY_FAILURE_ACTIVE
            } else if name.ends_with("_rollback") {
                fault::ROLLBACK_ACTIVE
            } else {
                continue;
            };
            let profile = &TARGETS
                .iter()
                .find(|target| target.profile.target == name)
                .unwrap_or_else(|| panic!("{name} is not profiled"))
                .profile;
            assert_eq!(profile.prefix_len, None, "{name}");
            assert!(
                profile
                    .decode_required
                    .starts_with(&[variant(&name).label(), plan]),
                "{name}: {:?}",
                profile.decode_required
            );
            assert!(
                profile.execute_required.contains(&oracle::LIVENESS_CHECKED),
                "{name}"
            );
            profiled += 1;
        }
        assert!(profiled > 0);
    }

    fn target(name: &str) -> &'static Target {
        TARGETS
            .iter()
            .find(|target| target.profile.target == name)
            .expect("a profiled target")
    }

    /// A batch of [`BATCH`] inputs of [`INPUT_LEN`] bytes from the test RNG.
    /// Every required label is common on these decoders (each in at least
    /// one input in ten), so the batch reaches all of them.
    fn batch() -> Vec<Vec<u8>> {
        (0..BATCH as u64)
            .map(|seed| {
                let mut bytes = vec![0u8; INPUT_LEN];
                TestRng::new(seed).fill_bytes(&mut bytes);
                bytes
            })
            .collect()
    }

    fn decode_report(target: &Target, inputs: &[Vec<u8>]) -> CampaignReport {
        audit::audit_inputs(
            target,
            audit::Mode::Decode,
            inputs.iter().map(Vec::as_slice),
        )
    }

    #[test]
    fn every_profile_names_a_target_and_distinct_labels() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        let mut names = BTreeSet::new();
        for target in &TARGETS {
            let profile = &target.profile;
            assert!(names.insert(profile.target), "{} twice", profile.target);
            let file = PathBuf::from(manifest)
                .join("fuzz_targets")
                .join(format!("{}.rs", profile.target));
            assert!(file.is_file(), "{} is not a fuzz target", profile.target);
            let required = profile.required(audit::Mode::Execute);
            let distinct: BTreeSet<_> = required.iter().collect();
            assert_eq!(distinct.len(), required.len(), "{}", profile.target);
        }
    }

    /// A target whose execute profile requires the checked verdict has a
    /// liveness floor of 1 to 100 percent, and no other target has one.
    #[test]
    fn a_target_has_a_floor_exactly_when_it_checks_liveness() {
        for target in &TARGETS {
            assert_eq!(target.profile.validate_floor(), Ok(()));
        }
    }

    #[test]
    fn every_decode_profile_passes_on_a_batch() {
        let inputs = batch();
        for target in &TARGETS {
            let name = target.profile.target;
            let report = decode_report(target, &inputs);
            assert_eq!(report.runs, BATCH as u64);
            // An unframed target has no prefix, so no run counts toward one.
            let prefixed = if target.profile.prefix_len.is_some() {
                BATCH as u64
            } else {
                0
            };
            assert_eq!(report.prefixed_runs, prefixed, "{name}");
            assert_eq!(report.short_inputs, 0, "{name}");
            assert_eq!(
                report.check_gate(target.profile.decode_required),
                Ok(()),
                "{name}: {}",
                report.format_text(target.profile.decode_required)
            );
        }
    }

    /// Each profile's prefix is that of its target's framed decoder: the
    /// configuration extensions (6 bytes on the disrupter and Twins targets,
    /// 8 on the multi-epoch one, 3 on the scenario one) and the 16-byte
    /// fault-plan slot of a compound, crash, clog, slow-link or multi-epoch
    /// target. A 1-byte input is short on every framed target, and the short
    /// share counts it. The input of a gray-failure, rollback or
    /// release-restart target is unframed: it has no prefix, and no input
    /// is short.
    #[test]
    fn a_one_byte_input_is_short_on_every_target() {
        for target in &TARGETS {
            let name = target.profile.target;
            if name.ends_with("_rollback")
                || name.ends_with("_gray_failure")
                || name.ends_with("_release_restart")
            {
                assert_eq!(target.profile.prefix_len, None, "{name}");
                let report = decode_report(target, &[vec![0u8]]);
                assert_eq!(
                    (report.prefixed_runs, report.short_inputs),
                    (0, 0),
                    "{name}"
                );
                assert_eq!(report.length_summary().short_pct, None, "{name}");
                continue;
            }
            let expected = if name.ends_with("_multi_epoch") {
                24
            } else if ["_compound", "_crash", "_clog", "_slow"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
            {
                22
            } else if name.ends_with("_scenarios") {
                3
            } else {
                6
            };
            assert_eq!(target.profile.prefix_len, Some(expected), "{name}");
            let report = decode_report(target, &[vec![0u8]]);
            assert_eq!(
                (report.prefixed_runs, report.short_inputs),
                (1, 1),
                "{name}"
            );
            assert_eq!(report.check_gate(&[input::SHORT]), Ok(()), "{name}");
            assert_eq!(report.length_summary().short_pct, Some(100.0), "{name}");
        }
    }

    /// A 1-byte input is short: each extension fills the bytes the input does
    /// not cover from a `FuzzRng` over the input XOR the extension's tag, so
    /// the byte draws one handoff, one forwarding policy and one strategy, with
    /// single-view terms and no lookahead. On the disrupter extension it draws
    /// `Vote`, silent voters and the header scope; on the Twins extension
    /// `Stage`, no forwarding and the header scope. A compound or multi-epoch
    /// input arms the fault plans its preparation draws from that byte, and
    /// misses the others; a crash, clog or slow-link input arms the plan its
    /// slot draws. On the scenario extension the byte draws the
    /// split-notarization template and silent voters. A rollback or
    /// gray-failure input arms its plan and runs its target's stack on every
    /// input. The byte of a rollback input draws one forwarding policy, which
    /// [`rollback::decode`] reads; that of a gray-failure input draws one
    /// forwarding policy, a term, a lookahead and one handoff, which
    /// [`gray::decode`] reads. A release-restart input takes one partition
    /// until GST, so it misses the other. The engines of
    /// the BLS12-381 VRF target run the disrupter byte at single-view terms,
    /// no lookahead and `Wait`, so it misses the small scope and the knob
    /// labels its plan does not reach.
    #[test]
    fn a_one_byte_input_misses_every_mode_beyond_the_lower_bounds() {
        let data = [0u8];
        for target in &TARGETS {
            let name = target.profile.target;
            if name.ends_with("_release_restart") {
                let input = decode_input(&data).expect("every input decodes");
                let drawn = match commonware_consensus_fuzz_core::release::partition_of(&input) {
                    commonware_consensus_fuzz_core::utils::Partition::Connected => {
                        mode::PARTITION_CONNECTED
                    }
                    _ => mode::PARTITION_STATIC,
                };
                let missing: Vec<&str> = RELEASE_DECODE
                    .iter()
                    .copied()
                    .filter(|label| *label != drawn)
                    .collect();
                assert_eq!(missing.len(), 1, "{name}");
                let report = decode_report(target, &[data.to_vec()]);
                assert_eq!(
                    report.check_gate(target.profile.decode_required),
                    Err(missing),
                    "{name}"
                );
                continue;
            }
            if name.ends_with("_rollback") || name.ends_with("_gray_failure") {
                let rollback = name.ends_with("_rollback");
                let (input, plan) = if rollback {
                    let (input, _) = rollback::decode(&RollbackInput::new(data.to_vec()));
                    (input, fault::ROLLBACK_ACTIVE)
                } else {
                    let (input, _, _) = gray::decode(&GrayFailureInput::new(data.to_vec()));
                    (input, fault::GRAY_FAILURE_ACTIVE)
                };
                let mut reached = drawn_modes(&input);
                reached.extend([variant(name).label(), plan]);
                let missing: Vec<&str> = target
                    .profile
                    .decode_required
                    .iter()
                    .copied()
                    .filter(|label| !reached.contains(label))
                    .collect();
                // The other two forwarding policies, and on a gray-failure
                // input the other two handoffs.
                if rollback {
                    assert_eq!(missing.len(), 2, "{name}: {missing:?}");
                } else {
                    assert!(missing.len() >= 4, "{name}: {missing:?}");
                }
                let report = decode_report(target, &[data.to_vec()]);
                assert_eq!(
                    report.check_gate(target.profile.decode_required),
                    Err(missing),
                    "{name}"
                );
                continue;
            }
            if name.ends_with("_scenarios") {
                let report = decode_report(target, &[data.to_vec()]);
                assert_eq!(
                    report.check_gate(target.profile.decode_required),
                    Err(vec![
                        modes::SCENARIO_CONNECTED,
                        modes::SCENARIO_PARTITIONED,
                        mode::FORWARDING_SILENT_LEADER,
                    ]),
                    "{name}"
                );
                continue;
            }
            if target.profile.decode_required == &VRF_DISRUPTER_DECODE[..] {
                let armed = armed_knobs(name, &data);
                let mut missing = vec![mode::STRATEGY_SMALL];
                missing.extend(
                    STANDARD_KNOBS
                        .into_iter()
                        .filter(|label| !armed.contains(label)),
                );
                let report = decode_report(target, &[data.to_vec()]);
                assert_eq!(
                    report.check_gate(target.profile.decode_required),
                    Err(missing),
                    "{name}"
                );
                continue;
            }
            let reached: &[&str] = if name.ends_with("_twins") {
                &[mode::HANDOFF_STAGE, mode::STRATEGY_HEADER]
            } else {
                &[
                    mode::HANDOFF_VOTE,
                    mode::FORWARDING_SILENT_VOTERS,
                    mode::STRATEGY_HEADER,
                ]
            };
            let report = decode_report(target, &[data.to_vec()]);
            assert_eq!(report.empty_inputs, 0);
            let mut missing: Vec<&str> = DECODE
                .iter()
                .copied()
                .filter(|label| !reached.contains(label))
                .collect();
            if target.profile.decode_required.len() > DECODE.len() {
                let mut armed = if target.profile.decode_required.starts_with(COMPOUND_DECODE) {
                    armed_faults(name, &data)
                } else if ["_crash", "_clog", "_slow"]
                    .iter()
                    .any(|end| name.ends_with(end))
                {
                    armed_plan(name, &data)
                } else {
                    BTreeSet::new()
                };
                armed.extend(armed_knobs(name, &data));
                missing.extend(
                    target.profile.decode_required[DECODE.len()..]
                        .iter()
                        .copied()
                        .filter(|label| !armed.contains(label)),
                );
            }
            assert_eq!(
                report.check_gate(target.profile.decode_required),
                Err(missing),
                "{name}"
            );
        }
    }

    /// The compound and multi-epoch audits decode the framed input their
    /// fuzz target decodes: on every input of a batch, the audit records
    /// exactly the fault labels of the plans that input's framed slot arms.
    /// The generic envelope, which reads its plans from the input's tail,
    /// arms other plans on some of these inputs.
    #[test]
    fn the_compound_audits_decode_the_framed_inputs_of_their_targets() {
        let faults = &COMPOUND_DECODE[DECODE.len()..];
        let inputs = batch();
        for target in &TARGETS {
            let name = target.profile.target;
            if !target.profile.decode_required.starts_with(COMPOUND_DECODE) {
                continue;
            }
            let mut tail_differs = false;
            for data in &inputs {
                let report = decode_report(target, std::slice::from_ref(data));
                let missing = report.check_gate(faults).err().unwrap_or_default();
                let recorded: BTreeSet<&str> = faults
                    .iter()
                    .copied()
                    .filter(|label| !missing.contains(label))
                    .collect();
                let framed = armed_faults(name, data);
                assert_eq!(recorded, framed, "{name}: {data:?}");
                let tail = if name.ends_with("multi_epoch") {
                    multi_epoch_faults(decode_input(data).expect("decodes"))
                } else {
                    compound_faults(decode_input(data).expect("decodes"))
                };
                tail_differs |= tail != framed;
            }
            assert!(tail_differs, "{name}");
        }
    }

    /// The fault labels the compound preparation of `data` arms for target
    /// `name`, decoded as the target decodes it, read from the plans it
    /// returns.
    fn armed_faults(name: &str, data: &[u8]) -> BTreeSet<&'static str> {
        if name.ends_with("multi_epoch") {
            multi_epoch_faults(FramedMultiEpoch::decode(data).into_inner())
        } else {
            compound_faults(FramedCompoundDisrupter::decode(data).into_inner())
        }
    }

    /// The fault label of the plan the slot of `data` arms on the crash, clog
    /// or slow-link target `name`, decoded as the target decodes it.
    fn armed_plan(name: &str, data: &[u8]) -> BTreeSet<&'static str> {
        let armed = if name.ends_with("_crash") {
            FramedCrashedDisrupter::decode(data)
                .into_inner()
                .crash
                .is_some()
                .then_some(fault::CRASH_ACTIVE)
        } else if name.ends_with("_clog") {
            (!FramedCloggedDisrupter::decode(data)
                .into_inner()
                .plan
                .clogs()
                .is_empty())
            .then_some(fault::CLOG_ACTIVE)
        } else {
            (!FramedSlowedDisrupter::decode(data)
                .into_inner()
                .plan
                .is_empty())
            .then_some(fault::SLOW_ACTIVE)
        };
        armed.into_iter().collect()
    }

    /// The knob labels of the plan the target `name` arms over the disrupter
    /// input of `data`, decoded as the target decodes it: the plan
    /// [`knobs::MarshalKnobPlan::draw`] gives over its runtime tape on the target's
    /// stack.
    fn armed_knobs(name: &str, data: &[u8]) -> BTreeSet<&'static str> {
        let base = if name.ends_with("_ring_compound") {
            FramedRingCompoundDisrupter::decode(data)
                .into_inner()
                .inner
                .base
        } else if name.ends_with("multi_epoch") {
            FramedMultiEpoch::decode(data).into_inner().inner.base
        } else if name.ends_with("_compound") {
            FramedCompoundDisrupter::decode(data).into_inner().inner
        } else if name.ends_with("_crash") {
            FramedCrashedDisrupter::decode(data).into_inner().inner
        } else if name.ends_with("_clog") {
            FramedCloggedDisrupter::decode(data).into_inner().inner
        } else if name.ends_with("_slow") {
            FramedSlowedDisrupter::decode(data).into_inner().inner
        } else {
            decode_input::<MarshalDisrupterInput>(data).expect("a disrupter input")
        };
        let stack = if name.contains("_coding_") {
            Stack::Coding
        } else {
            Stack::Standard
        };
        reach::reset();
        knobs::MarshalKnobPlan::draw(&base.raw_bytes, stack).record();
        let armed = reach::snapshot().into_keys().collect();
        reach::reset();
        armed
    }

    /// The marshal the target `name` runs.
    fn variant(name: &str) -> Variant {
        if name.contains("_coding_") {
            Variant::Coding
        } else if name.contains("_inline_") {
            Variant::Inline
        } else {
            Variant::Deferred
        }
    }

    /// The mode labels of the handoff, the term and lookahead and the
    /// forwarding policy of `input`, as the shared recorders class them.
    fn drawn_modes(input: &MarshalDisrupterInput) -> BTreeSet<&'static str> {
        reach::reset();
        reach::record_handoff(input.handoff);
        reach::record_term_and_lookahead(input.term_length, input.optimistic_views);
        reach::record_forwarding(input.forwarding);
        let drawn = reach::snapshot().into_keys().collect();
        reach::reset();
        drawn
    }

    /// The fault labels the multi-epoch preparation of `envelope` arms.
    fn multi_epoch_faults(
        envelope: FaultEnvelope<MarshalMultiEpochInput>,
    ) -> BTreeSet<&'static str> {
        let (envelope, crash, mut budget, settings, cut) =
            compound::prepare_with(envelope, |input| &mut input.base);
        let congestion =
            compound::congestion_of(envelope.axes, &envelope.inner.base.raw_bytes, &mut budget);
        fault_labels(
            !envelope.clogs.is_empty(),
            !envelope.slow.is_empty(),
            crash.is_some(),
            cut.is_temporary(),
            &settings,
            congestion.is_temporary(),
        )
    }

    /// The fault labels the compound preparation of `envelope` arms.
    fn compound_faults(envelope: FaultEnvelope<MarshalDisrupterInput>) -> BTreeSet<&'static str> {
        let (envelope, crash, mut budget, settings, cut) = compound::prepare(envelope);
        let congestion =
            compound::congestion_of(envelope.axes, &envelope.inner.raw_bytes, &mut budget);
        fault_labels(
            !envelope.clogs.is_empty(),
            !envelope.slow.is_empty(),
            crash.is_some(),
            cut.is_temporary(),
            &settings,
            congestion.is_temporary(),
        )
    }

    /// The fault labels of armed clogs, slow links, a crash, a temporary
    /// channel cut, `settings` and temporary congestion.
    fn fault_labels(
        clogs: bool,
        slow: bool,
        crash: bool,
        cut: bool,
        settings: &hetero::Settings,
        congestion: bool,
    ) -> BTreeSet<&'static str> {
        let mut armed = BTreeSet::new();
        if clogs {
            armed.insert(fault::CLOG_ACTIVE);
        }
        if slow {
            armed.insert(fault::SLOW_ACTIVE);
        }
        if crash {
            armed.insert(fault::CRASH_ACTIVE);
        }
        if cut {
            armed.insert(fault::CHANNEL_CUT_TEMP);
        }
        if !settings.hetero.is_homogeneous() {
            armed.insert(fault::HETERO_ACTIVE);
        }
        if !settings.verify_delay.is_off() {
            armed.insert(fault::VERIFY_DELAY_ACTIVE);
        }
        if congestion {
            armed.insert(fault::CONGESTION_TEMP);
        }
        armed
    }

    /// Writes `inputs` into a fresh directory named for `name`.
    fn corpus(name: &str, inputs: &[Vec<u8>]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("reach-audit-marshal-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (index, input) in inputs.iter().enumerate() {
            fs::write(dir.join(format!("seed-{index:02}")), input).unwrap();
        }
        dir
    }

    fn run(args: &[&str]) -> (i32, String) {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        let mut out = Vec::new();
        let code = audit::run(&args, &TARGETS, &mut out, &mut Vec::new());
        (code, String::from_utf8(out).unwrap())
    }

    /// The command line of the tool: the target list with each prefix (`none`
    /// for an unframed input), and a JSON decode audit of a corpus directory
    /// whose gate passes on the batch, with no short input, and fails on a
    /// 1-byte input, which is short.
    #[test]
    fn the_command_line_lists_targets_and_audits_a_corpus() {
        let (code, out) = run(&["--list-targets"]);
        assert_eq!(code, audit::EXIT_OK);
        for target in &TARGETS {
            let prefix = target
                .profile
                .prefix_len
                .map_or_else(|| "none".to_string(), |prefix| prefix.to_string());
            assert!(
                out.contains(&format!("{} prefix_len={prefix}\n", target.profile.target)),
                "{out}"
            );
        }
        let name = "exp_marshal_e2e_standard_app_cert_mock_twins";
        let dir = corpus("batch", &batch());
        let path = dir.to_str().unwrap();
        let (code, out) = run(&[
            "--target",
            name,
            "--corpus",
            path,
            "--mode",
            "decode",
            "--json",
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_OK, "{out}");
        assert!(
            out.starts_with(&format!("{{\"target\":\"{name}\",\"runs\":{BATCH},")),
            "{out}"
        );
        assert!(out.contains(",\"short_pct\":0.00,"), "{out}");
        assert!(out.ends_with(",\"missing\":[]}\n"), "{out}");
        fs::remove_dir_all(&dir).unwrap();

        let dir = corpus("byte", &[vec![0]]);
        let (code, out) = run(&[
            "--target",
            name,
            "--corpus",
            dir.to_str().unwrap(),
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_GATE);
        assert!(out.contains("short inputs: 1 (100.00%)\n"), "{out}");
        fs::remove_dir_all(&dir).unwrap();
    }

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

    /// A decode audit of the deferred disrupter's covering seeds with
    /// `--joint` prints its pair matrix and fails the gate on the cells it
    /// only decoded; a target without a joint profile refuses the flag.
    #[test]
    fn the_joint_gate_fails_on_a_decoded_only_corpus() {
        let name = "exp_marshal_e2e_standard_deferred_cert_mock_disrupter";
        let seeds: Vec<Vec<u8>> = super::super::seed_gen::covering_seeds()
            .into_iter()
            .filter(|seed| seed.target == name)
            .map(|seed| seed.data)
            .collect();
        assert!(!seeds.is_empty());
        let dir = corpus("joint", &seeds);
        let path = dir.to_str().unwrap();
        let (code, out, err) = run_joint(&[
            "--target",
            name,
            "--corpus",
            path,
            "--joint",
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_GATE, "{out}{err}");
        assert!(out.contains("joint: marshal_modes_deferred\n"), "{out}");
        assert!(out.contains("pair fault x handoff:\n"), "{out}");
        assert!(out.contains(" DECODED-ONLY"), "{out}");
        assert!(
            err.contains("joint gate failed, missing deferred x always_accept (decoded only), "),
            "{err}"
        );
        let (code, _, err) = run_joint(&[
            "--target",
            "exp_marshal_e2e_standard_app_cert_mock_twins",
            "--corpus",
            path,
            "--joint",
        ]);
        assert_eq!(code, audit::EXIT_USAGE);
        assert!(err.contains("has no joint profile"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Every profiled entry restarts the counts of its run, so a run's labels
    /// never carry over to the next input on the thread, and records every
    /// label its decoder records, on a 1-byte input: the decoders drop no
    /// label of their runners.
    #[test]
    fn every_entry_starts_its_own_counts() {
        const STALE: &str = "stale_label_of_an_earlier_run";
        for target in &TARGETS {
            let name = target.profile.target;
            let (decoded, _) = audit::run_one(target, audit::Mode::Decode, &[0]);
            commonware_consensus_fuzz_core::reach::reset();
            commonware_consensus_fuzz_core::reach::record(STALE);
            (target.execute)(&[0]);
            assert_eq!(
                commonware_consensus_fuzz_core::reach::count(STALE),
                0,
                "{name}"
            );
            let executed = commonware_consensus_fuzz_core::reach::snapshot();
            for label in decoded.keys() {
                assert!(
                    executed.contains_key(label),
                    "{name}: {label}: {executed:?}"
                );
            }
        }
    }

    /// The valid cells of `profile`, as the names of their values.
    fn valid_cells(profile: &'static JointProfile) -> BTreeSet<Vec<&'static str>> {
        reach::JointWitnesses::new(profile)
            .cells()
            .into_iter()
            .filter(|cell| cell.excluded.is_none())
            .map(|cell| cell.values)
            .collect()
    }

    /// Every Marshal profile is valid, the profiles of the round-robin targets
    /// together have the valid cells of the Marshal mode space, and each joint
    /// names a profiled target. The excluded cells are the variants without a
    /// target of a fault family. The cells of the BLS12-381 VRF disrupter
    /// target are those of the deferred disrupter target that name no
    /// multi-view term and no pipelined handoff, with the dynamic elector in
    /// place of the round robin.
    #[test]
    fn the_target_profiles_cover_the_marshal_modes() {
        let mut union = BTreeSet::new();
        assert_eq!(MARSHAL_MODES.validate(), Ok(()));
        for joint in &JOINTS {
            assert_eq!(joint.profile.validate(), Ok(()), "{}", joint.profile.name);
            assert!(
                TARGETS
                    .iter()
                    .any(|target| target.profile.target == joint.target),
                "{}",
                joint.target
            );
            if joint.profile.name != VRF_DISRUPTER_MODES.name {
                union.extend(valid_cells(joint.profile));
            }
        }
        assert_eq!(valid_cells(&MARSHAL_MODES), union);
        let vrf_cells = valid_cells(&VRF_DISRUPTER_MODES);
        assert!(vrf_cells.iter().any(|cell| cell.contains(&DYNAMIC.name)));
        assert!(
            vrf_cells
                .iter()
                .all(|cell| !cell.contains(&ROUND_ROBIN.name))
        );
        let vrf: BTreeSet<Vec<&str>> = vrf_cells
            .into_iter()
            .map(|cell| {
                cell.into_iter()
                    .map(|value| {
                        if value == DYNAMIC.name {
                            ROUND_ROBIN.name
                        } else {
                            value
                        }
                    })
                    .collect()
            })
            .collect();
        let pipelined = [TERM_MULTI.name, HANDOFF_STAGE.name, HANDOFF_VOTE.name];
        let drawn = [N4F0C4.name, N5F1C4.name, N6F1C5.name, N7F2C5.name];
        let pinned = |cell: &Vec<&str>| !cell.iter().any(|value| drawn.contains(value));
        let deferred: BTreeSet<Vec<&str>> = valid_cells(&DEFERRED_MODES)
            .into_iter()
            .filter(|cell| pinned(cell) && !cell.iter().any(|value| pipelined.contains(value)))
            .collect();
        assert_eq!(vrf, deferred);
        let ed25519: BTreeSet<Vec<&str>> = valid_cells(&DEFERRED_MODES)
            .into_iter()
            .filter(pinned)
            .collect();
        assert_eq!(valid_cells(&ED25519_DISRUPTER_MODES), ed25519);
        let excluded: Vec<Vec<&str>> = reach::JointWitnesses::new(&MARSHAL_MODES)
            .cells()
            .into_iter()
            .filter(|cell| cell.excluded.is_some())
            .map(|cell| cell.values)
            .collect();
        assert_eq!(excluded, vec![vec!["inline", "multi_epoch"]]);
    }

    /// The labels a runner records before its run are those decode mode
    /// records, on a 1-byte input of the standard disrupter target.
    #[test]
    fn execute_mode_records_the_decode_labels() {
        let target = target("exp_marshal_e2e_standard_deferred_cert_mock_disrupter");
        let (decoded, _) = audit::run_one(target, audit::Mode::Decode, &[0]);
        let (executed, _) = audit::run_one(target, audit::Mode::Execute, &[0]);
        for label in decoded.keys() {
            assert!(executed.contains_key(label), "{label}: {executed:?}");
        }
        assert!(
            executed.contains_key(oracle::SAFETY_MEASURED),
            "{executed:?}"
        );
    }
}
