//! The seed registry of the Simplex fuzz targets
//! (`examples/simplex_seed_gen.rs`,
//! [`commonware_consensus_fuzz_core::seed_gen`]).
//!
//! A framed target's seeds are typed extension values, encoded with the
//! extensions' own encoders, and a keyed runtime tape: each field steps
//! through its own list of selectors ([`pick`]), so a batch reaches every
//! value of every field. An unframed target's seeds are keyed candidates its
//! own decoder reads, chosen to reach every required axis ([`select`]). The
//! axes of a seed are the labels the reach audit decoders
//! ([`crate::reach_audit`]) and the runners' recorder (`record_run_modes`)
//! record for it before the run, and the decoded values no label names.

use crate::{
    Byzzfuzz, Chaos, ChaosTwins, CodeCoverage, FaultyNet, FloorFuzzInput, FloorMode, FuzzInput,
    HappensBeforeCoverage, HappensBeforeStateCoverage, MalloryContainer, MalloryFuzzInput,
    N7AuditInput, SimplexBls12381ThresholdVrf, SimplexCertificateMock,
    SimplexCertificateMockAttributable, SimplexCertificateMockByzantineFirstLeader,
    SimplexCertificateMockCustomRoundRobin, Standard, StateCoverage, TwinsCampaign, TwinsMutator,
    blackout, compound, evidence, flood, fuzz, fuzz_audit_with, fuzz_cert_mock, fuzz_chaos_hosts,
    fuzz_floor_audit, fuzz_n7_audit, fuzz_twins_audit, ghost, gray,
    inputs::{
        AuditInput, CampaignClogInput, CampaignInput, ChaosInput, ClogInput, CompoundInput,
        FastInput, NotarizeOmissionInput, SlowInput, TwinsMutatorInput, VrfAuditInput,
        VrfChaosInput, VrfTwinsMutatorInput, clogged, enveloped, fast, fuzz_audit_input,
        fuzz_notarize_omission_input, slowed,
    },
    mallory::{
        adversary::AdversaryRole,
        schedule::{PAYLOAD_OFFSET, SCHEDULE_LEN, SCHEDULE_STEPS, Schedule, encode_role},
    },
    mallory_observe_input, proposal_switch, reach_audit, release, rollback, storage_copy,
    twin_config::{self, ConfigPlan, TwinConfigInput},
};
use commonware_consensus_fuzz_core::{
    channel_cut::ChannelCutExt,
    congestion::CongestionExt,
    extensions::{
        BaseExt, ClogExt, CompoundExt, CoreProfile, FastN4, GhostExt, GhostNetExt, LowCapVrfN4,
        NetworkExt, NotarizeOmissionExt, RejectCertExt, SlowExt, StandardN4, StandardN7,
        StorageCopyExt, StrategyExt, TermExt, TwinConfigExt, WithholdExt,
    },
    fault_envelope::{Axes, PLAN_SLOT_BYTES},
    fault_profile::FaultProfileExt,
    framing::{
        ConfigExtension, ConfigTuple, FramedInput, MIN_TAPE_LEN, PlanExtension, SlottedFramedInput,
        catalog,
    },
    gray_failure::{Direction, GrayFailureInput, GrayKind, StartTrigger},
    hetero::HeteroExt,
    knobs::KnobsExt,
    reach::{
        self, AxisValue, decode_input,
        labels::{fault, mode},
    },
    rollback::RollbackInput,
    seed_gen::{
        CONSTRUCTED_MAX_BYTES, MAX_SEED_BYTES, MIN_SEED_BYTES, SeedRng, SeedSummary, SeedTarget,
        axes, framed_tape, pick, reach_axes, select,
    },
    simplex::Simplex,
    sizes,
    storage_io::StorageIoExt,
};
use std::{collections::BTreeSet, fmt::Debug, marker::PhantomData, ops::RangeInclusive};

/// The byte lengths of an unframed target's candidates.
const GUIDED_LENGTHS: RangeInclusive<usize> = MIN_SEED_BYTES..=160;

/// The byte lengths of the candidates of an unframed target whose decoder
/// reads more bytes for more steps.
const LONG_LENGTHS: RangeInclusive<usize> = 96..=MAX_SEED_BYTES;

/// A seed index as a byte.
fn byte(value: usize) -> u8 {
    u8::try_from(value % 256).expect("below 256")
}

/// Container selectors of the standard and seven-node profiles: 2 to 12
/// containers.
const CONTAINERS: &[u8] = &[1, 4, 7, 10, 2, 5, 11];

/// Container selectors of the BLS12-381 VRF profile: 1 to 4 containers.
const VRF_CONTAINERS: &[u8] = &[0, 1, 2, 3];

fn base<P: CoreProfile>(i: usize, containers: &[u8]) -> BaseExt<P> {
    BaseExt {
        containers: pick(containers, i),
        slow_certifiers: false,
        forwarding: pick(&[0, 1, 2], i),
        sizes_enable: pick(&[true, false], i),
        mailbox: 0,
        reporting: pick(&[0, 1, 2, 3, 4, 8, 12, 15, 6], i),
        profile: PhantomData,
    }
}

/// Lookahead classes of [`term`]: none, inside the term, at it and above it.
#[derive(Clone, Copy)]
enum Lookahead {
    Zero,
    Inside,
    Boundary,
    Above,
}

/// The lookahead selector of class `class` for terms of `views` views: the
/// decoder takes a selector with bit 3 set to `1 + (bits 0..=2)` views
/// (below the term's lookahead cap) and any other selector to no lookahead.
fn lookahead(class: Lookahead, views: u8) -> u8 {
    match class {
        Lookahead::Zero => 0x00,
        Lookahead::Inside => 0x08,
        Lookahead::Boundary => 0x08 | (views - 1),
        Lookahead::Above => 0x08 | views,
    }
}

/// Term lengths 1 to 5, each with every lookahead class in turn, and every
/// handoff.
fn term(i: usize) -> TermExt {
    let term = pick(&[0, 2, 5, 8, 12], i);
    let views = TermExt {
        term,
        lookahead: 0,
        handoff: 0,
    }
    .term_length()
    .get();
    let class = pick(
        &[
            Lookahead::Zero,
            Lookahead::Inside,
            Lookahead::Boundary,
            Lookahead::Above,
        ],
        i / 5,
    );
    TermExt {
        term,
        lookahead: lookahead(class, u8::try_from(views).expect("a term fits a byte")),
        handoff: pick(
            &[0, 128, 255, 40, 100, 200, 85, 86, 170, 171, 20, 140, 230],
            i,
        ),
    }
}

/// Whether seed `i` keeps the settings under which a Standard run on a
/// round-robin scheme checks its progress gaps (`gaps_checked`): default
/// knobs, homogeneous nodes, every honest application certifying, and no
/// congestion, channel cut or fault profile. Every sixth seed.
const fn quiet(i: usize) -> bool {
    i.is_multiple_of(6)
}

/// The containers selector of a [`gapped`] seed: twelve containers, the most
/// of [`CONTAINERS`].
const GAPPED_CONTAINERS: u8 = 11;

/// The configuration selector of a [`gapped`] seed: four correct nodes, not
/// the quiet pair.
const GAPPED_CONFIGURATION: u8 = 15;

/// The static partition seeds of the [`gapped`] seeds, in turn: every
/// four-node partition with no block of three, from nodes 0 and 1 apart from
/// nodes 2 and 3 to every node alone, so no block is a quorum.
const GAPPED_PARTITION_SEEDS: &[u16] = &[4, 5, 6, 7, 8, 9, 10, 11, 12, 13];

/// Whether seed `i` of the Standard, clog, slow-link or compound target is a
/// [`quiet`] seed that finalizes nothing from the end of its lead-in to GST
/// ([`gapped_standard`]; a compound one takes a cut alone, [`compound_slot`]).
/// Its lead-in finalizes at most [`crate::MAX_LEAD_IN_BLOCKS`] views, so its
/// heal finds every node well below its required containers, which are then
/// its progress target, and every watched node advances more than once after
/// the heal: the progress-gap check judges an interval. Every twelfth index
/// from index 6 (6, 18, 30, ...).
const fn gapped(i: usize) -> bool {
    quiet(i) && (i / 6) % 2 == 1
}

/// The partition, degraded links and certification of a run; the
/// configuration steps through `configurations`.
fn network<P: CoreProfile>(i: usize, configurations: &[u8]) -> NetworkExt<P> {
    NetworkExt {
        partition: pick(&[0, 1, 2, 0, 3, 0, 1], i),
        degraded: pick(&[7, 7, 0], i / 2),
        victim: pick(&[0, 1, 2, 3, 4, 5, 6, 7], i),
        configuration: pick(configurations, i),
        slow_certifiers: false,
        certify_target: pick(&[0, 1, 2], i / 3),
        static_part_seed: u16::from(byte(i)),
        certify_mode: if quiet(i) { 0 } else { pick(&[0, 2, 3, 1], i) },
        profile: PhantomData,
    }
}

fn strategy(i: usize) -> StrategyExt {
    StrategyExt {
        fault_bound: pick(&[0, 2, 4, 6, 7], i),
        fault_rounds: pick(&[0, 1, 2, 3], i),
        strategy: pick(&[0, 6, 7, 3, 6, 7, 5], i),
    }
}

fn withhold(i: usize) -> WithholdExt {
    WithholdExt {
        draw: pick(&[0, 7, 3, 7, 5], i),
        view: pick(&[0, 1, 2, 3], i),
        target: pick(&[0, 1, 2], i),
    }
}

/// A low selector byte of a fault extension: `modes` steps through its mode
/// selectors, and the bits above step through every value.
fn selector(modes: &[u8], i: usize) -> u8 {
    pick(modes, i) | (byte(i % 32) << 3)
}

/// `selector` with mode bits 0..=2 cleared when seed `i` is [`quiet`]: each
/// fault extension and the fault profile read mode 0 as off.
const fn quieted(i: usize, selector: u8) -> u8 {
    if quiet(i) { selector & !0x07 } else { selector }
}

fn knobs(i: usize) -> KnobsExt {
    KnobsExt {
        raw: [
            if quiet(i) {
                0
            } else {
                pick(&[0, 10, 11, 12, 13, 14, 15], i)
            } | (pick(&[0, 1, 2, 3], i) << 4),
            byte(i),
            byte(i * 7),
            byte(i * 13),
        ],
    }
}

fn congestion(i: usize) -> CongestionExt {
    CongestionExt {
        raw: [quieted(i, selector(&[0, 4, 5, 6, 7], i)), byte(i * 3)],
    }
}

fn hetero(i: usize) -> HeteroExt {
    HeteroExt {
        raw: [quieted(i, selector(&[0, 4, 5, 6, 7], i + 1)), byte(i)],
    }
}

fn channel_cut(i: usize) -> ChannelCutExt {
    ChannelCutExt {
        raw: [quieted(i, selector(&[0, 4, 5, 6, 7], i + 2)), byte(i * 11)],
    }
}

/// Storage plans off for a [`quiet`] seed, else stepping through every mode
/// at a step that moves on by one every five seeds, so the configurations,
/// which repeat every five, meet each mode.
fn storage_io(i: usize) -> StorageIoExt {
    storage_io_ahead(i, 0)
}

/// The plan of [`storage_io`] with its step `ahead` seeds further on: the
/// same off plans, and the modes in the same turn.
fn storage_io_ahead(i: usize, ahead: usize) -> StorageIoExt {
    StorageIoExt {
        raw: [
            quieted(i, selector(&[0, 4, 5, 6, 7], i + i / 5 + ahead)),
            byte(i * 5),
        ],
    }
}

/// Profile bytes that step through every mode, half of them with a profile.
fn fault_profile(i: usize) -> FaultProfileExt {
    FaultProfileExt {
        raw: [quieted(i, byte(i * 29)), byte(i * 7)],
    }
}

/// Four nodes, five and six nodes, and four correct nodes; no quiet pair.
const STANDARD_CONFIGURATIONS: &[u8] = &[0, 12, 15, 13, 15];

/// Seven nodes with two faults, five and six nodes, seven nodes with one
/// fault, and seven correct nodes; neither the quiet pair nor five faults.
const N7_CONFIGURATIONS: &[u8] = &[0, 10, 11, 12, 14];

fn standard(i: usize) -> catalog::Standard {
    (
        base(i, CONTAINERS),
        term(i),
        network::<StandardN4>(i, STANDARD_CONFIGURATIONS),
        strategy(i),
        withhold(i),
        knobs(i),
        congestion(i),
        hetero(i),
        channel_cut(i),
        fault_profile(i),
        storage_io(i),
    )
}

/// [`standard`], except that a [`gapped`] seed splits four correct nodes into
/// blocks of at most two until GST ([`GAPPED_PARTITION_SEEDS`]), with no
/// degraded links, [`GAPPED_CONTAINERS`], terms of one view and no withheld
/// block.
fn gapped_standard(i: usize) -> catalog::Standard {
    let mut seed = standard(i);
    if gapped(i) {
        seed.0.containers = GAPPED_CONTAINERS;
        seed.1 = TermExt::default();
        seed.2.partition = 1;
        seed.2.degraded = 0;
        seed.2.configuration = GAPPED_CONFIGURATION;
        seed.2.static_part_seed = pick(GAPPED_PARTITION_SEEDS, i / 12);
        seed.4 = WithholdExt::default();
    }
    seed
}

fn campaign(i: usize) -> catalog::Campaign {
    (base(i, CONTAINERS), term(i))
}

fn chaos(i: usize) -> catalog::Chaos {
    (
        base::<StandardN4>(i, CONTAINERS),
        term(i),
        knobs(i),
        congestion(i),
        hetero(i),
        channel_cut(i),
        storage_io(i),
        fault_profile(i),
    )
}

/// A plan slot: all zero for a [`quiet`] seed, else bytes that step through
/// every value.
fn slot(i: usize) -> [u8; PLAN_SLOT_BYTES] {
    if quiet(i) {
        return [0; PLAN_SLOT_BYTES];
    }
    std::array::from_fn(|b| byte(i * 37 + b * 11))
}

/// A compound plan slot: [`slot`], but a cut alone for every 24th seed and
/// every [`gapped`] seed. The compound decoder arms the axes `1 + slot[0] % 7`,
/// at least one, so those [`quiet`] seeds take the cut, the one axis with no
/// drain: their progress gaps are judged from the heal. The other quiet seeds
/// keep the all-zero slot (clogs alone), which keeps the degraded links of a
/// connected input that a cut drops.
fn compound_slot(i: usize) -> [u8; PLAN_SLOT_BYTES] {
    if i.is_multiple_of(24) || gapped(i) {
        let mut slot = [0; PLAN_SLOT_BYTES];
        slot[0] = Axes::THIRD - 1;
        return slot;
    }
    slot(i)
}

/// `count` framed seeds of `name`: the extensions `extensions(i)` and the
/// keyed tape.
fn framed<T: ConfigTuple>(
    name: &str,
    count: usize,
    extensions: impl Fn(usize) -> T,
) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            FramedInput {
                extensions: extensions(i),
                tape: framed_tape(name, FramedInput::<T>::PREFIX_LEN, i, count),
            }
            .encode()
        })
        .collect()
}

/// `count` slotted seeds of `name`: the extensions `extensions(i)`, the plan
/// of `slot(i)` and the keyed tape.
fn slotted<T: ConfigTuple, P: PlanExtension>(
    name: &str,
    count: usize,
    extensions: impl Fn(usize) -> T,
    slot: fn(usize) -> [u8; PLAN_SLOT_BYTES],
) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            SlottedFramedInput {
                extensions: extensions(i),
                plan: P::decode_slot(&slot(i)),
                tape: framed_tape(name, SlottedFramedInput::<T, P>::PREFIX_LEN, i, count),
            }
            .encode()
        })
        .collect()
}

fn decoded<'a, T: arbitrary::Arbitrary<'a>>(data: &'a [u8]) -> Result<T, String> {
    decode_input::<T>(data).ok_or_else(|| "the decoder refuses the input".to_string())
}

/// The summary of a framed seed: the resolved run input `input` and `extra`,
/// the decoded values the runner reads beside it, as the parameters, and the
/// runtime tape as the raw bytes.
fn resolved(input: &FuzzInput, extra: impl Debug) -> SeedSummary {
    SeedSummary::new(
        format!("{} {extra:?}", params_of(input)),
        input.runtime_tape().to_vec(),
        [],
    )
}

/// A decoded input without its runtime tape and raw bytes, as text.
fn params_of(input: &FuzzInput) -> String {
    let mut input = input.clone();
    input.tape.clear();
    input.raw_bytes.clear();
    format!("{input:?}")
}

/// Records the modes of a run of `input` under the scheme `P`, with its
/// per-request handoff answers and its size plan armed, as its runner records
/// them.
fn record_modes<P: Simplex>(input: &FuzzInput) {
    let _per_request = crate::arm_per_request(input);
    let _sizes = input.sizes_enable.then(|| sizes::arm(input.runtime_tape()));
    crate::record_run_modes(input, P::effective_term_length(input.term_length));
}

fn modes<P: Simplex>(input: &FuzzInput) -> BTreeSet<String> {
    reach_axes(|| record_modes::<P>(input))
}

/// The labels the reach audit decoder of the profiled target `name` records
/// for `data`.
fn profiled(name: &str, data: &[u8]) -> BTreeSet<String> {
    let target = reach_audit::TARGETS
        .iter()
        .find(|target| target.profile.target == name)
        .expect("a profiled target");
    reach_axes(|| (target.decode)(data))
}

fn liveness(input: &FuzzInput) -> &'static str {
    axes::liveness(crate::should_bound_standard_liveness(input))
}

/// A standard seed, summarized with the labels of the standard decoder.
fn inspect_standard(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedInput<catalog::Standard> = decoded(data)?;
    let input = framed.into_fuzz_input();
    let summary = resolved(&input, ());
    Ok(SeedSummary {
        axes: profiled("exp_simplex_cert_mock", data),
        ..summary
    }
    .with([liveness(&input)]))
}

fn inspect_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: ClogInput = decoded(data)?;
    let (input, ext) = framed.into_fuzz_input();
    Ok(SeedSummary {
        axes: profiled("exp_simplex_cert_mock_clog", data),
        ..resolved(&input, &ext.plan)
    }
    .with([liveness(&input)]))
}

fn inspect_slow(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: SlowInput = decoded(data)?;
    let (input, ext) = framed.into_fuzz_input();
    let plan = ext.plan_for(input.configuration.n as usize);
    Ok(SeedSummary {
        axes: profiled("exp_simplex_cert_mock_slow", data),
        ..resolved(&input, plan)
    }
    .with([liveness(&input)]))
}

fn inspect_compound(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: CompoundInput = decoded(data)?;
    let (input, ext) = framed.into_fuzz_input();
    let plans = ext.plans_for(input.configuration.n as usize);
    Ok(SeedSummary {
        axes: profiled("exp_simplex_cert_mock_compound", data),
        ..resolved(&input, plans)
    }
    .with([liveness(&input)]))
}

fn inspect_n7(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: N7AuditInput = decoded(data)?;
    let reject_cert = framed.extensions.5.reject_cert;
    let mut input = framed.into_fuzz_input();
    crate::arm_reject_cert::<SimplexCertificateMockAttributable>(&mut input, reject_cert);
    Ok(SeedSummary {
        axes: profiled("exp_simplex_cert_mock_attributable_n7_audit", data),
        ..resolved(&input, ())
    }
    .with([liveness(&input)]))
}

fn inspect_chaos(data: &[u8]) -> Result<SeedSummary, String> {
    inspect_chaos_of("exp_simplex_cert_mock_chaos", data)
}

fn inspect_chaos_hosts(data: &[u8]) -> Result<SeedSummary, String> {
    inspect_chaos_of("exp_simplex_cert_mock_chaos_hosts", data)
}

/// A chaos seed of the target named `name`, summarized with the labels of
/// its decoder.
fn inspect_chaos_of(name: &str, data: &[u8]) -> Result<SeedSummary, String> {
    let framed: ChaosInput = decoded(data)?;
    let mut input = framed.into_fuzz_input();
    crate::chaos::runner::pin_input(&mut input);
    Ok(SeedSummary {
        axes: profiled(name, data),
        ..resolved(&input, ())
    })
}

fn inspect_audit<P: Simplex>(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: AuditInput = decoded(data)?;
    let reject_cert = framed.extensions.5.reject_cert;
    let mut input = framed.into_fuzz_input();
    crate::arm_reject_cert::<P>(&mut input, reject_cert);
    Ok(SeedSummary {
        axes: modes::<P>(&input),
        ..resolved(&input, ())
    }
    .with([liveness(&input)]))
}

fn inspect_notarize_omission(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: NotarizeOmissionInput = decoded(data)?;
    let victim = framed.extensions.1.victim;
    let input = framed.into_fuzz_input();
    Ok(SeedSummary {
        axes: modes::<SimplexCertificateMock>(&input),
        ..resolved(&input, victim)
    }
    .with_axis(format!("notarize_omission_victim_{victim}")))
}

fn inspect_fast(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FastInput = decoded(data)?;
    let input = fast(framed);
    Ok(SeedSummary {
        axes: modes::<SimplexCertificateMock>(&input),
        ..resolved(&input, ())
    }
    .with([if input.slow_certifiers {
        "fast_slow_certifiers"
    } else {
        "fast_prompt_certifiers"
    }]))
}

fn inspect_campaign(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: CampaignInput = decoded(data)?;
    let input = framed.into_fuzz_input();
    Ok(SeedSummary {
        axes: modes::<SimplexCertificateMock>(&input),
        ..resolved(&input, ())
    })
}

fn inspect_campaign_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: CampaignClogInput = decoded(data)?;
    let (input, ext) = framed.clone().into_fuzz_input();
    let summary = resolved(&input, &ext.plan);
    let axes = reach_axes(|| {
        clogged(framed).run(|input| record_modes::<SimplexCertificateMock>(&input));
    });
    Ok(SeedSummary { axes, ..summary })
}

/// The modes of `input` and the scope of its strategy, which the recorder
/// names only for a run with a Byzantine node or an adaptive partition.
fn strategy_modes<P: Simplex>(input: &FuzzInput) -> BTreeSet<String> {
    reach_axes(|| {
        record_modes::<P>(input);
        reach::record_strategy(&input.strategy);
    })
}

fn inspect_twins_mutator(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: TwinsMutatorInput = decoded(data)?;
    let mut input = framed.into_fuzz_input();
    crate::pin_twins_channel_cut(&mut input);
    Ok(SeedSummary {
        axes: strategy_modes::<SimplexCertificateMock>(&input),
        ..resolved(&input, ())
    })
}

fn inspect_vrf_chaos(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: VrfChaosInput = decoded(data)?;
    let mut input = framed.into_fuzz_input();
    crate::chaos::runner::pin_input(&mut input);
    Ok(SeedSummary {
        axes: profiled("exp_simplex_bls12381_vrf_chaos", data),
        ..resolved(&input, ())
    })
}

fn inspect_vrf_twins_mutator(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: VrfTwinsMutatorInput = decoded(data)?;
    let mut input = framed.into_fuzz_input();
    crate::pin_twins_channel_cut(&mut input);
    Ok(SeedSummary {
        axes: strategy_modes::<SimplexBls12381ThresholdVrf>(&input),
        ..resolved(&input, ())
    })
}

fn inspect_vrf_audit(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: VrfAuditInput = decoded(data)?;
    let input = framed.into_fuzz_input();
    Ok(SeedSummary {
        axes: profiled("exp_simplex_bls12381_vrf_audit", data),
        ..resolved(&input, ())
    })
}

fn inspect_storage_copy(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedInput<catalog::StorageCopy> = decoded(data)?;
    let input = storage_copy::FuzzInput::from_framed(framed);
    let plan = input.plan % (storage_copy::PLAN_MAX + 1);
    Ok(SeedSummary {
        axes: modes::<SimplexCertificateMock>(&input.base),
        ..resolved(&input.base, plan)
    }
    .with_axis(format!("storage_copy_view_{}", plan % 8))
    .with_axis(format!("storage_copy_delay_{}", plan / 8)))
}

fn inspect_ghost(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedInput<catalog::Ghost> = decoded(data)?;
    let input = ghost::GhostInput::from_framed(framed);
    let plan = input.plan;
    let effective = ghost::effective(&input);
    Ok(SeedSummary {
        axes: modes::<SimplexCertificateMock>(&effective),
        ..resolved(&effective, plan)
    }
    .with_axis(format!("ghost_identity_{}", plan.ghost))
    .with([
        if plan.silent {
            "ghost_silent"
        } else {
            "ghost_engine"
        },
        if plan.free {
            "ghost_free"
        } else {
            "ghost_held"
        },
    ]))
}

fn inspect_twin_config(data: &[u8]) -> Result<SeedSummary, String> {
    let framed: FramedInput<catalog::TwinConfig> = decoded(data)?;
    let input = TwinConfigInput::from_framed(framed);
    let summary = resolved(&input.inner, input.plan);
    let primary = ConfigPlan::from_bytes(ConfigPlan::PRIMARY_BYTES);
    let matches = ConfigPlan {
        scenario: primary.scenario,
        ..input.plan
    } == primary;
    Ok(SeedSummary {
        axes: modes::<SimplexCertificateMock>(&input.inner),
        ..summary
    }
    .with([if matches {
        "twin_config_primary"
    } else {
        "twin_config_secondary"
    }]))
}

/// The keyed bytes of stream `part` of seed `i` of `name`.
fn keyed(name: &str, part: &str, i: usize, len: usize) -> Vec<u8> {
    SeedRng::new(&format!("{name}/{part}"), i).bytes(len)
}

/// The prefix of a Mallory seed: the config extensions and the schedule.
const MALLORY_PREFIX: usize = PAYLOAD_OFFSET + SCHEDULE_LEN;

/// Mallory seeds: the campaign extensions, a role byte that steps through
/// every role, keyed action bytes and a keyed entropy tape.
fn mallory_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut tape = vec![encode_role(AdversaryRole::from_index(
                i % AdversaryRole::COUNT,
            ))];
            tape.extend(keyed(name, "schedule", i, SCHEDULE_STEPS));
            tape.extend(framed_tape(name, MALLORY_PREFIX, i, count));
            FramedInput {
                extensions: campaign(i),
                tape,
            }
            .encode()
        })
        .collect()
}

fn inspect_mallory(data: &[u8]) -> Result<SeedSummary, String> {
    let input = MalloryFuzzInput::decode_raw(data).0;
    let schedule = Schedule::decode(&input.raw_bytes);
    Ok(SeedSummary {
        axes: modes::<SimplexCertificateMock>(&input),
        ..resolved(&input, schedule)
    }
    .with_axis(format!("mallory_role_{:?}", schedule.role())))
}

/// `summary` as the result of an inspection.
fn found(summary: Option<SeedSummary>) -> Result<SeedSummary, String> {
    summary.ok_or_else(|| "outside the generator's bounds".to_string())
}

fn gray_summary(data: &[u8]) -> Option<SeedSummary> {
    let (run, plan) = gray::decode(&GrayFailureInput::new(data.to_vec()));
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
    Some(
        SeedSummary {
            params: format!("{plan:?} {}", params_of(&run)),
            raw_bytes: data.to_vec(),
            axes: modes::<SimplexCertificateMock>(&run),
        }
        .with([kind, direction, start]),
    )
}

fn rollback_summary(data: &[u8]) -> Option<SeedSummary> {
    let (run, plan) = rollback::decode(&RollbackInput::new(data.to_vec()));
    Some(
        SeedSummary {
            params: format!("{plan:?} {}", params_of(&run)),
            raw_bytes: data.to_vec(),
            axes: modes::<SimplexCertificateMock>(&run),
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

/// The longest isolation of a blackout seed, in milliseconds.
const BLACKOUT_MAX_ISOLATE_MS: u64 = 3_000;

/// The longest crash of a blackout seed, in milliseconds.
const BLACKOUT_MAX_DOWN_MS: u64 = 2_000;

/// A blackout seed of at most `max_blackouts` blackouts, each with a
/// moderate isolation and crash.
fn blackout_summary(data: &[u8], max_blackouts: usize) -> Option<SeedSummary> {
    let input: blackout::FuzzInput = decoded(data).ok()?;
    let moderate = input.blackouts.len() <= max_blackouts
        && input.blackouts.iter().all(|blackout| {
            blackout.isolate_ms <= BLACKOUT_MAX_ISOLATE_MS
                && blackout.down_ms <= BLACKOUT_MAX_DOWN_MS
        });
    if !moderate {
        return None;
    }
    let mut summary = SeedSummary::new(
        format!(
            "{:?}",
            blackout::FuzzInput {
                raw_bytes: Vec::new(),
                ..input.clone()
            }
        ),
        input.raw_bytes.clone(),
        [if input.absent {
            "blackout_absent"
        } else {
            "blackout_all_present"
        }],
    )
    .with_axis(format!("blackouts_{}", input.blackouts.len()));
    let base = blackout::base_input(input.raw_bytes.clone());
    summary
        .axes
        .extend(reach_axes(|| reach::record_engine_and_network_plans(&base)));
    for blackout in &input.blackouts {
        summary = summary.with([
            if blackout.crash_mask == 0 {
                "blackout_crash_mask_zero"
            } else {
                "blackout_crash_mask_nonzero"
            },
            if blackout.relink_first {
                "blackout_relink_first"
            } else {
                "blackout_relink_last"
            },
        ]);
    }
    Some(summary)
}

fn blackout_cert_mock_summary(data: &[u8]) -> Option<SeedSummary> {
    blackout_summary(data, blackout::MAX_BLACKOUTS)
}

fn blackout_wots_c_summary(data: &[u8]) -> Option<SeedSummary> {
    blackout_summary(data, 2)
}

/// The most containers of a flood seed.
const FLOOD_MAX_CONTAINERS: u64 = 45;

fn flood_summary(data: &[u8]) -> Option<SeedSummary> {
    let input: flood::FuzzInput = decoded(data).ok()?;
    if input.required_containers > FLOOD_MAX_CONTAINERS {
        return None;
    }
    Some(
        SeedSummary::new(
            format!(
                "{:?}",
                flood::FuzzInput {
                    raw_bytes: Vec::new(),
                    ..input.clone()
                }
            ),
            input.raw_bytes.clone(),
            [if input.optimistic_views.get() == 0 {
                "flood_lookahead_zero"
            } else {
                "flood_lookahead_nonzero"
            }],
        )
        .with_axis(format!("flood_term_{}", input.term_length.get()))
        .with_axis(format!("flood_bursts_{}", input.bursts)),
    )
}

fn floor_summary(data: &[u8]) -> Option<SeedSummary> {
    let input: FloorFuzzInput = decoded(data).ok()?;
    let floor_mode = match input.mode {
        FloorMode::LateJoiner {
            restart_lower_floor: false,
        } => "floor_late_joiner",
        FloorMode::LateJoiner {
            restart_lower_floor: true,
        } => "floor_late_joiner_restart",
        FloorMode::ClusterBootstrap => "floor_cluster_bootstrap",
    };
    let configuration = input.base.configuration;
    let axes = reach_axes(|| {
        reach::record_handoff(input.base.handoff);
        reach::record_partition(&input.base.partition);
        reach::record_engine_and_network_plans(&input.base);
    });
    Some(
        SeedSummary {
            params: format!(
                "{:?} {:?} {} {} {}",
                input.mode,
                input.floor_view,
                input.bootstrap_parent_delta,
                input.required_above_floor,
                params_of(&input.base)
            ),
            raw_bytes: input.base.runtime_tape().to_vec(),
            axes,
        }
        .with([floor_mode])
        .with_axis(format!(
            "floor_n{}_f{}",
            configuration.n, configuration.faults
        )),
    )
}

/// The containers of an evidence seed.
const EVIDENCE_CONTAINERS: RangeInclusive<u64> = 20..=36;

fn evidence_summary(data: &[u8]) -> Option<SeedSummary> {
    let input: evidence::FuzzInput = decoded(data).ok()?;
    if !EVIDENCE_CONTAINERS.contains(&input.required_containers) {
        return None;
    }
    Some(
        SeedSummary::new(
            format!(
                "{:?}",
                evidence::FuzzInput {
                    raw_bytes: Vec::new(),
                    ..input.clone()
                }
            ),
            input.raw_bytes.clone(),
            [
                if input.track_historical_votes {
                    "evidence_track_historical"
                } else {
                    "evidence_untracked"
                },
                if input.optimistic_views.get() == 0 {
                    "evidence_lookahead_zero"
                } else {
                    "evidence_lookahead_nonzero"
                },
            ],
        )
        .with_axis(format!("evidence_term_{}", input.term_length.get())),
    )
}

fn release_summary(data: &[u8]) -> Option<SeedSummary> {
    let input: release::FuzzInput = decoded(data).ok()?;
    let mut axes = Vec::new();
    match &input.network {
        None => axes.push("release_baseline"),
        Some(faults) => {
            axes.push("release_faulted");
            axes.push(if faults.partition == 0 {
                "release_partition_connected"
            } else {
                "release_partition_split"
            });
            axes.push(if faults.success_percent == 100 {
                "release_links_lossless"
            } else {
                "release_links_lossy"
            });
        }
    }
    Some(SeedSummary::new(
        format!("{:?}", input.network),
        input.raw_bytes.clone(),
        axes,
    ))
}

/// The extra steps of a proposal-switch seed.
const PROPOSAL_SWITCH_EXTRA: RangeInclusive<usize> = 5..=20;

fn proposal_switch_summary(data: &[u8]) -> Option<SeedSummary> {
    let input: proposal_switch::FuzzInput = decoded(data).ok()?;
    let extra = input.steps.len() - proposal_switch::CANONICAL_STEPS;
    if !PROPOSAL_SWITCH_EXTRA.contains(&extra) {
        return None;
    }
    let mut summary = SeedSummary::new(format!("{:?}", input.steps), input.raw_bytes, []);
    for step in &input.steps {
        summary = summary
            .with_axis(format!("proposal_switch_op_{:?}", step.op))
            .with_axis(format!("proposal_switch_view_{}", step.view))
            .with_axis(format!("proposal_switch_proposal_{}", step.p));
    }
    Some(summary)
}

/// The decode labels of the standard targets, and both liveness regimes.
const STANDARD_AXES: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::PARTITION_CONNECTED,
    mode::PARTITION_STATIC,
    mode::PARTITION_ADAPTIVE,
    mode::DEGRADED_ACTIVE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::CERTIFY_PENDING,
    mode::CERTIFY_CANCEL,
    mode::WITHHOLD_ACTIVE,
    mode::SIZES_ARMED,
    mode::REPORTING_NON_SOLO,
    fault::KNOBS_SAFE,
    fault::KNOBS_AGGRESSIVE,
    fault::CONGESTION_TEMP,
    fault::CONGESTION_PERSIST,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::CHANNEL_CUT_PERSIST,
    axes::LIVENESS_BOUND,
    axes::SAFETY_ONLY,
];

const CLOG_AXES: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::CLOG_ACTIVE,
    axes::LIVENESS_BOUND,
    axes::SAFETY_ONLY,
];

const SLOW_AXES: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::SLOW_ACTIVE,
    axes::LIVENESS_BOUND,
    axes::SAFETY_ONLY,
];

const COMPOUND_AXES: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
    axes::LIVENESS_BOUND,
    axes::SAFETY_ONLY,
];

const AUDIT_AXES: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::PARTITION_CONNECTED,
    mode::PARTITION_STATIC,
    mode::PARTITION_ADAPTIVE,
    mode::DEGRADED_ACTIVE,
    mode::CERTIFY_PENDING,
    mode::CERTIFY_CANCEL,
    mode::WITHHOLD_ACTIVE,
    mode::REJECT_CERT_ARMED,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    axes::LIVENESS_BOUND,
    axes::SAFETY_ONLY,
];

const N7_AXES: &[&str] = &[
    mode::N7,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::CERTIFY_PENDING,
    mode::CERTIFY_CANCEL,
    mode::WITHHOLD_ACTIVE,
    mode::REPORTING_NON_SOLO,
    mode::REJECT_CERT_ARMED,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
    fault::STORAGE_IO_TWO_VICTIMS,
    axes::LIVENESS_BOUND,
    axes::SAFETY_ONLY,
];

const NOTARIZE_OMISSION_AXES: &[&str] = &[
    "notarize_omission_victim_0",
    "notarize_omission_victim_1",
    "notarize_omission_victim_2",
    "notarize_omission_victim_3",
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::SIZES_ARMED,
    mode::REPORTING_NON_SOLO,
];

/// The labels of the campaign extensions: every term class, lookahead class,
/// handoff and forwarding policy.
const CAMPAIGN_AXES: &[&str] = &[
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
    mode::SIZES_ARMED,
    mode::REPORTING_NON_SOLO,
];

const FAST_AXES: &[&str] = &[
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
    mode::SIZES_ARMED,
    mode::REPORTING_NON_SOLO,
    "fast_slow_certifiers",
    "fast_prompt_certifiers",
];

const CAMPAIGN_CLOG_AXES: &[&str] = &[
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
    mode::SIZES_ARMED,
    mode::REPORTING_NON_SOLO,
    fault::CLOG_ACTIVE,
];

const CHAOS_AXES: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    fault::KNOBS_SAFE,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
];

const TWINS_MUTATOR_AXES: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_1,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_ZERO,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::STRATEGY_SMALL,
    mode::STRATEGY_FUTURE,
    mode::STRATEGY_ANY,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
];

const VRF_AXES: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::SIZES_ARMED,
    mode::REPORTING_NON_SOLO,
    fault::KNOBS_SAFE,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
];

const VRF_STRATEGY_AXES: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::FORWARDING_DISABLED,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::STRATEGY_SMALL,
    mode::STRATEGY_FUTURE,
    mode::STRATEGY_ANY,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
];

const VRF_AUDIT_AXES: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::F0,
    mode::F1,
    mode::PARTITION_CONNECTED,
    mode::PARTITION_STATIC,
    mode::PARTITION_ADAPTIVE,
    mode::DEGRADED_ACTIVE,
    mode::WITHHOLD_ACTIVE,
    fault::KNOBS_SAFE,
    fault::KNOBS_AGGRESSIVE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::CHANNEL_CUT_PERSIST,
];

const STORAGE_COPY_AXES: &[&str] = &[
    "storage_copy_view_0",
    "storage_copy_view_1",
    "storage_copy_view_2",
    "storage_copy_view_3",
    "storage_copy_view_4",
    "storage_copy_view_5",
    "storage_copy_view_6",
    "storage_copy_view_7",
    "storage_copy_delay_0",
    "storage_copy_delay_1",
    "storage_copy_delay_2",
    "storage_copy_delay_3",
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_1,
    mode::TERM_MULTI,
];

const GHOST_AXES: &[&str] = &[
    "ghost_identity_0",
    "ghost_identity_1",
    "ghost_identity_2",
    "ghost_identity_3",
    "ghost_silent",
    "ghost_engine",
    "ghost_free",
    "ghost_held",
    mode::PARTITION_CONNECTED,
    mode::PARTITION_STATIC,
    mode::DEGRADED_ACTIVE,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
];

const TWIN_CONFIG_AXES: &[&str] = &[
    "twin_config_primary",
    "twin_config_secondary",
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_1,
    mode::TERM_MULTI,
];

const MALLORY_AXES: &[&str] = &[
    "mallory_role_Honest",
    "mallory_role_Disrupter",
    "mallory_role_Conflicter",
    "mallory_role_Nuller",
    "mallory_role_Equivocator",
    "mallory_role_Impersonator",
    "mallory_role_Outdated",
    "mallory_role_NullifyOnly",
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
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
    mode::N4,
    mode::N5,
    mode::N6,
    mode::N7,
    mode::TERM_1,
    mode::TERM_MULTI,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
];

const ROLLBACK_AXES: &[&str] = &[
    "rollback_crash",
    "rollback_no_crash",
    "rollback_isolate",
    "rollback_no_isolate",
    "rollback_cut",
    "rollback_hold",
    mode::N4,
    mode::N5,
    mode::N6,
    mode::N7,
];

const BLACKOUT_AXES: &[&str] = &[
    "blackout_absent",
    "blackout_all_present",
    "blackout_crash_mask_zero",
    "blackout_crash_mask_nonzero",
    "blackout_relink_first",
    "blackout_relink_last",
    "blackouts_1",
    "blackouts_2",
    "blackouts_3",
    fault::KNOBS_SAFE,
    fault::KNOBS_AGGRESSIVE,
    fault::CONGESTION_TEMP,
    fault::CONGESTION_PERSIST,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::CHANNEL_CUT_PERSIST,
];

const WOTS_C_BLACKOUT_AXES: &[&str] = &[
    "blackout_absent",
    "blackout_all_present",
    "blackout_crash_mask_zero",
    "blackout_crash_mask_nonzero",
    "blackout_relink_first",
    "blackout_relink_last",
    "blackouts_1",
    "blackouts_2",
    fault::KNOBS_SAFE,
    fault::KNOBS_AGGRESSIVE,
    fault::CONGESTION_TEMP,
    fault::CONGESTION_PERSIST,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::CHANNEL_CUT_PERSIST,
];

const FLOOD_AXES: &[&str] = &[
    "flood_term_1",
    "flood_term_2",
    "flood_term_3",
    "flood_term_4",
    "flood_term_5",
    "flood_lookahead_zero",
    "flood_lookahead_nonzero",
    "flood_bursts_1",
    "flood_bursts_2",
    "flood_bursts_3",
    "flood_bursts_4",
    "flood_bursts_5",
    "flood_bursts_6",
];

const FLOOR_AXES: &[&str] = &[
    "floor_late_joiner",
    "floor_late_joiner_restart",
    "floor_cluster_bootstrap",
    "floor_n4_f0",
    "floor_n4_f1",
    "floor_n7_f1",
    "floor_n7_f2",
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::PARTITION_CONNECTED,
    mode::PARTITION_STATIC,
    mode::PARTITION_ADAPTIVE,
    fault::KNOBS_SAFE,
    fault::KNOBS_AGGRESSIVE,
    fault::CONGESTION_TEMP,
    fault::CONGESTION_PERSIST,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::CHANNEL_CUT_PERSIST,
];

const EVIDENCE_AXES: &[&str] = &[
    "evidence_track_historical",
    "evidence_untracked",
    "evidence_lookahead_zero",
    "evidence_lookahead_nonzero",
    "evidence_term_1",
    "evidence_term_2",
    "evidence_term_3",
    "evidence_term_4",
    "evidence_term_5",
];

const RELEASE_AXES: &[&str] = &[
    "release_baseline",
    "release_faulted",
    "release_partition_connected",
    "release_partition_split",
    "release_links_lossless",
    "release_links_lossy",
];

const PROPOSAL_SWITCH_AXES: &[&str] = &[
    "proposal_switch_op_Canonical",
    "proposal_switch_op_LeaderNotarize",
    "proposal_switch_op_Notarize",
    "proposal_switch_op_Finalize",
    "proposal_switch_op_Nullify",
    "proposal_switch_op_Notarization",
    "proposal_switch_op_Finalization",
    "proposal_switch_op_Nullification",
    "proposal_switch_view_1",
    "proposal_switch_view_2",
    "proposal_switch_proposal_0",
    "proposal_switch_proposal_1",
    "proposal_switch_proposal_2",
];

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
    max_bytes: usize,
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
        max_bytes,
        required_axes,
        generate,
        inspect,
        execute,
    }
}

const STANDARD_PREFIX: usize = FramedInput::<catalog::Standard>::PREFIX_LEN;
const CAMPAIGN_PREFIX: usize = CampaignInput::PREFIX_LEN;
const TWINS_MUTATOR_PREFIX: usize = TwinsMutatorInput::PREFIX_LEN;

/// Runs `data` as a target of input `T` does: nothing when it does not
/// decode.
fn run<'a, T: arbitrary::Arbitrary<'a>>(data: &'a [u8], entry: impl FnOnce(T)) {
    if let Ok(input) = decoded::<T>(data) {
        entry(input);
    }
}

/// Every Simplex fuzz target.
pub const TARGETS: [SeedTarget; 47] = [
    constructed(
        "exp_simplex_bls12381_vrf_audit",
        "VrfAudit",
        VrfAuditInput::PREFIX_LEN,
        VRF_AUDIT_AXES,
        |count| {
            framed("exp_simplex_bls12381_vrf_audit", count, |i| {
                (
                    base::<LowCapVrfN4>(i, VRF_CONTAINERS),
                    term(i),
                    network::<LowCapVrfN4>(i, &[0, 14, 7, 15, 3]),
                    strategy(i),
                    withhold(i),
                    knobs(i),
                    congestion(i),
                    hetero(i),
                    channel_cut(i),
                    fault_profile(i),
                )
            })
        },
        inspect_vrf_audit,
        |data| {
            run(data, |input: VrfAuditInput| {
                fuzz_audit_with::<SimplexBls12381ThresholdVrf>(input.into_fuzz_input(), false);
            });
        },
    ),
    constructed(
        "exp_simplex_bls12381_vrf_chaos",
        "VrfChaos",
        VrfChaosInput::PREFIX_LEN,
        VRF_AXES,
        |count| {
            framed("exp_simplex_bls12381_vrf_chaos", count, |i| {
                (
                    base::<LowCapVrfN4>(i, VRF_CONTAINERS),
                    term(i),
                    knobs(i),
                    congestion(i),
                    hetero(i),
                    channel_cut(i),
                    storage_io(i),
                    fault_profile(i),
                )
            })
        },
        inspect_vrf_chaos,
        |data| {
            run(data, |input: VrfChaosInput| {
                fuzz::<SimplexBls12381ThresholdVrf, Chaos, CodeCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_bls12381_vrf_twins_mutator",
        "VrfTwinsMutator",
        VrfTwinsMutatorInput::PREFIX_LEN,
        VRF_STRATEGY_AXES,
        |count| {
            framed("exp_simplex_bls12381_vrf_twins_mutator", count, |i| {
                (
                    base::<LowCapVrfN4>(i, VRF_CONTAINERS),
                    term(i),
                    strategy(i),
                    knobs(i),
                    congestion(i),
                    hetero(i),
                    channel_cut(i),
                )
            })
        },
        inspect_vrf_twins_mutator,
        |data| {
            run(data, |input: VrfTwinsMutatorInput| {
                fuzz::<SimplexBls12381ThresholdVrf, TwinsMutator, CodeCoverage>(
                    input.into_fuzz_input(),
                );
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_attributable_audit",
        "Audit",
        AuditInput::PREFIX_LEN,
        AUDIT_AXES,
        |count| framed("exp_simplex_cert_mock_attributable_audit", count, audit),
        inspect_audit::<SimplexCertificateMockAttributable>,
        |data| run(data, fuzz_audit_input::<SimplexCertificateMockAttributable>),
    ),
    constructed(
        "exp_simplex_cert_mock_attributable_n7_audit",
        "N7Audit",
        N7AuditInput::PREFIX_LEN,
        N7_AXES,
        |count| framed("exp_simplex_cert_mock_attributable_n7_audit", count, n7),
        inspect_n7,
        |data| run(data, fuzz_n7_audit::<SimplexCertificateMockAttributable>),
    ),
    constructed(
        "exp_simplex_cert_mock_attributable_twins_campaign_audit",
        "Campaign",
        CAMPAIGN_PREFIX,
        CAMPAIGN_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_attributable_twins_campaign_audit",
                count,
                campaign,
            )
        },
        inspect_campaign,
        |data| {
            run(data, |input: CampaignInput| {
                fuzz_twins_audit::<SimplexCertificateMockAttributable, TwinsCampaign>(
                    input.into_fuzz_input(),
                );
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_audit_notarize_omission",
        "NotarizeOmission",
        NotarizeOmissionInput::PREFIX_LEN,
        NOTARIZE_OMISSION_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_audit_notarize_omission",
                count,
                |i| {
                    (
                        base::<StandardN4>(i, CONTAINERS),
                        NotarizeOmissionExt {
                            victim: pick(&[0, 1, 2, 3], i),
                            handoff: pick(&[0, 30, 50, 10, 40, 63, 21], i),
                        },
                    )
                },
            )
        },
        inspect_notarize_omission,
        |data| run(data, fuzz_notarize_omission_input::<SimplexCertificateMock>),
    ),
    constructed(
        "exp_simplex_cert_mock_audit",
        "Audit",
        AuditInput::PREFIX_LEN,
        AUDIT_AXES,
        |count| framed("exp_simplex_cert_mock_audit", count, audit),
        inspect_audit::<SimplexCertificateMock>,
        |data| run(data, fuzz_audit_input::<SimplexCertificateMock>),
    ),
    guided(
        "exp_simplex_cert_mock_blackout",
        "Blackout",
        MAX_SEED_BYTES,
        BLACKOUT_AXES,
        |count| {
            select(
                "exp_simplex_cert_mock_blackout",
                count,
                GUIDED_LENGTHS,
                BLACKOUT_AXES,
                blackout_cert_mock_summary,
            )
        },
        |data| found(blackout_cert_mock_summary(data)),
        |data| run(data, blackout::fuzz),
    ),
    constructed(
        "exp_simplex_cert_mock_byzantine_first_leader",
        "Standard",
        STANDARD_PREFIX,
        STANDARD_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_byzantine_first_leader",
                count,
                standard,
            )
        },
        inspect_standard,
        |data| {
            run(
                data,
                fuzz::<SimplexCertificateMockByzantineFirstLeader, Standard, CodeCoverage>,
            );
        },
    ),
    constructed(
        "exp_simplex_cert_mock_byzzfuzz",
        "Campaign",
        CAMPAIGN_PREFIX,
        CAMPAIGN_AXES,
        |count| framed("exp_simplex_cert_mock_byzzfuzz", count, campaign),
        inspect_campaign,
        |data| {
            run(data, |input: CampaignInput| {
                fuzz_cert_mock::<Byzzfuzz, CodeCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_chaos_hosts",
        "Chaos",
        ChaosInput::PREFIX_LEN,
        CHAOS_AXES,
        |count| framed("exp_simplex_cert_mock_chaos_hosts", count, chaos),
        inspect_chaos_hosts,
        |data| {
            run(data, |input: ChaosInput| {
                fuzz_chaos_hosts::<SimplexCertificateMock>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_chaos_twins",
        "Campaign",
        CAMPAIGN_PREFIX,
        CAMPAIGN_AXES,
        |count| framed("exp_simplex_cert_mock_chaos_twins", count, campaign),
        inspect_campaign,
        |data| {
            run(data, |input: CampaignInput| {
                fuzz_cert_mock::<ChaosTwins, CodeCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_chaos",
        "Chaos",
        ChaosInput::PREFIX_LEN,
        CHAOS_AXES,
        |count| framed("exp_simplex_cert_mock_chaos", count, chaos),
        inspect_chaos,
        |data| {
            run(data, |input: ChaosInput| {
                fuzz_cert_mock::<Chaos, CodeCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_clog",
        "StandardClog",
        ClogInput::PREFIX_LEN,
        CLOG_AXES,
        |count| slotted::<_, ClogExt>("exp_simplex_cert_mock_clog", count, gapped_standard, slot),
        inspect_clog,
        |data| {
            run(data, |input: ClogInput| {
                clogged(input).run(fuzz_cert_mock::<Standard, CodeCoverage>);
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_compound",
        "StandardCompound",
        CompoundInput::PREFIX_LEN,
        COMPOUND_AXES,
        |count| {
            slotted::<_, CompoundExt>(
                "exp_simplex_cert_mock_compound",
                count,
                gapped_standard,
                compound_slot,
            )
        },
        inspect_compound,
        |data| {
            run(data, |input: CompoundInput| {
                compound::fuzz_cert_mock(enveloped(input));
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_fast",
        "Fast",
        FastInput::PREFIX_LEN,
        FAST_AXES,
        |count| {
            framed("exp_simplex_cert_mock_fast", count, |i| {
                (
                    BaseExt::<FastN4> {
                        slow_certifiers: (i / 2) % 2 == 1,
                        mailbox: pick(&[0, 0, 9, 14], i),
                        ..base(i, CONTAINERS)
                    },
                    term(i),
                )
            })
        },
        inspect_fast,
        |data| {
            run(data, |input: FastInput| {
                fuzz_cert_mock::<Standard, CodeCoverage>(fast(input));
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_faulty_net",
        "Standard",
        STANDARD_PREFIX,
        STANDARD_AXES,
        |count| framed("exp_simplex_cert_mock_faulty_net", count, standard),
        inspect_standard,
        |data| run(data, fuzz_cert_mock::<FaultyNet, CodeCoverage>),
    ),
    guided(
        "exp_simplex_cert_mock_flood",
        "Flood",
        MAX_SEED_BYTES,
        FLOOD_AXES,
        |count| {
            select(
                "exp_simplex_cert_mock_flood",
                count,
                GUIDED_LENGTHS,
                FLOOD_AXES,
                flood_summary,
            )
        },
        |data| found(flood_summary(data)),
        |data| run(data, flood::fuzz),
    ),
    guided(
        "exp_simplex_cert_mock_floor_audit",
        "Floor",
        MAX_SEED_BYTES,
        FLOOR_AXES,
        |count| {
            select(
                "exp_simplex_cert_mock_floor_audit",
                count,
                GUIDED_LENGTHS,
                FLOOR_AXES,
                floor_summary,
            )
        },
        |data| found(floor_summary(data)),
        |data| run(data, fuzz_floor_audit::<SimplexCertificateMockAttributable>),
    ),
    constructed(
        "exp_simplex_cert_mock_ghost_cluster",
        "Ghost",
        FramedInput::<catalog::Ghost>::PREFIX_LEN,
        GHOST_AXES,
        |count| {
            framed("exp_simplex_cert_mock_ghost_cluster", count, |i| {
                (
                    base::<StandardN4>(i, CONTAINERS),
                    term(i),
                    GhostNetExt {
                        static_partition: pick(&[false, true, false], i),
                        degraded: pick(&[7, 0, 7, 7, 3], i),
                        victim: pick(&[0, 1, 2, 3, 4, 5, 6, 7], i),
                        static_part_seed: u16::from(byte(i * 5)),
                    },
                    GhostExt {
                        byte: byte(i * 43) & 0x7f,
                    },
                )
            })
        },
        inspect_ghost,
        |data| run(data, ghost::fuzz::<SimplexCertificateMock>),
    ),
    guided(
        "exp_simplex_cert_mock_gray_failure",
        "GrayFailure",
        MAX_SEED_BYTES,
        GRAY_AXES,
        |count| {
            select(
                "exp_simplex_cert_mock_gray_failure",
                count,
                GUIDED_LENGTHS,
                GRAY_AXES,
                gray_summary,
            )
        },
        |data| found(gray_summary(data)),
        |data| run(data, gray::fuzz::<SimplexCertificateMock>),
    ),
    constructed(
        "exp_simplex_cert_mock_hb_state_cov",
        "Standard",
        STANDARD_PREFIX,
        STANDARD_AXES,
        |count| framed("exp_simplex_cert_mock_hb_state_cov", count, standard),
        inspect_standard,
        |data| run(data, fuzz_cert_mock::<Standard, HappensBeforeStateCoverage>),
    ),
    constructed(
        "exp_simplex_cert_mock_hb",
        "Standard",
        STANDARD_PREFIX,
        STANDARD_AXES,
        |count| framed("exp_simplex_cert_mock_hb", count, standard),
        inspect_standard,
        |data| run(data, fuzz_cert_mock::<Standard, HappensBeforeCoverage>),
    ),
    constructed(
        "exp_simplex_cert_mock_mallory",
        "Mallory",
        MALLORY_PREFIX,
        MALLORY_AXES,
        |count| mallory_seeds("exp_simplex_cert_mock_mallory", count),
        inspect_mallory,
        |data| {
            let input = MalloryFuzzInput::decode_raw(data);
            mallory_observe_input(data);
            fuzz_cert_mock::<MalloryContainer, CodeCoverage>(input.0);
        },
    ),
    guided(
        "exp_simplex_cert_mock_rollback",
        "Rollback",
        MAX_SEED_BYTES,
        ROLLBACK_AXES,
        |count| {
            select(
                "exp_simplex_cert_mock_rollback",
                count,
                GUIDED_LENGTHS,
                ROLLBACK_AXES,
                rollback_summary,
            )
        },
        |data| found(rollback_summary(data)),
        |data| run(data, rollback::fuzz::<SimplexCertificateMock>),
    ),
    constructed(
        "exp_simplex_cert_mock_shuffled_twins_mutator",
        "TwinsMutator",
        TWINS_MUTATOR_PREFIX,
        TWINS_MUTATOR_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_shuffled_twins_mutator",
                count,
                twins_mutator,
            )
        },
        inspect_twins_mutator,
        |data| {
            run(data, |input: TwinsMutatorInput| {
                fuzz::<SimplexCertificateMockCustomRoundRobin, TwinsMutator, CodeCoverage>(
                    input.into_fuzz_input(),
                );
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_slow",
        "StandardSlow",
        SlowInput::PREFIX_LEN,
        SLOW_AXES,
        |count| slotted::<_, SlowExt>("exp_simplex_cert_mock_slow", count, gapped_standard, slot),
        inspect_slow,
        |data| {
            run(data, |input: SlowInput| {
                slowed(input).run(fuzz_cert_mock::<Standard, CodeCoverage>);
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_stale_restart",
        "StorageCopy",
        FramedInput::<catalog::StorageCopy>::PREFIX_LEN,
        STORAGE_COPY_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_stale_restart",
                count,
                storage_copy_ext,
            )
        },
        inspect_storage_copy,
        |data| run(data, storage_copy::fuzz::<storage_copy::StaleRestart>),
    ),
    constructed(
        "exp_simplex_cert_mock_state_cov",
        "Standard",
        STANDARD_PREFIX,
        STANDARD_AXES,
        |count| framed("exp_simplex_cert_mock_state_cov", count, standard),
        inspect_standard,
        |data| run(data, fuzz_cert_mock::<Standard, StateCoverage>),
    ),
    constructed(
        "exp_simplex_cert_mock_twin_config",
        "TwinConfig",
        FramedInput::<catalog::TwinConfig>::PREFIX_LEN,
        TWIN_CONFIG_AXES,
        |count| twin_config_seeds("exp_simplex_cert_mock_twin_config", count),
        inspect_twin_config,
        |data| {
            run(
                data,
                twin_config::fuzz_twin_config::<SimplexCertificateMock>,
            )
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twin_terms",
        "TwinConfig",
        FramedInput::<catalog::TwinConfig>::PREFIX_LEN,
        TWIN_CONFIG_AXES,
        |count| twin_config_seeds("exp_simplex_cert_mock_twin_terms", count),
        inspect_twin_config,
        |data| run(data, twin_config::fuzz_twin_terms::<SimplexCertificateMock>),
    ),
    constructed(
        "exp_simplex_cert_mock_twins_campaign_audit",
        "Campaign",
        CAMPAIGN_PREFIX,
        CAMPAIGN_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_twins_campaign_audit",
                count,
                campaign,
            )
        },
        inspect_campaign,
        |data| {
            run(data, |input: CampaignInput| {
                fuzz_twins_audit::<SimplexCertificateMock, TwinsCampaign>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twins_campaign_clog",
        "CampaignClog",
        CampaignClogInput::PREFIX_LEN,
        CAMPAIGN_CLOG_AXES,
        |count| {
            slotted::<_, ClogExt>(
                "exp_simplex_cert_mock_twins_campaign_clog",
                count,
                campaign,
                slot,
            )
        },
        inspect_campaign_clog,
        |data| {
            run(data, |input: CampaignClogInput| {
                clogged(input).run(fuzz_cert_mock::<TwinsCampaign, CodeCoverage>);
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twins_campaign_hb",
        "Campaign",
        CAMPAIGN_PREFIX,
        CAMPAIGN_AXES,
        |count| framed("exp_simplex_cert_mock_twins_campaign_hb", count, campaign),
        inspect_campaign,
        |data| {
            run(data, |input: CampaignInput| {
                fuzz_cert_mock::<TwinsCampaign, HappensBeforeCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twins_campaign_state_cov",
        "Campaign",
        CAMPAIGN_PREFIX,
        CAMPAIGN_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_twins_campaign_state_cov",
                count,
                campaign,
            )
        },
        inspect_campaign,
        |data| {
            run(data, |input: CampaignInput| {
                fuzz_cert_mock::<TwinsCampaign, StateCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twins_campaign",
        "Campaign",
        CAMPAIGN_PREFIX,
        CAMPAIGN_AXES,
        |count| framed("exp_simplex_cert_mock_twins_campaign", count, campaign),
        inspect_campaign,
        |data| {
            run(data, |input: CampaignInput| {
                fuzz_cert_mock::<TwinsCampaign, CodeCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twins_midcopy",
        "StorageCopy",
        FramedInput::<catalog::StorageCopy>::PREFIX_LEN,
        STORAGE_COPY_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_twins_midcopy",
                count,
                storage_copy_ext,
            )
        },
        inspect_storage_copy,
        |data| run(data, storage_copy::fuzz::<storage_copy::Twin>),
    ),
    constructed(
        "exp_simplex_cert_mock_twins_mutator_audit",
        "TwinsMutator",
        TWINS_MUTATOR_PREFIX,
        TWINS_MUTATOR_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_twins_mutator_audit",
                count,
                twins_mutator,
            )
        },
        inspect_twins_mutator,
        |data| {
            run(data, |input: TwinsMutatorInput| {
                fuzz_twins_audit::<SimplexCertificateMock, TwinsMutator>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twins_mutator_hb",
        "TwinsMutator",
        TWINS_MUTATOR_PREFIX,
        TWINS_MUTATOR_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_twins_mutator_hb",
                count,
                twins_mutator,
            )
        },
        inspect_twins_mutator,
        |data| {
            run(data, |input: TwinsMutatorInput| {
                fuzz_cert_mock::<TwinsMutator, HappensBeforeCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twins_mutator_state_cov",
        "TwinsMutator",
        TWINS_MUTATOR_PREFIX,
        TWINS_MUTATOR_AXES,
        |count| {
            framed(
                "exp_simplex_cert_mock_twins_mutator_state_cov",
                count,
                twins_mutator,
            )
        },
        inspect_twins_mutator,
        |data| {
            run(data, |input: TwinsMutatorInput| {
                fuzz_cert_mock::<TwinsMutator, StateCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock_twins_mutator",
        "TwinsMutator",
        TWINS_MUTATOR_PREFIX,
        TWINS_MUTATOR_AXES,
        |count| framed("exp_simplex_cert_mock_twins_mutator", count, twins_mutator),
        inspect_twins_mutator,
        |data| {
            run(data, |input: TwinsMutatorInput| {
                fuzz_cert_mock::<TwinsMutator, CodeCoverage>(input.into_fuzz_input());
            });
        },
    ),
    constructed(
        "exp_simplex_cert_mock",
        "Standard",
        STANDARD_PREFIX,
        STANDARD_AXES,
        |count| standard_seeds("exp_simplex_cert_mock", count),
        inspect_standard,
        |data| run(data, fuzz_cert_mock::<Standard, CodeCoverage>),
    ),
    guided(
        "exp_simplex_ed25519_equivocation_evidence",
        "Evidence",
        MAX_SEED_BYTES,
        EVIDENCE_AXES,
        |count| {
            select(
                "exp_simplex_ed25519_equivocation_evidence",
                count,
                GUIDED_LENGTHS,
                EVIDENCE_AXES,
                evidence_summary,
            )
        },
        |data| found(evidence_summary(data)),
        |data| run(data, evidence::fuzz),
    ),
    guided(
        "exp_simplex_ed25519_release_restart",
        "ReleaseRestart",
        MAX_SEED_BYTES,
        RELEASE_AXES,
        |count| {
            select(
                "exp_simplex_ed25519_release_restart",
                count,
                GUIDED_LENGTHS,
                RELEASE_AXES,
                release_summary,
            )
        },
        |data| found(release_summary(data)),
        |data| run(data, release::fuzz),
    ),
    guided(
        "exp_simplex_secp256r1_proposal_switch",
        "ProposalSwitch",
        MAX_SEED_BYTES,
        PROPOSAL_SWITCH_AXES,
        |count| {
            select(
                "exp_simplex_secp256r1_proposal_switch",
                count,
                LONG_LENGTHS,
                PROPOSAL_SWITCH_AXES,
                proposal_switch_summary,
            )
        },
        |data| found(proposal_switch_summary(data)),
        |data| run(data, proposal_switch::fuzz),
    ),
    guided(
        "exp_simplex_wots_c_blackout",
        "Blackout",
        MAX_SEED_BYTES,
        WOTS_C_BLACKOUT_AXES,
        |count| {
            select(
                "exp_simplex_wots_c_blackout",
                count,
                GUIDED_LENGTHS,
                WOTS_C_BLACKOUT_AXES,
                blackout_wots_c_summary,
            )
        },
        |data| found(blackout_wots_c_summary(data)),
        |data| run(data, blackout::fuzz_wots_c),
    ),
];

fn audit(i: usize) -> catalog::Audit {
    (
        base(i, CONTAINERS),
        term(i),
        network::<StandardN4>(i, STANDARD_CONFIGURATIONS),
        strategy(i),
        withhold(i),
        RejectCertExt {
            reject_cert: pick(&[true, false, true], i),
        },
        knobs(i),
        congestion(i),
        hetero(i),
        channel_cut(i),
        fault_profile(i),
    )
}

fn n7(i: usize) -> catalog::N7Audit {
    (
        base::<StandardN7>(i, CONTAINERS),
        term(i),
        network::<StandardN7>(i, N7_CONFIGURATIONS),
        strategy(i),
        withhold(i),
        RejectCertExt {
            reject_cert: pick(&[true, false, true], i),
        },
        knobs(i),
        congestion(i),
        hetero(i),
        channel_cut(i),
        fault_profile(i),
        storage_io(i),
    )
}

fn twins_mutator(i: usize) -> catalog::TwinsMutator {
    (
        base(i, CONTAINERS),
        term(i),
        strategy(i),
        knobs(i),
        congestion(i),
        hetero(i),
        channel_cut(i),
    )
}

/// A storage-copy plan for every seed: 13 is coprime to the 32 plans, so the
/// seeds of a batch take distinct plans.
fn storage_copy_ext(i: usize) -> catalog::StorageCopy {
    (
        base(i, CONTAINERS),
        term(i),
        StorageCopyExt {
            plan: byte(i * 13) % (storage_copy::PLAN_MAX + 1),
        },
    )
}

/// Twin-config seeds: every fourth keeps the primary's settings (the zero
/// slot), the others take keyed slots.
fn twin_config_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    framed(name, count, |i| {
        let raw_slot = if i % 4 == 0 {
            [0; TwinConfigExt::LEN]
        } else {
            let bytes = keyed(name, "twin-config", i, TwinConfigExt::LEN);
            std::array::from_fn(|b| bytes[b])
        };
        (
            base::<StandardN4>(i, CONTAINERS),
            term(i),
            TwinConfigExt { raw_slot },
        )
    })
}

/// One row of a covering array and its seed: a row of the Simplex mode space
/// ([`reach_audit::SIMPLEX_MODES`], [`covering_seeds`]) or of the joint
/// profile of a target in [`reach_audit::JOINTS`] ([`joint_covering_seeds`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveringSeed {
    /// The target the seed is for. A row of the Simplex mode space is for the
    /// standard target with a cyclic elector and for the BLS12-381 VRF audit
    /// target with a dynamic one; a joint row is for its profile's target.
    pub target: &'static str,
    /// The values of the row: one of each axis, in axis order, or the values
    /// of an extra cell and the mildest value of each other axis. A row of a
    /// stacked pair of the compound profile takes the pair in place of its
    /// compound value.
    pub values: Vec<&'static AxisValue>,
    /// The seed of the row on its target.
    pub data: Vec<u8>,
}

/// The rows of the covering array: for the standard target's profile
/// ([`reach_audit::CYCLIC_MODES`]), then the BLS12-381 VRF audit target's
/// ([`reach_audit::DYNAMIC_MODES`]), its 2-wise covering rows
/// ([`reach::JointProfile::covering_rows`]) and one row per extra cell of the
/// cyclic profile, whose other axes take the cyclic elector, a connected
/// network and the default knobs; the dynamic profile has no extra cell. The valid cells of the two profiles are those of
/// [`reach_audit::SIMPLEX_MODES`], so the rows cover each target's cells and
/// the whole space.
pub fn covering_rows() -> Vec<Vec<&'static AxisValue>> {
    let mut rows = reach_audit::CYCLIC_MODES.covering_rows();
    for cell in reach_audit::CYCLIC_MODES.extra {
        let mut row: Vec<&'static AxisValue> = cell.values.iter().collect();
        row.extend([
            &reach_audit::ELECTOR_CYCLIC,
            &reach_audit::CONNECTED,
            &reach_audit::KNOBS_DEFAULT,
        ]);
        rows.push(row);
    }
    assert!(
        reach_audit::DYNAMIC_MODES.extra.is_empty(),
        "a dynamic extra cell has no covering row"
    );
    rows.extend(reach_audit::DYNAMIC_MODES.covering_rows());
    rows
}

/// Whether `row` takes the value `value`.
fn takes(row: &[&AxisValue], value: &AxisValue) -> bool {
    row.iter().any(|taken| taken.name == value.name)
}

/// The term selector of terms of `views` views.
fn term_selector(views: u64) -> u8 {
    (0..16)
        .find(|&term| {
            TermExt {
                term,
                lookahead: 0,
                handoff: 0,
            }
            .term_length()
            .get()
                == views
        })
        .expect("a selector of every term length the row takes")
}

/// The term length of a covering row without a term value: two views, so
/// its handoff can pipeline.
const COVERING_DEFAULT_TERM: u64 = 2;

/// The term extension of `row`: its term length ([`COVERING_DEFAULT_TERM`]
/// for a row without one), lookahead and handoff.
fn covering_term(row: &[&AxisValue]) -> TermExt {
    let views = [
        (&reach_audit::TERM_1, 1),
        (&reach_audit::TERM_2, 2),
        (&reach_audit::TERM_3, 3),
        (&reach_audit::TERM_4, 4),
    ]
    .into_iter()
    .find(|(value, _)| takes(row, value))
    .map_or(COVERING_DEFAULT_TERM, |(_, views)| views);
    let views_byte = u8::try_from(views).expect("a term fits a byte");
    let class = [
        (&reach_audit::LOOKAHEAD_INSIDE, Lookahead::Inside),
        (&reach_audit::LOOKAHEAD_BOUNDARY, Lookahead::Boundary),
        (&reach_audit::LOOKAHEAD_ABOVE, Lookahead::Above),
    ]
    .into_iter()
    .find(|(value, _)| takes(row, value))
    .map(|(_, class)| class);
    // An exact lookahead of `n` views takes selector `0x08 | (n - 1)`, which
    // the decoder keeps below its cap of `views + 2`.
    let exact = [
        (&reach_audit::LOOKAHEAD_2, 2),
        (&reach_audit::LOOKAHEAD_3, 3),
    ]
    .into_iter()
    .find(|(value, _)| takes(row, value))
    .map(|(_, views): (_, u8)| 0x08 | (views - 1));
    let lookahead = exact
        .or_else(|| class.map(|class| lookahead(class, views_byte)))
        .unwrap_or(0);
    let handoff = if takes(row, &reach_audit::HANDOFF_STAGE_MODE) {
        128
    } else if takes(row, &reach_audit::HANDOFF_VOTE_MODE) {
        255
    } else {
        0
    };
    TermExt {
        term: term_selector(views),
        lookahead,
        handoff,
    }
}

/// The partition selector of `row`: static for a partition that heals,
/// connected otherwise.
fn covering_partition(row: &[&AxisValue]) -> u8 {
    u8::from(takes(row, &reach_audit::PARTITION_THEN_HEAL))
}

/// The container selector of a covering seed of the standard target: eight
/// containers, which span two four-view terms.
const COVERING_CONTAINERS: u8 = 7;

/// The container selector of a covering seed of the BLS12-381 VRF target:
/// four containers, the most the VRF seed batches take ([`VRF_CONTAINERS`]).
const COVERING_VRF_CONTAINERS: u8 = 3;

/// The configuration selector of each committee value on the standard
/// profile ([`StandardN4`]): four nodes with one fault, five and six nodes.
const STANDARD_COMMITTEES: [(&AxisValue, u8); 3] = [
    (&reach_audit::N4, 0),
    (&reach_audit::N5, 12),
    (&reach_audit::N6, 13),
];

/// The configuration selector of each committee value on the seven-node
/// profile ([`StandardN7`]): five and six nodes, and seven with two faults,
/// the configuration most of its inputs take.
const N7_COMMITTEES: [(&AxisValue, u8); 3] = [
    (&reach_audit::N5, 10),
    (&reach_audit::N6, 11),
    (&reach_audit::N7, 0),
];

/// The configuration selector of the committee value `row` takes in
/// `committees`, if any.
fn covering_committee(row: &[&AxisValue], committees: &[(&AxisValue, u8)]) -> Option<u8> {
    committees
        .iter()
        .find(|(value, _)| takes(row, value))
        .map(|(_, selector)| *selector)
}

/// The extensions of a cyclic row on the standard target: the row's term,
/// partition, knobs, channel cut, storage plan and committee on the mild
/// defaults of every other field, on four nodes with one fault for a row
/// without a committee.
fn covering_standard(row: &[&AxisValue]) -> catalog::Standard {
    let mut extensions = <catalog::Standard as ConfigTuple>::mild_default();
    extensions.0.containers = COVERING_CONTAINERS;
    extensions.1 = covering_term(row);
    extensions.2.partition = covering_partition(row);
    if let Some(configuration) = covering_committee(row, &STANDARD_COMMITTEES) {
        extensions.2.configuration = configuration;
    }
    extensions.5 = covering_knobs(row);
    if takes(row, &reach_audit::PERSISTENT_CUT) {
        extensions.8 = COVERING_PERSISTENT_CUT;
    }
    if let Some(storage) = covering_storage(row) {
        extensions.10 = storage;
    }
    extensions
}

/// The knobs of `row`: one liveness-safe or aggressive knob, or the defaults.
fn covering_knobs(row: &[&AxisValue]) -> KnobsExt {
    let knobs = if takes(row, &reach_audit::KNOBS_LIVENESS_SAFE) {
        10
    } else if takes(row, &reach_audit::KNOBS_AGGRESSIVE) {
        14
    } else {
        0
    };
    KnobsExt {
        raw: [knobs, 0, 0, 0],
    }
}

/// The channel cut of a row that takes a persistent cut.
const COVERING_PERSISTENT_CUT: ChannelCutExt = ChannelCutExt { raw: [7, 0] };

/// The extensions of a dynamic row on the BLS12-381 VRF audit target: the
/// row's partition, knobs and channel cut on the mild defaults of every other
/// field, on four nodes with one fault.
fn covering_vrf(row: &[&AxisValue]) -> catalog::VrfAudit {
    let mut extensions = <catalog::VrfAudit as ConfigTuple>::mild_default();
    extensions.0.containers = COVERING_VRF_CONTAINERS;
    extensions.1 = covering_term(row);
    extensions.2.partition = covering_partition(row);
    extensions.5 = covering_knobs(row);
    if takes(row, &reach_audit::PERSISTENT_CUT) {
        extensions.8 = COVERING_PERSISTENT_CUT;
    }
    extensions
}

/// The extensions of a row of the seven-node audit target: the row's
/// handoff, partition, committee, knobs, channel cut and storage plan on the
/// mild defaults of every other field, which reject no certification.
fn covering_n7(row: &[&AxisValue]) -> catalog::N7Audit {
    let mut extensions = <catalog::N7Audit as ConfigTuple>::mild_default();
    extensions.0.containers = COVERING_CONTAINERS;
    extensions.1 = covering_term(row);
    extensions.2.partition = covering_partition(row);
    if let Some(configuration) = covering_committee(row, &N7_COMMITTEES) {
        extensions.2.configuration = configuration;
    }
    extensions.6 = covering_knobs(row);
    if takes(row, &reach_audit::PERSISTENT_CUT) {
        extensions.9 = COVERING_PERSISTENT_CUT;
    }
    if let Some(storage) = covering_storage(row) {
        extensions.11 = storage;
    }
    extensions
}

/// The storage bytes of I/O errors on reads, writes and syncs at a 20% rate
/// from step 1 on ([`StorageIoExt`]).
const COVERING_IO_ERROR: [u8; 2] = [4 | (6 << 3), 2 | (1 << 3)];

/// The storage bytes of I/O errors on restarts at a 20% rate from step 1 on.
const COVERING_IO_RESTART: [u8; 2] = [7, 2 | (1 << 3)];

/// The storage bytes of each storage value but the plan that is off: the
/// I/O errors and the I/O errors on restarts above and, on the chaos
/// targets, a bit flip, each from step 1 on. Two victims take the I/O
/// errors on the first and a second plan drawn from the tape.
const COVERING_STORAGE_IO: [(&AxisValue, [u8; 2]); 6] = [
    (&reach_audit::STORAGE_IO_ERROR, COVERING_IO_ERROR),
    (&reach_audit::STORAGE_IO_ON_RESTART, COVERING_IO_RESTART),
    (&reach_audit::STORAGE_IO_BITFLIP, [6, (1 << 3) | (1 << 6)]),
    (&reach_audit::CONNECTED_IO_ERROR, COVERING_IO_ERROR),
    (&reach_audit::CONNECTED_IO_RESTART, COVERING_IO_RESTART),
    (&reach_audit::CONNECTED_TWO_VICTIMS, COVERING_IO_ERROR),
];

/// The storage plan of the storage value `row` takes, if any.
fn covering_storage(row: &[&AxisValue]) -> Option<StorageIoExt> {
    COVERING_STORAGE_IO
        .iter()
        .find(|(value, _)| takes(row, value))
        .map(|(_, raw)| StorageIoExt { raw: *raw })
}

/// The extensions of a row of the chaos targets: the row's handoff, knobs
/// and storage plan on the mild defaults of every other field.
fn covering_chaos(row: &[&AxisValue]) -> catalog::Chaos {
    let mut extensions = <catalog::Chaos as ConfigTuple>::mild_default();
    extensions.0.containers = COVERING_CONTAINERS;
    extensions.1 = covering_term(row);
    extensions.2 = covering_knobs(row);
    if let Some(storage) = covering_storage(row) {
        extensions.6 = storage;
    }
    extensions
}

/// The compound plan slot of `row` from the keyed bytes `keyed`: its first
/// byte arms the axes the row's compound values stack (the decoder arms the
/// axes `1 + slot[0] % 7`), and the other bytes draw the plans.
fn covering_compound_slot(row: &[&AxisValue], keyed: &[u8]) -> [u8; PLAN_SLOT_BYTES] {
    let axes = [
        (&reach_audit::CLOG, Axes::CLOG),
        (&reach_audit::SLOW, Axes::SLOW),
        (&reach_audit::CUT, Axes::THIRD),
        (&reach_audit::CLOG_AND_SLOW, Axes::CLOG | Axes::SLOW),
        (&reach_audit::CLOG_AND_CUT, Axes::CLOG | Axes::THIRD),
        (&reach_audit::SLOW_AND_CUT, Axes::SLOW | Axes::THIRD),
    ]
    .into_iter()
    .filter(|(value, _)| takes(row, value))
    .fold(0, |stacked, (_, axes)| stacked | axes);
    assert_ne!(axes, 0, "a compound row stacks an axis");
    let mut slot: [u8; PLAN_SLOT_BYTES] = std::array::from_fn(|b| keyed[b]);
    slot[0] = axes - 1;
    slot
}

/// The most keyed candidates [`first_taking`] tries for one row.
const JOINT_COVERING_CANDIDATES: usize = 64;

/// The first of the candidates `candidate(rng)`, each drawn from the keyed
/// stream `key` and candidate index, whose decode-mode labels on `target`
/// take every value of `row`, if one does.
fn first_taking(
    target: &str,
    row: &[&AxisValue],
    key: &str,
    candidate: impl Fn(&mut SeedRng) -> Vec<u8>,
) -> Option<Vec<u8>> {
    let profiled = reach_audit::TARGETS
        .iter()
        .find(|profiled| profiled.profile.target == target)
        .expect("a profiled target");
    (0..JOINT_COVERING_CANDIDATES)
        .map(|index| candidate(&mut SeedRng::new(key, index)))
        .find(|data| {
            let labels = reach_axes(|| (profiled.decode)(data));
            row.iter()
                .all(|value| value.holds(|label| labels.contains(label)))
        })
}

/// The framed seed of `extensions` with a tape of `rng`, of the shortest
/// length a framed seed takes.
fn keyed_framed<T: ConfigTuple>(extensions: T, rng: &mut SeedRng) -> Vec<u8> {
    let prefix_len = FramedInput::<T>::PREFIX_LEN;
    let len = MIN_SEED_BYTES.max(prefix_len + MIN_TAPE_LEN);
    FramedInput {
        extensions,
        tape: rng.bytes(len - prefix_len),
    }
    .encode()
}

/// The seed of row `index`, `row`, of the joint profile of `target`: the row's
/// extensions, a keyed plan slot on the compound target and a keyed tape,
/// from the first candidate whose decode-mode labels take every value of
/// the row ([`first_taking`]).
fn joint_covering_seed(
    target: &'static str,
    index: usize,
    row: Vec<&'static AxisValue>,
) -> CoveringSeed {
    let key = format!("{target}/joint-covering/{index}");
    let data = first_taking(target, &row, &key, |rng| match target {
        "exp_simplex_cert_mock" => keyed_framed(covering_standard(&row), rng),
        "exp_simplex_cert_mock_attributable_n7_audit" => keyed_framed(covering_n7(&row), rng),
        "exp_simplex_cert_mock_chaos" | "exp_simplex_cert_mock_chaos_hosts" => {
            keyed_framed(covering_chaos(&row), rng)
        }
        "exp_simplex_cert_mock_compound" => {
            let slot = covering_compound_slot(&row, &rng.bytes(PLAN_SLOT_BYTES));
            let prefix_len = CompoundInput::PREFIX_LEN;
            let len = MIN_SEED_BYTES.max(prefix_len + MIN_TAPE_LEN);
            SlottedFramedInput {
                extensions: covering_standard(&row),
                plan: CompoundExt::decode_slot(&slot),
                tape: rng.bytes(len - prefix_len),
            }
            .encode()
        }
        _ => unreachable!("{target} has no joint covering seed"),
    })
    .unwrap_or_else(|| panic!("no candidate of {target} takes {row:?}"));
    CoveringSeed {
        target,
        values: row,
        data,
    }
}

/// The seeds of the 2-wise covering rows ([`reach::JointProfile::covering_rows`])
/// of the joint profile of every target in [`reach_audit::JOINTS`] but the
/// BLS12-381 VRF audit target, whose rows [`covering_seeds`] gives. Each seed
/// is the first keyed candidate whose decoded labels take every value of its
/// row. With the standard target's rows of [`covering_seeds`], which take its
/// extra cells, they take every valid cell of each target's profile.
pub fn joint_covering_seeds() -> Vec<CoveringSeed> {
    reach_audit::JOINTS
        .iter()
        .filter(|joint| !std::ptr::eq(joint.profile, &reach_audit::DYNAMIC_MODES))
        .flat_map(|joint| {
            joint_rows(joint.profile)
                .into_iter()
                .enumerate()
                .map(|(index, row)| joint_covering_seed(joint.target, index, row))
        })
        .collect()
}

/// The rows of `profile` for [`joint_covering_seeds`]: its 2-wise covering
/// rows and, on the compound profile, one row per stacked pair (its extra
/// cells) on four nodes, with no storage plan, the `Wait` handoff and the
/// default knobs. The extra cells of the standard target's profile lie in
/// rows of [`covering_seeds`].
fn joint_rows(profile: &'static reach::JointProfile) -> Vec<Vec<&'static AxisValue>> {
    let mut rows = profile.covering_rows();
    if std::ptr::eq(profile, &reach_audit::COMPOUND_MODES) {
        for cell in profile.extra {
            let mut row: Vec<&'static AxisValue> = cell.values.iter().collect();
            row.extend([
                &reach_audit::N4,
                &reach_audit::STORAGE_OFF,
                &reach_audit::HANDOFF_WAIT,
                &reach_audit::KNOBS_DEFAULT,
            ]);
            rows.push(row);
        }
    }
    rows
}

/// The rows of the connected seeds of the standard batch, in the axis order
/// of the standard target's profile ([`reach_audit::COMMITTEE_MODES`]): each
/// valid cell of that profile with the connected fault schedule
/// ([`reach_audit::CONNECTED`]) lies in a row of its class, the last row's
/// aggressive knob the only safety-only value.
const CONNECTED_ROWS: [[&AxisValue; 7]; 5] = {
    use reach_audit::{
        CONNECTED, ELECTOR_CYCLIC, HANDOFF_STAGE_MODE, HANDOFF_VOTE_MODE, HANDOFF_WAIT,
        KNOBS_AGGRESSIVE, KNOBS_DEFAULT, KNOBS_LIVENESS_SAFE, LOOKAHEAD_ABOVE, LOOKAHEAD_BOUNDARY,
        LOOKAHEAD_INSIDE, LOOKAHEAD_ZERO, N4, N5, N6, TERM_1, TERM_2, TERM_4,
    };
    [
        [
            &TERM_1,
            &LOOKAHEAD_ZERO,
            &HANDOFF_WAIT,
            &ELECTOR_CYCLIC,
            &CONNECTED,
            &KNOBS_DEFAULT,
            &N4,
        ],
        [
            &TERM_2,
            &LOOKAHEAD_INSIDE,
            &HANDOFF_STAGE_MODE,
            &ELECTOR_CYCLIC,
            &CONNECTED,
            &KNOBS_LIVENESS_SAFE,
            &N5,
        ],
        [
            &TERM_4,
            &LOOKAHEAD_BOUNDARY,
            &HANDOFF_VOTE_MODE,
            &ELECTOR_CYCLIC,
            &CONNECTED,
            &KNOBS_DEFAULT,
            &N6,
        ],
        [
            &TERM_2,
            &LOOKAHEAD_ABOVE,
            &HANDOFF_WAIT,
            &ELECTOR_CYCLIC,
            &CONNECTED,
            &KNOBS_LIVENESS_SAFE,
            &N4,
        ],
        [
            &TERM_4,
            &LOOKAHEAD_ZERO,
            &HANDOFF_STAGE_MODE,
            &ELECTOR_CYCLIC,
            &CONNECTED,
            &KNOBS_AGGRESSIVE,
            &N5,
        ],
    ]
};

/// Whether seed `i` of the standard batch is a connected seed: every fourth
/// from the fourth, so no [`quiet`] seed is one, and a batch of 20 seeds
/// holds one of each row of [`CONNECTED_ROWS`].
const fn connected(i: usize) -> bool {
    i % 4 == 3
}

/// The row of [`CONNECTED_ROWS`] of connected seed `i`: the rows in turn.
fn connected_row(i: usize) -> &'static [&'static AxisValue; 7] {
    &CONNECTED_ROWS[(i / 4) % CONNECTED_ROWS.len()]
}

/// The extensions of seed `i` of the standard target: those of
/// [`gapped_standard`] with the storage plan three steps ahead
/// ([`storage_io_ahead`]). A [`gapped`] seed is quiet, so its plan stays off,
/// and no connected seed replaces it. Every plan of [`storage_io`] that flips a
/// bit and that a run of the first 28 seeds admits (`standard_storage::admit`)
/// falls on a seed a connected seed replaces ([`connected`]), and so does every
/// admitted plan of I/O errors on restart one step ahead. Three steps ahead,
/// the seeds that no connected seed replaces admit every storage mode in a
/// batch of 20 or more: in the first 24, I/O errors on seeds 8, 16 and 20, bit
/// flips on 13 and 21, and I/O errors on restart on 1 and 5.
fn standard_target(i: usize) -> catalog::Standard {
    let mut extensions = gapped_standard(i);
    extensions.10 = storage_io_ahead(i, 3);
    extensions
}

/// `count` seeds of the standard target `name`: those of
/// [`standard_target`], with a connected seed at each index [`connected`]
/// picks. A connected seed has the extensions of its row
/// ([`covering_standard`]) with the container count of its index, and the
/// first keyed tape whose run takes every value of the row
/// ([`first_taking`]), or the first keyed tape when none of them does. The
/// search picks the bytes of a connected seed; the fallback makes generation
/// total.
fn standard_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    let mut seeds = framed(name, count, standard_target);
    for (i, seed) in seeds.iter_mut().enumerate() {
        if connected(i) {
            let row = connected_row(i);
            let mut extensions = covering_standard(row);
            extensions.0.containers = pick(CONTAINERS, i);
            let key = format!("{name}/connected/{i}");
            *seed = first_taking(name, row, &key, |rng| keyed_framed(extensions, rng))
                .unwrap_or_else(|| keyed_framed(extensions, &mut SeedRng::new(&key, 0)));
        }
    }
    seeds
}

/// `count` seeds of the target `name` that no search picks: the standard
/// target's seeds before its connected seeds replace every fourth
/// ([`standard_seeds`]), and the seeds of every other target. A test that
/// checks the reach of a batch takes these, so its outcome depends on no
/// search.
#[cfg(test)]
pub(crate) fn unsearched_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    match name {
        "exp_simplex_cert_mock" => framed(name, count, standard_target),
        _ => (TARGETS
            .iter()
            .find(|target| target.name == name)
            .expect("a seed target")
            .generate)(count),
    }
}

/// The most tapes [`covering_seed`] draws for one row.
const COVERING_TAPE_DRAWS: usize = 64;

/// The framed seed of `extensions` for `target`: the first keyed tape of the
/// row (`row_index`) whose run answers no handoff request on its own, so the
/// row's handoff is the one its applications decide.
fn covering_framed<T: ConfigTuple + Clone>(
    target: &str,
    row_index: usize,
    extensions: T,
) -> Vec<u8> {
    let prefix_len = FramedInput::<T>::PREFIX_LEN;
    let len = MIN_SEED_BYTES.max(prefix_len + MIN_TAPE_LEN);
    let key = format!("{target}/covering/{row_index}");
    (0..COVERING_TAPE_DRAWS)
        .map(|draw| {
            FramedInput {
                extensions: extensions.clone(),
                tape: SeedRng::new(&key, draw).bytes(len - prefix_len),
            }
            .encode()
        })
        .find(|data| {
            let framed = decode_input::<FramedInput<T>>(data).expect("a covering seed decodes");
            crate::arm_per_request(&framed.into_fuzz_input()).is_none()
        })
        .expect("three tapes in four leave the per-request answers unarmed")
}

/// The seed of row `row_index`, `row`, of [`covering_rows`].
pub fn covering_seed(row_index: usize, row: Vec<&'static AxisValue>) -> CoveringSeed {
    if takes(&row, &reach_audit::ELECTOR_DYNAMIC) {
        let target = "exp_simplex_bls12381_vrf_audit";
        let data = covering_framed(target, row_index, covering_vrf(&row));
        CoveringSeed {
            target,
            values: row,
            data,
        }
    } else {
        let target = "exp_simplex_cert_mock";
        let data = covering_framed(target, row_index, covering_standard(&row));
        CoveringSeed {
            target,
            values: row,
            data,
        }
    }
}

/// The seeds of every row of [`covering_rows`], in row order.
pub fn covering_seeds() -> Vec<CoveringSeed> {
    covering_rows()
        .into_iter()
        .enumerate()
        .map(|(index, row)| covering_seed(index, row))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus_fuzz_core::{
        bounds::quorum,
        reach::{CampaignReport, JointProfile, audit},
        seed_gen::{
            BATCH_COUNTS, DEFAULT_COUNT, MAX_COUNT, Verify, check_batch, fuzz_target_names,
        },
        utils::Partition,
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        path::PathBuf,
    };

    fn target(name: &str) -> &'static SeedTarget {
        TARGETS
            .iter()
            .find(|target| target.name == name)
            .expect("a registered target")
    }

    /// Counts the panic reports in the `.rs` files under `dir` and lists the
    /// files where one is printed with a macro other than `eprintln!`. It skips
    /// `src/integration`, whose tests read panic reports from the stderr of a
    /// child process and print none.
    fn scan_panic_reports(dir: &std::path::Path, found: &mut usize, on_stdout: &mut Vec<PathBuf>) {
        let needle = concat!("\"Panicked", " with raw_bytes");
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.ends_with("src/integration") {
                continue;
            }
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
    /// distinct parameters and raw bytes and lies in the size bounds, and its
    /// seeds that no search picks ([`unsearched_seeds`]) reach every required
    /// axis.
    #[test]
    fn seed_gen_batches_pass_the_decode_checks() {
        for count in BATCH_COUNTS.chain([MAX_COUNT]) {
            for target in &TARGETS {
                let name = format!("{} at {count}", target.name);
                let seeds = (target.generate)(count);
                assert_eq!(seeds.len(), count, "{name}");
                let unchecked_axes = SeedTarget {
                    required_axes: &[],
                    ..*target
                };
                let report = check_batch(&unchecked_axes, &seeds, Verify::Decode);
                assert!(report.passed(), "{name}: {:?}", report.failures);
                assert_eq!(report.unique_params, count, "{name}");
                assert_eq!(report.unique_raw_bytes, count, "{name}");
                let reach = check_batch(
                    target,
                    &unsearched_seeds(target.name, count),
                    Verify::Decode,
                );
                assert!(reach.passed(), "{name}: {:?}", reach.failures);
                assert!(reach.missing_axes.is_empty(), "{name}");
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
    /// hold its prefix or plan slot.
    #[test]
    fn seed_gen_inspectors_take_short_inputs() {
        for target in &TARGETS {
            for len in [0, 1, 4, 5, 16, 20, 21, 32] {
                let _ = (target.inspect)(&vec![0; len]);
                let _ = (target.inspect)(&vec![0xff; len]);
            }
        }
    }

    /// The batch of every profiled target, without the seeds a search picks
    /// ([`unsearched_seeds`]), passes its reach audit decode gate, without a
    /// short input.
    #[test]
    fn seed_gen_batches_pass_the_reach_audit_decode_gates() {
        for profiled in &reach_audit::TARGETS {
            let name = profiled.profile.target;
            let seeds = unsearched_seeds(name, DEFAULT_COUNT);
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

    /// Every gapped seed of the Standard, clog, slow-link and compound
    /// batches decodes to a run that must make progress, on four correct
    /// nodes split into blocks none of which is a quorum, with twelve
    /// required containers, more than one above the longest lead-in; a
    /// compound one arms the cut alone.
    #[test]
    fn the_gapped_standard_seeds_split_every_quorum() {
        let standard = (target("exp_simplex_cert_mock").generate)(DEFAULT_COUNT);
        let clog = (target("exp_simplex_cert_mock_clog").generate)(DEFAULT_COUNT);
        let slow = (target("exp_simplex_cert_mock_slow").generate)(DEFAULT_COUNT);
        let compound = (target("exp_simplex_cert_mock_compound").generate)(DEFAULT_COUNT);
        let gapped: Vec<_> = (0..DEFAULT_COUNT).filter(|&i| gapped(i)).collect();
        assert!(!gapped.is_empty());
        let mut inputs = Vec::new();
        for &i in &gapped {
            let framed: FramedInput<catalog::Standard> = super::decoded(&standard[i]).unwrap();
            inputs.push((i, framed.into_fuzz_input()));
            let framed: ClogInput = super::decoded(&clog[i]).unwrap();
            inputs.push((i, framed.into_fuzz_input().0));
            let framed: SlowInput = super::decoded(&slow[i]).unwrap();
            inputs.push((i, framed.into_fuzz_input().0));
            let framed: CompoundInput = super::decoded(&compound[i]).unwrap();
            let (input, ext) = framed.into_fuzz_input();
            let plans = ext.plans_for(input.configuration.n as usize);
            assert_eq!(plans.axes.bits(), Axes::THIRD, "seed {i}");
            inputs.push((i, input));
        }
        for (i, input) in inputs {
            assert!(crate::should_bound_standard_liveness(&input), "seed {i}");
            assert_eq!(input.configuration.faults, 0, "seed {i}");
            assert_eq!(input.required_containers, 12, "seed {i}");
            assert!(
                crate::MAX_LEAD_IN_BLOCKS + 1 < input.required_containers,
                "seed {i}"
            );
            let quorum = quorum(input.configuration.n);
            let Partition::Static(partition) = &input.partition else {
                panic!("seed {i}: {:?}", input.partition);
            };
            for block in 0..partition.block_count() {
                let size = partition
                    .blocks()
                    .iter()
                    .filter(|&&id| usize::from(id) == block)
                    .count();
                assert!(size < quorum as usize, "seed {i}: {partition:?}");
            }
        }
    }

    /// The connected seeds replace only every fourth seed of the standard
    /// batch from the fourth: each other seed is the seed no search picks
    /// ([`unsearched_seeds`]).
    #[test]
    fn the_connected_seeds_replace_only_their_indices() {
        let name = "exp_simplex_cert_mock";
        for count in BATCH_COUNTS.chain([DEFAULT_COUNT, MAX_COUNT]) {
            let seeds = (target(name).generate)(count);
            let unsearched = unsearched_seeds(name, count);
            assert_eq!(seeds.len(), unsearched.len(), "{count}");
            for (i, (seed, unsearched)) in seeds.iter().zip(&unsearched).enumerate() {
                if !connected(i) {
                    assert_eq!(seed, unsearched, "seed {i} of {count}");
                }
            }
        }
    }

    /// The first seed of fast targets runs through the target's entry.
    #[test]
    fn seed_gen_first_seeds_execute() {
        for name in [
            "exp_simplex_cert_mock_fast",
            "exp_simplex_cert_mock",
            "exp_simplex_secp256r1_proposal_switch",
        ] {
            let target = target(name);
            let seeds = (target.generate)(DEFAULT_COUNT);
            reach::reset();
            (target.execute)(&seeds[0]);
            reach::reset();
        }
    }

    /// The valid cells of `profile`: the names of each cell's values, and
    /// whether the cell has a safety-only value.
    fn valid_cells(profile: &'static JointProfile) -> Vec<(Vec<&'static str>, bool)> {
        reach::JointWitnesses::new(profile)
            .cells()
            .into_iter()
            .filter(|cell| cell.excluded.is_none())
            .map(|cell| (cell.values, cell.safety_only))
            .collect()
    }

    /// Whether a run of `row` witnesses the cell of `names`: the row takes
    /// every value of the cell, and has a safety-only value exactly when the
    /// cell has one (`safety_only`).
    fn row_witnesses(row: &[&AxisValue], (names, safety_only): &(Vec<&str>, bool)) -> bool {
        names
            .iter()
            .all(|name| row.iter().any(|value| value.name == *name))
            && row.iter().any(|value| value.safety_only) == *safety_only
    }

    /// Every row of the covering array is valid, and every valid cell of the
    /// Simplex mode space, pair or extra, lies in some row of its class; so
    /// does every valid cell of the cyclic and the dynamic profile, in a row
    /// of its target.
    #[test]
    fn the_covering_rows_cover_every_valid_cell() {
        let profile = &reach_audit::SIMPLEX_MODES;
        assert_eq!(profile.validate(), Ok(()));
        let rows = covering_rows();
        for row in &rows {
            for (index, first) in row.iter().enumerate() {
                for second in &row[index + 1..] {
                    assert!(
                        profile.exclusion(first.name, second.name).is_none(),
                        "{row:?}"
                    );
                }
            }
        }
        for cell in valid_cells(profile) {
            assert!(
                rows.iter().any(|row| row_witnesses(row, &cell)),
                "no row witnesses {cell:?}"
            );
        }
        let seeds = covering_seeds();
        let profiles = [
            ("exp_simplex_cert_mock", &reach_audit::CYCLIC_MODES),
            (
                "exp_simplex_bls12381_vrf_audit",
                &reach_audit::DYNAMIC_MODES,
            ),
        ];
        for (target, profile) in profiles {
            for cell in valid_cells(profile) {
                assert!(
                    seeds
                        .iter()
                        .any(|seed| seed.target == target && row_witnesses(&seed.values, &cell)),
                    "no row of {target} witnesses {cell:?}"
                );
            }
        }
        assert_eq!(rows, covering_rows());
    }

    /// The decode-mode labels of `seed` on its reach-audit target.
    fn decoded(seed: &CoveringSeed) -> BTreeMap<&'static str, u64> {
        let target = reach_audit::TARGETS
            .iter()
            .find(|target| target.profile.target == seed.target)
            .expect("a profiled target");
        audit::run_one(target, audit::Mode::Decode, &seed.data).0
    }

    /// Each covering seed decodes, through its target's decoder, to a run
    /// that takes every value of its row; the seeds are the same on every
    /// call.
    #[test]
    fn every_covering_seed_decodes_to_its_row() {
        let seeds = covering_seeds();
        assert_eq!(seeds, covering_seeds());
        for seed in &seeds {
            assert!(seed.data.len() >= MIN_SEED_BYTES, "{:?}", seed.values);
            let labels = decoded(seed);
            for value in &seed.values {
                assert!(
                    value.holds(|label| labels.contains_key(label)),
                    "{} of {:?}: {labels:?}",
                    value.name,
                    seed.values
                );
            }
        }
    }

    /// Each joint covering seed decodes, through its target's decoder, to a
    /// run that takes every value of its row; the seeds are the same on every
    /// call.
    #[test]
    fn every_joint_covering_seed_decodes_to_its_row() {
        let seeds = joint_covering_seeds();
        assert_eq!(seeds, joint_covering_seeds());
        for seed in &seeds {
            assert!(seed.data.len() >= MIN_SEED_BYTES, "{:?}", seed.values);
            let labels = decoded(seed);
            for value in &seed.values {
                assert!(
                    value.holds(|label| labels.contains_key(label)),
                    "{} {} of {:?}: {labels:?}",
                    seed.target,
                    value.name,
                    seed.values
                );
            }
        }
    }

    /// Each joint covering seed of the standard, seven-node and compound
    /// targets with a storage plan decodes to a run that records it, and on
    /// an all-honest or an invalid committee to one that records no storage
    /// fault (`standard_storage::admit`), so it takes only the plan that is
    /// off: no fault-schedule or storage value of the profiles needs a
    /// committee without a fault.
    #[test]
    fn a_storage_plan_without_a_fault_records_no_storage_fault() {
        let faultless: [(&str, &[u8]); 3] = [
            ("exp_simplex_cert_mock", &[14, 15]),
            ("exp_simplex_cert_mock_attributable_n7_audit", &[13, 14, 15]),
            ("exp_simplex_cert_mock_compound", &[14, 15]),
        ];
        let storage = [
            fault::STORAGE_IO_ACTIVE,
            fault::STORAGE_IO_BITFLIP,
            fault::STORAGE_IO_TWO_VICTIMS,
            crate::STORAGE_IO_RESTART,
        ];
        let seeds = joint_covering_seeds();
        for (target, selectors) in faultless {
            let planned: Vec<_> = seeds
                .iter()
                .filter(|seed| seed.target == target && covering_storage(&seed.values).is_some())
                .collect();
            assert!(!planned.is_empty(), "{target}");
            for seed in planned {
                assert!(
                    decoded(seed).contains_key(fault::STORAGE_IO_ACTIVE),
                    "{target} {:?}",
                    seed.values
                );
                for &selector in selectors {
                    let data = match target {
                        "exp_simplex_cert_mock" => {
                            let mut framed: FramedInput<catalog::Standard> =
                                super::decoded(&seed.data).unwrap();
                            framed.extensions.2.configuration = selector;
                            framed.encode()
                        }
                        "exp_simplex_cert_mock_attributable_n7_audit" => {
                            let mut framed: FramedInput<catalog::N7Audit> =
                                super::decoded(&seed.data).unwrap();
                            framed.extensions.2.configuration = selector;
                            framed.encode()
                        }
                        _ => {
                            let mut framed: CompoundInput = super::decoded(&seed.data).unwrap();
                            framed.extensions.2.configuration = selector;
                            framed.encode()
                        }
                    };
                    let labels = decoded(&CoveringSeed {
                        target,
                        values: Vec::new(),
                        data,
                    });
                    for label in storage {
                        assert!(
                            !labels.contains_key(label),
                            "{target} {selector} {:?}: {labels:?}",
                            seed.values
                        );
                    }
                }
            }
        }
    }

    /// The reach and Byzantine counts of one run of a covering seed.
    type CoveringRun<'a> = (
        &'a CoveringSeed,
        BTreeMap<&'static str, u64>,
        BTreeMap<&'static str, u64>,
    );

    /// The joint witnesses of the covering seeds of `runs`: each its
    /// target's reach and Byzantine counts.
    fn witnesses(runs: &[CoveringRun<'_>]) -> CampaignReport {
        let mut report = CampaignReport::with_joint("covering", &reach_audit::SIMPLEX_MODES);
        for (seed, reach, byzantine) in runs {
            report.record_run(seed.data.len(), None, reach, byzantine);
        }
        report
    }

    /// A decode audit of the covering seeds reaches every valid cell and
    /// executes none: each is decoded only, as no seed ran its oracles.
    #[test]
    fn a_decode_audit_of_the_covering_seeds_witnesses_no_cell() {
        let seeds = covering_seeds();
        let runs: Vec<_> = seeds
            .iter()
            .map(|seed| (seed, decoded(seed), BTreeMap::new()))
            .collect();
        let missing = witnesses(&runs).missing_pairs().expect("a joint report");
        assert_eq!(
            missing.len(),
            valid_cells(&reach_audit::SIMPLEX_MODES).len()
        );
        assert!(
            missing
                .iter()
                .all(|cell| cell.gap == reach::Gap::DecodedOnly),
            "{missing:?}"
        );
    }

    /// A connected covering row that also arms another fault family decodes
    /// to a run that takes no fault-schedule value: persistent congestion on
    /// the standard target, and a withheld block on it and on the BLS12-381
    /// VRF audit target. So does a joint row of the standard or seven-node
    /// target with a storage plan and persistent congestion or a withheld
    /// block.
    #[test]
    fn a_connected_row_with_another_fault_takes_no_fault_schedule() {
        let rows = covering_rows();
        let connected = |elector: &AxisValue| {
            rows.iter()
                .find(|row| takes(row, &reach_audit::CONNECTED) && takes(row, elector))
                .expect("a connected row")
                .clone()
        };
        let (cyclic, dynamic) = (
            connected(&reach_audit::ELECTOR_CYCLIC),
            connected(&reach_audit::ELECTOR_DYNAMIC),
        );
        let withhold = WithholdExt {
            draw: 7,
            view: 0,
            target: 0,
        };
        let mut congested = covering_standard(&cyclic);
        congested.6 = CongestionExt { raw: [7, 0] };
        let mut withheld = covering_standard(&cyclic);
        withheld.4 = withhold;
        let mut vrf_withheld = covering_vrf(&dynamic);
        vrf_withheld.4 = withhold;
        let (standard, vrf) = ("exp_simplex_cert_mock", "exp_simplex_bls12381_vrf_audit");
        let cases = [
            (
                standard,
                covering_framed(standard, 0, congested),
                fault::CONGESTION_PERSIST,
            ),
            (
                standard,
                covering_framed(standard, 0, withheld),
                mode::WITHHOLD_ACTIVE,
            ),
            (
                vrf,
                covering_framed(vrf, 0, vrf_withheld),
                mode::WITHHOLD_ACTIVE,
            ),
        ];
        for (target, data, fault) in cases {
            let labels = decoded(&CoveringSeed {
                target,
                values: Vec::new(),
                data,
            });
            let reached = |label: &str| labels.contains_key(label);
            assert!(reached(mode::PARTITION_CONNECTED), "{target}: {labels:?}");
            assert!(reached(fault), "{target}: {labels:?}");
            for value in [
                reach_audit::CONNECTED,
                reach_audit::PARTITION_THEN_HEAL,
                reach_audit::PERSISTENT_CUT,
            ] {
                assert!(!value.holds(reached), "{target} {}: {labels:?}", value.name);
            }
        }
        let n7 = "exp_simplex_cert_mock_attributable_n7_audit";
        let seeds = joint_covering_seeds();
        for (target, profile) in [
            (standard, &reach_audit::COMMITTEE_MODES),
            (n7, &reach_audit::N7_MODES),
        ] {
            let schedule = profile
                .axes
                .iter()
                .find(|axis| axis.name == "fault_schedule")
                .expect("a fault schedule")
                .values;
            let stored = seeds
                .iter()
                .find(|seed| {
                    seed.target == target && takes(&seed.values, &reach_audit::CONNECTED_IO_ERROR)
                })
                .expect("a storage row");
            let congestion = CongestionExt { raw: [7, 0] };
            let confounded = |congested: bool| {
                if target == n7 {
                    let mut framed: FramedInput<catalog::N7Audit> =
                        super::decoded(&stored.data).unwrap();
                    if congested {
                        framed.extensions.7 = congestion;
                    } else {
                        framed.extensions.4 = withhold;
                    }
                    framed.encode()
                } else {
                    let mut framed: FramedInput<catalog::Standard> =
                        super::decoded(&stored.data).unwrap();
                    if congested {
                        framed.extensions.6 = congestion;
                    } else {
                        framed.extensions.4 = withhold;
                    }
                    framed.encode()
                }
            };
            for (other, data) in [
                (fault::CONGESTION_PERSIST, confounded(true)),
                (mode::WITHHOLD_ACTIVE, confounded(false)),
            ] {
                let labels = decoded(&CoveringSeed {
                    target,
                    values: Vec::new(),
                    data,
                });
                let reached = |label: &str| labels.contains_key(label);
                assert!(reached(fault::STORAGE_IO_ACTIVE), "{target}: {labels:?}");
                assert!(reached(other), "{target}: {labels:?}");
                for value in schedule {
                    assert!(!value.holds(reached), "{target} {}: {labels:?}", value.name);
                }
            }
        }
    }

    /// The axis or extra-cell value of the Simplex mode space named `name`.
    fn value_named(name: &str) -> &'static AxisValue {
        let profile = &reach_audit::SIMPLEX_MODES;
        profile
            .axes
            .iter()
            .flat_map(|axis| axis.values)
            .chain(profile.extra.iter().flat_map(|cell| cell.values))
            .find(|value| value.name == name)
            .expect("a value of the space")
    }

    /// Whether a run that reached `labels` would witness the cell: it takes
    /// every value of the cell, and it takes a safety-only value exactly when
    /// the cell has one.
    fn labels_witness(
        labels: &BTreeMap<&'static str, u64>,
        (names, safety_only): &(Vec<&'static str>, bool),
    ) -> bool {
        let reached = |label: &str| labels.contains_key(label);
        let run_safety_only = reach_audit::SIMPLEX_MODES
            .axes
            .iter()
            .flat_map(|axis| axis.values)
            .any(|value| value.safety_only && value.holds(reached));
        names.iter().all(|name| value_named(name).holds(reached)) && run_safety_only == *safety_only
    }

    /// The valid cells that the run of seed `index` alone takes in its class,
    /// from each seed's decode-mode labels (`labels`).
    fn cells_only_in(
        labels: &[BTreeMap<&'static str, u64>],
        index: usize,
    ) -> Vec<Vec<&'static str>> {
        valid_cells(&reach_audit::SIMPLEX_MODES)
            .into_iter()
            .filter(|cell| {
                labels_witness(&labels[index], cell)
                    && labels
                        .iter()
                        .enumerate()
                        .all(|(other, labels)| other == index || !labels_witness(labels, cell))
            })
            .map(|(names, _)| names)
            .collect()
    }

    /// Every covering seed runs through its target's entry, and each valid
    /// cell of the Simplex mode space has a run that took it and reached its
    /// oracle: the end-of-run safety checks and the liveness verdict of its
    /// class, and for a three-view handoff cell its runtime event. The report
    /// prints the matrix.
    ///
    /// Planted controls on a checked row and a safety-only row of the
    /// standard target, each with cells no other row takes in their class:
    /// the audit names exactly those cells. With the row's safety label
    /// suppressed or its liveness verdict swapped for the other class's, each
    /// is unwitnessed. Without the row's run, each is not reached, or
    /// unwitnessed when a row of the other class still takes it; with every
    /// oracle label of the row stripped, decoded only, or unwitnessed so. At
    /// least one such cell is taken by no other row. Without the early
    /// handoff vote of the vote cell's run, or the staged block of the staged
    /// cell's, the audit names that cell alone as unwitnessed.
    #[test]
    fn every_valid_cell_has_an_oracle_witness() {
        use reach::{
            Gap,
            labels::oracle::{LIVENESS_CHECKED, LIVENESS_SAFETY_ONLY, SAFETY_MEASURED},
        };
        let seeds = covering_seeds();
        let runs: Vec<_> = seeds
            .iter()
            .map(|seed| {
                let target = reach_audit::TARGETS
                    .iter()
                    .find(|target| target.profile.target == seed.target)
                    .expect("a profiled target");
                let (reach, byzantine) = audit::run_one(target, audit::Mode::Execute, &seed.data);
                (seed, reach, byzantine)
            })
            .collect();
        let report = witnesses(&runs);
        let joint = report.joint.as_ref().expect("a joint report");
        println!("{} covering rows\n{}", seeds.len(), joint.format_text());
        assert_eq!(report.missing_pairs(), Some(Vec::new()));

        let labels: Vec<_> = seeds.iter().map(decoded).collect();
        let pairwise = reach_audit::CYCLIC_MODES.covering_rows().len();
        let row_of = |safety_only: bool| {
            (0..pairwise)
                .rev()
                .find(|index| {
                    seeds[*index].values.iter().any(|value| value.safety_only) == safety_only
                        && !cells_only_in(&labels, *index).is_empty()
                })
                .expect("a pairwise row that takes a cell alone")
        };
        let missing =
            |runs: &[CoveringRun<'_>]| witnesses(runs).missing_pairs().expect("a joint report");
        // Whether a seed other than `row` takes every value of the cell, in
        // either class: its executed run then still reaches the cell.
        let taken_elsewhere = |row: usize, names: &[&str]| {
            labels.iter().enumerate().any(|(other, labels)| {
                other != row
                    && names
                        .iter()
                        .all(|name| value_named(name).holds(|label| labels.contains_key(label)))
            })
        };
        // The cells only `row` takes in its class, each with `alone` as its
        // gap when no other seed takes it and unwitnessed otherwise.
        let expected = |row: usize, alone: Gap| -> Vec<reach::MissingCell> {
            cells_only_in(&labels, row)
                .into_iter()
                .map(|values| {
                    let gap = if taken_elsewhere(row, &values) {
                        Gap::Unwitnessed
                    } else {
                        alone
                    };
                    reach::MissingCell { values, gap }
                })
                .collect()
        };
        let mut taken_alone = 0;
        for (safety_only, verdict, swapped) in [
            (false, LIVENESS_CHECKED, LIVENESS_SAFETY_ONLY),
            (true, LIVENESS_SAFETY_ONLY, LIVENESS_CHECKED),
        ] {
            let row = row_of(safety_only);
            let mut without = runs.clone();
            without.remove(row);
            assert_eq!(missing(&without), expected(row, Gap::NotReached));
            let mut suppressed = runs.clone();
            suppressed[row].1.remove(SAFETY_MEASURED);
            assert_eq!(missing(&suppressed), expected(row, Gap::Unwitnessed));
            let mut swap = runs.clone();
            assert!(swap[row].1.remove(verdict).is_some(), "{verdict}");
            swap[row].1.insert(swapped, 1);
            assert_eq!(missing(&swap), expected(row, Gap::Unwitnessed));
            let mut stripped = runs.clone();
            for label in [SAFETY_MEASURED, LIVENESS_CHECKED, LIVENESS_SAFETY_ONLY] {
                stripped[row].1.remove(label);
            }
            assert_eq!(missing(&stripped), expected(row, Gap::DecodedOnly));
            taken_alone += expected(row, Gap::NotReached)
                .iter()
                .filter(|cell| cell.gap == Gap::NotReached)
                .count();
        }
        assert!(
            taken_alone > 0,
            "the controls name a cell no other row takes"
        );
        for extra in reach_audit::SIMPLEX_MODES.extra {
            let cell: Vec<&str> = extra.values.iter().map(|value| value.name).collect();
            let row = seeds
                .iter()
                .position(|seed| {
                    seed.values.len() == cell.len() + 3
                        && cell
                            .iter()
                            .zip(&seed.values)
                            .all(|(name, value)| *name == value.name)
                })
                .expect("a row of the extra cell");
            for event in extra.events {
                let mut suppressed = runs.clone();
                assert!(suppressed[row].1.remove(event).is_some(), "{event}");
                assert_eq!(
                    missing(&suppressed),
                    vec![reach::MissingCell {
                        values: cell.clone(),
                        gap: Gap::Unwitnessed,
                    }]
                );
            }
        }
    }

    /// Every row of each joint profile but the dynamic one ([`joint_rows`])
    /// is valid in its profile, and every valid cell of the profile, pair or
    /// extra, lies in a row of its class: on the standard target, a row of
    /// its profile or of the covering array, which takes its extra cells.
    #[test]
    fn the_joint_rows_cover_every_valid_cell_of_their_profiles() {
        for joint in &reach_audit::JOINTS {
            let profile = joint.profile;
            if std::ptr::eq(profile, &reach_audit::DYNAMIC_MODES) {
                continue;
            }
            assert_eq!(profile.validate(), Ok(()), "{}", profile.name);
            let mut rows = joint_rows(profile);
            for row in &rows {
                for (index, first) in row.iter().enumerate() {
                    for second in &row[index + 1..] {
                        assert!(
                            profile.exclusion(first.name, second.name).is_none(),
                            "{}: {row:?}",
                            profile.name
                        );
                    }
                }
            }
            if std::ptr::eq(profile, &reach_audit::COMMITTEE_MODES) {
                rows.extend(covering_rows());
            }
            for cell in valid_cells(profile) {
                assert!(
                    rows.iter().any(|row| row_witnesses(row, &cell)),
                    "no row of {} witnesses {cell:?}",
                    profile.name
                );
            }
        }
    }

    /// Each connected row takes one value of each axis of the standard
    /// target's profile, in axis order, with no excluded pair, and every
    /// valid cell of the profile with a connected network lies in a connected
    /// row of its class. The connected seeds of a batch of 20 take each row
    /// once, and no quiet seed is a connected one.
    #[test]
    fn the_connected_rows_cover_every_connected_cell() {
        let profile = &reach_audit::COMMITTEE_MODES;
        for row in &CONNECTED_ROWS {
            assert_eq!(row.len(), profile.axes.len());
            for (axis, value) in profile.axes.iter().zip(row) {
                assert!(
                    axis.values.iter().any(|known| known.name == value.name),
                    "{} on {}",
                    value.name,
                    axis.name
                );
            }
            for (index, first) in row.iter().enumerate() {
                for second in &row[index + 1..] {
                    assert!(
                        profile.exclusion(first.name, second.name).is_none(),
                        "{row:?}"
                    );
                }
            }
        }
        for cell in valid_cells(profile)
            .into_iter()
            .filter(|(names, _)| names.contains(&reach_audit::CONNECTED.name))
        {
            assert!(
                CONNECTED_ROWS.iter().any(|row| row_witnesses(row, &cell)),
                "no connected row witnesses {cell:?}"
            );
        }
        let taken: BTreeSet<usize> = (0..20)
            .filter(|&i| connected(i))
            .map(|i| {
                let names =
                    |row: &[&AxisValue]| row.iter().map(|value| value.name).collect::<Vec<_>>();
                CONNECTED_ROWS
                    .iter()
                    .position(|row| names(row) == names(connected_row(i)))
                    .expect("a connected row")
            })
            .collect();
        assert_eq!(taken.len(), CONNECTED_ROWS.len());
        assert!((0..MAX_COUNT).all(|i| !(connected(i) && quiet(i))));
    }

    /// The reach counts of a run that takes every value of `row` and passed
    /// its checks: each value's `all` labels and first `any` label, the
    /// end-of-run safety label and the verdict of the row's class.
    fn passed_row(row: &[&AxisValue]) -> BTreeMap<&'static str, u64> {
        let mut labels: BTreeMap<&'static str, u64> = row
            .iter()
            .flat_map(|value| value.all.iter().chain(value.any.first()))
            .map(|label| (*label, 1))
            .collect();
        for value in row {
            assert!(
                value.holds(|label| labels.contains_key(label)),
                "{} of {row:?}",
                value.name
            );
        }
        let verdict = if row.iter().any(|value| value.safety_only) {
            reach::labels::oracle::LIVENESS_SAFETY_ONLY
        } else {
            reach::labels::oracle::LIVENESS_CHECKED
        };
        labels.insert(reach::labels::oracle::SAFETY_MEASURED, 1);
        labels.insert(verdict, 1);
        labels
    }

    /// The cells of `profile` that `runs`, each a run's reach counts, leave
    /// without a witness, with their gaps.
    fn missing_cells(
        profile: &'static JointProfile,
        runs: impl IntoIterator<Item = BTreeMap<&'static str, u64>>,
    ) -> BTreeMap<Vec<&'static str>, reach::Gap> {
        let mut report = CampaignReport::with_joint(profile.name, profile);
        for run in runs {
            report.record_run(0, None, &run, &BTreeMap::new());
        }
        report
            .missing_pairs()
            .expect("a joint report")
            .into_iter()
            .map(|cell| (cell.values, cell.gap))
            .collect()
    }

    /// Audit-gate unit test on constructed reach counts: one run per row of
    /// the seven-node profile ([`joint_rows`]), each taken as passing its
    /// checks ([`passed_row`]), witnesses every valid cell. Without the runs
    /// that take seven nodes, the gate names every seven-node cell as not
    /// reached. With the runs that take seven nodes and a persistent cut
    /// taken as failed, so with no oracle label, it names the cells only they
    /// witness as decoded only, the seven-node persistent-cut cell among
    /// them, and without those runs as not reached. No run executes.
    #[test]
    fn the_joint_gate_names_the_cells_a_corpus_leaves_unwitnessed() {
        let profile = &reach_audit::N7_MODES;
        let runs: Vec<_> = joint_rows(profile)
            .iter()
            .map(|row| passed_row(row))
            .collect();
        assert_eq!(missing_cells(profile, runs.clone()), BTreeMap::new());
        let holds = |value: &AxisValue, labels: &BTreeMap<&str, u64>| {
            value.holds(|label| labels.contains_key(label))
        };

        let removed = missing_cells(
            profile,
            runs.iter()
                .filter(|labels| !holds(&reach_audit::N7, labels))
                .cloned(),
        );
        let seven: Vec<_> = valid_cells(profile)
            .into_iter()
            .map(|(names, _)| names)
            .filter(|names| names.contains(&reach_audit::N7.name))
            .collect();
        assert!(!seven.is_empty());
        for cell in &seven {
            assert_eq!(removed.get(cell), Some(&reach::Gap::NotReached), "{cell:?}");
        }

        let planted = |labels: &BTreeMap<&str, u64>| {
            holds(&reach_audit::N7, labels) && holds(&reach_audit::PERSISTENT_CUT, labels)
        };
        let failed: Vec<_> = runs
            .iter()
            .map(|labels| {
                let mut labels = labels.clone();
                if planted(&labels) {
                    labels.retain(|label, _| !reach::labels::oracle::ALL.contains(label));
                }
                labels
            })
            .collect();
        let caught = missing_cells(profile, failed);
        let cell = vec![reach_audit::N7.name, reach_audit::PERSISTENT_CUT.name];
        assert_eq!(
            caught.get(&cell),
            Some(&reach::Gap::DecodedOnly),
            "{caught:?}"
        );
        assert!(
            caught.values().all(|gap| *gap == reach::Gap::DecodedOnly),
            "{caught:?}"
        );
        let kept = missing_cells(
            profile,
            runs.iter().filter(|labels| !planted(labels)).cloned(),
        );
        assert_eq!(
            kept.keys().collect::<Vec<_>>(),
            caught.keys().collect::<Vec<_>>()
        );
        assert!(
            kept.values().all(|gap| *gap == reach::Gap::NotReached),
            "{kept:?}"
        );
    }
}
