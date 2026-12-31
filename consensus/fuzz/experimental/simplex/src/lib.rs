#[cfg(any(feature = "mocks", test))]
pub mod blackout;
#[cfg(feature = "blame")]
pub mod blame;
pub mod byzzfuzz;
pub(crate) mod chaos;
pub mod compound;
#[cfg(any(feature = "mocks", test))]
pub mod evidence;
#[cfg(any(feature = "mocks", test))]
pub mod flood;
pub mod floor;
pub mod ghost;
pub mod gray;
pub mod happens_before;
pub mod inputs;
#[cfg(test)]
mod integration;
pub mod invariants;
#[cfg(test)]
mod log_drift;
pub(crate) mod mallory;
pub mod n7;
#[cfg(any(feature = "mocks", test))]
pub mod proposal_switch;
#[cfg(any(feature = "mocks", test))]
pub mod reach_audit;
#[cfg(any(feature = "mocks", test))]
pub mod release;
pub mod rollback;
#[cfg(any(feature = "mocks", test))]
pub mod seed_gen;
mod standard_storage;
pub mod state_cov;
pub mod storage_copy;
mod trace_oracle;
mod trusted;
pub mod twin_config;
use commonware_codec::{Decode, DecodeExt};
use commonware_consensus::{
    Handoff, IndexSubscription, Monitor, Viewable,
    simplex::{
        Engine, Floor, ForwardPolicy, SkipBudget, SkipPolicy, config,
        elector::{Config as ElectorConfig, Elector, Mode as ElectorMode},
        mocks::{application, reporter, reporter::Reporter as MockReporter, twins},
        types::{Certificate, Vote},
    },
    types::{Delta, Epoch, Round, TermLength, View, ViewDelta},
};
pub use commonware_consensus_fuzz_core::FuzzInput;
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertCfgOf, CertifyChoice, Configuration, EPOCH, EngineSettings,
    FUZZ_LOG_ENV, FUZZ_RUNTIME_TIMEOUT_PER_CONTAINER, MAX_SLEEP_DURATION, MAX_TERM_LENGTH, Mode,
    N4F0C4, N4F1C3, N7F0C7, NetworkChannels, PAGE_CACHE_SIZE, PAGE_SIZE, PublicKeyOf,
    ReporterWiring, TWINS_MAX_ROUNDS, TwinsBackend, TwinsCase, TwinsDisrupter, TwinsElector,
    TwinsReporter, TwinsSetup, TwinsTopology, VIEWS_PER_SECTION, block_relay,
    bounded_fuzz_runtime_config,
    channel_cut::{self, Channel, ChannelCutGate, ChannelCutPlan},
    clog,
    congestion::{self, CongestionPlan},
    continuation, default_link, degraded_link, disrupter,
    fault_budget::{self, Fault, FaultBudget},
    fault_log,
    fault_profile::{self, Admission, Admitted, Outer, ProfileRunner},
    framing::FramedInput,
    fuzz_runtime_timeout,
    gray_failure::{self, GrayController},
    hetero::WindowScale,
    knobs::reject_override,
    mode_liveness::{self, ElectorKind, ModeLivenessInput},
    network::{
        FinalizationOmissionChannel, FinalizationOmissionReceiver, NotarizeOmissionReceiver,
    },
    network_faults_for, print_fuzz_input,
    progress::{
        self, FaultPhaseOutcome, HealMode, Phase, PipelineOutcome, PostGstPlan, TargetPolicy,
        ThreePhaseDriver, Watch,
    },
    reach,
    run_digest::RecordedRunner as _,
    run_twins_with_backend_and_hook, scheduled_partition, setup_baseline_network,
    setup_degraded_network, setup_network, simplex,
    simplex_audit::{self, ActivityRecorder, RecordingReporter, summaries},
    sizes, slow, spawn_filtered_validator_with_settings_in, spawn_network_fault_scheduler,
    spawn_network_fault_scheduler_over, start_disrupter_with_epoch_and_relay, state_bounds,
    strategy::StrategyChoice,
    timers, twins_prefix_views, types,
    utils::{
        Action, BaselineTopology, Partition, apply_partition_over_topology, link_peers,
        longest_latency,
    },
};
#[cfg(any(feature = "mocks", test))]
pub use commonware_consensus_fuzz_core::{
    SimplexBls12381ThresholdVrf, SimplexCertificateMock, SimplexCertificateMockAttributable,
    SimplexCertificateMockByzantineFirstLeader, SimplexCertificateMockCustomRoundRobin,
};
use commonware_cryptography::{Sha256, certificate::Verifier, sha256::Digest as Sha256Digest};
use commonware_macros::select;
use commonware_p2p::simulated::{Link, Oracle, SplitTarget};
use commonware_parallel::Sequential;
use commonware_resolver::p2p::mocks::{Message as ResolverMessage, Payload as ResolverPayload};
#[cfg(test)]
use commonware_runtime::Runner;
use commonware_runtime::{
    Clock, Handle, IoBuf, Metrics, Spawner, Supervisor as _,
    buffer::paged::CacheRef,
    deterministic,
    telemetry::traces::collector::{CollectingLayer, TraceStorage},
};
use commonware_utils::{
    Array, FuzzRng, NZDuration, NZUsize, NonZeroDuration, Participant, SystemTimeExt as _,
    probability, sequence::U64, sync::Once,
};
pub use floor::{FloorFuzzInput, FloorMode, fuzz_floor_audit};
use futures::future::join_all;
pub use mallory::schedule::MalloryFuzzInput;
pub use n7::{N7AuditInput, fuzz_n7_audit};
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::{self, Write as _},
    num::NonZeroUsize,
    panic,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};
use tracing::{Dispatch, Level, dispatcher};
use tracing_subscriber::{Layer as _, filter::filter_fn, layer::SubscriberExt};
pub use trusted::{
    fuzz_audit_notarize_omission_with_prefix, fuzz_audit_with_prefix, fuzz_twins_audit_with_prefix,
    fuzz_with_prefix,
};

/// Drops mock blocks as `choice`, `partition` and `channel_cut` say. Once
/// `healed` is set (at the run's GST) the partition part drops nothing;
/// `choice` still applies, and `channel_cut` while its gate is active.
fn configure_block_filter<P: simplex::Simplex>(
    relay: &Arc<block_relay::Relay<PublicKeyOf<P>>>,
    participants: &[PublicKeyOf<P>],
    partition: &Partition,
    choice: BlockFilterChoice,
    healed: Arc<AtomicBool>,
    channel_cut: Option<Arc<ChannelCutGate<PublicKeyOf<P>>>>,
) {
    let cut = (!partition.is_connected())
        .then(|| Arc::new(commonware_utils::sync::Mutex::new(Some(partition.clone()))));
    install_block_filter::<P>(relay, participants, choice, cut, healed, channel_cut);
}

/// The gate a block filter consults for the channel cut `plan`: `gate` when
/// the plan is active and cuts the block relay, `None` otherwise.
fn block_relay_gate<K>(
    plan: &ChannelCutPlan,
    gate: &Arc<ChannelCutGate<K>>,
) -> Option<Arc<ChannelCutGate<K>>> {
    (plan.is_active() && plan.cuts_block_relay()).then(|| gate.clone())
}

/// The partition part of a block filter: the partition whose sides it keeps
/// blocks between, `None` while it drops nothing.
type BlockCut = Arc<commonware_utils::sync::Mutex<Option<Partition>>>;

/// The reporter of an honest engine of a Standard run.
pub(crate) type StandardRecorder<P> = ActivityRecorder<
    deterministic::Context,
    <P as simplex::Simplex>::Scheme,
    <P as simplex::Simplex>::Elector,
    Sha256Digest,
>;

/// The reporter of an honest engine of an audited Standard run.
pub(crate) type AuditedRecorder<P> = RecordingReporter<
    deterministic::Context,
    <P as simplex::Simplex>::Scheme,
    <P as simplex::Simplex>::Elector,
    Sha256Digest,
>;

/// Drops mock blocks as `choice` says, those that `channel_cut` drops on the
/// block relay ([`Channel::BlockRelay`]) and, while `cut` holds a partition
/// and `healed` is not set, those between the sides of that partition: a
/// static one, or the one an adaptive schedule gives the block's view.
/// Installs no filter when there is neither a recipient to drop for, nor a
/// channel cut, nor a partition cut.
fn install_block_filter<P: simplex::Simplex>(
    relay: &Arc<block_relay::Relay<PublicKeyOf<P>>>,
    participants: &[PublicKeyOf<P>],
    choice: BlockFilterChoice,
    cut: Option<BlockCut>,
    healed: Arc<AtomicBool>,
    channel_cut: Option<Arc<ChannelCutGate<PublicKeyOf<P>>>>,
) {
    let drop_target = match choice {
        BlockFilterChoice::DropRecipient { view, target_idx } => participants
            .get(target_idx as usize)
            .cloned()
            .map(|target| (view, target)),
        BlockFilterChoice::None => None,
    };
    if drop_target.is_none() && cut.is_none() && channel_cut.is_none() {
        return;
    }

    let participants: Arc<[PublicKeyOf<P>]> = participants.to_vec().into();
    relay.set_filter(move |sender, _, recipient, _, _, contents| {
        let block_view = block_relay::mock_block_view(contents);
        if let Some((view, target)) = &drop_target
            && block_view == Some(*view)
            && recipient == target
        {
            fault_log::reject(fault_log::Rejection::Withheld);
            return false;
        }
        if let Some(gate) = &channel_cut
            && gate.drops(recipient, Channel::BlockRelay, sender)
        {
            fault_log::reject(fault_log::Rejection::Withheld);
            return false;
        }
        if healed.load(Ordering::Relaxed) {
            return true;
        }
        let Some(cut) = &cut else {
            return true;
        };

        let active_partition = {
            let partition = cut.lock();
            let Some(partition) = partition.as_ref() else {
                return true;
            };
            partition.set_partition().copied().or_else(|| {
                let schedule = partition.schedule()?;
                block_view.and_then(|view| scheduled_partition(schedule, view.get()))
            })
        };
        let Some(active_partition) = active_partition else {
            return true;
        };
        let Some(sender_idx) = participants
            .iter()
            .position(|participant| participant == sender)
        else {
            return true;
        };
        let Some(recipient_idx) = participants
            .iter()
            .position(|participant| participant == recipient)
        else {
            return true;
        };
        let connected = active_partition.connected(sender_idx, recipient_idx);
        if !connected {
            fault_log::reject(fault_log::Rejection::Partition);
        }
        connected
    });
}

/// Validators that certify slowly in a quiet run with a slow pair.
const SLOW_CERTIFIERS: usize = 2;
/// Application latency `(mean ms, deviation ms)` of every honest validator.
const BASE_APP_LATENCY: (f64, f64) = (10.0, 5.0);
/// Certify latency of a slow certifier, far below the certification timeout.
const SLOW_CERTIFY_LATENCY: (f64, f64) = (80.0, 5.0);
/// The first view with a new leader after the engines start: the first view of
/// the second term, `term_length + 1`.
pub(crate) fn startup_view(term_length: TermLength) -> u64 {
    term_length.get() + 1
}

/// A run with no Byzantine participant, no network fault and no failing
/// certifier: true only when the run is not a trusted continuation (`trusted`
/// is false), `faults == 0`, the configuration is valid, the partition is
/// connected, the network is not degraded, certification is
/// `CertifyChoice::Always` and no block is withheld (`BlockFilterChoice::None`).
pub(crate) fn quiet_run(input: &FuzzInput, trusted: bool) -> bool {
    !trusted
        && input.configuration.faults == 0
        && input.configuration.is_valid()
        && input.partition.is_connected()
        && !input.degraded_network
        && matches!(input.certify, CertifyChoice::Always)
        && matches!(input.block_filter, BlockFilterChoice::None)
}

/// Whether a run is checked as a quiet one, with no nullification: a quiet run
/// (see [`quiet_run`]) with no clog, no slow link, no gray failure, no
/// aggressive knob or heterogeneous settings ([`FuzzInput::window_scale`]), one
/// lookahead for every honest engine under the effective term length
/// `term_length` ([`FuzzInput::honest_lookaheads_agree`]), no congestion
/// ([`CongestionPlan::is_mild`]), no channel cut ([`ChannelCutPlan::is_mild`])
/// and no fault profile ([`fault_profile::FaultProfilePlan::is_mild`]).
fn checked_as_quiet(input: &FuzzInput, trusted: bool, term_length: TermLength) -> bool {
    quiet_run(input, trusted)
        && !clog::clogged_run()
        && !slow::slowed_run()
        && gray_failure::armed().is_none()
        && input.knobs.is_liveness_safe()
        && input.hetero.is_liveness_safe()
        && input.honest_lookaheads_agree(term_length)
        && input.congestion.is_mild()
        && input.channel_cut.is_mild()
        && input.fault_profile.is_mild()
}

/// Whether the two highest-index validators certify slowly: a quiet run
/// (see [`quiet_run`]) whose `slow_certifiers` bit is set.
pub(crate) fn slow_pair(input: &FuzzInput, trusted: bool) -> bool {
    quiet_run(input, trusted) && input.slow_certifiers
}

/// How scheme `P`'s elector picks leaders: dynamic when it elects only from
/// the certificate that unlocks a view ([`ElectorMode::early`] is `None`, as
/// for the threshold VRF's `Random`), so consensus never pipelines its
/// handoffs; cyclic otherwise, as every scheduled elector of these harnesses
/// is a round robin.
pub(crate) fn elector_kind<P: simplex::Simplex>() -> ElectorKind {
    let early = <<<P::Elector as ElectorConfig<P::Scheme>>::Elector as Elector<P::Scheme>>::Mode as ElectorMode>::early::<()>();
    if early.is_some() {
        ElectorKind::Cyclic
    } else {
        ElectorKind::Dynamic
    }
}

/// Whether a run must make progress ([`mode_liveness::evaluate`]) when its
/// elector is `elector` and its engines run terms of `term_length`: a valid
/// configuration, no withheld block, no aggressive knob or heterogeneous
/// settings ([`FuzzInput::window_scale`]), no congestion that outlasts GST
/// ([`CongestionPlan::is_liveness_safe`]), no channel cut that outlasts GST
/// ([`ChannelCutPlan::is_liveness_safe`]) and no fault profile that does
/// ([`fault_profile::FaultProfilePlan::is_liveness_safe`]). A cyclic or a
/// dynamic elector keeps every handoff checked. A run without a network fault
/// must finalize `required_containers`; a run with one must make progress
/// after its GST (see [`fault_schedule`] and [`end_fault_phase`]; Ghost:
/// [`gst_of`] and [`reach_gst`]). The progress windows stretch with the
/// slowest engine ([`FuzzInput::window_scale`]).
///
/// Whether an honest engine votes early is read from the engines' own
/// handoffs ([`FuzzInput::node_config`]). An application that answers each
/// request on its own ([`arm_per_request`]) can also answer `Vote`; that
/// matters only under a scheduled non-cyclic elector, which no Simplex scheme
/// runs.
fn standard_liveness(input: &FuzzInput, elector: ElectorKind, term_length: TermLength) -> bool {
    let mut honest = input.configuration.faults as usize..input.configuration.n as usize;
    mode_liveness::evaluate(ModeLivenessInput {
        configuration_valid: input.configuration.is_valid(),
        faults: input.configuration.faults,
        elector,
        handoff: input.handoff,
        any_honest_votes_early: honest
            .any(|node| input.node_config(node, term_length).handoff == Handoff::Vote(())),
        term_length,
        optimistic_views: input.optimistic_views,
        accepting_application: true,
        forged_workload: false,
        withheld_block: !matches!(input.block_filter, BlockFilterChoice::None),
        knobs_liveness_safe: input.knobs.is_liveness_safe(),
        hetero_liveness_safe: input.hetero.is_liveness_safe(),
        congestion_liveness_safe: input.congestion.is_liveness_safe(),
        channel_cut_liveness_safe: input.channel_cut.is_liveness_safe(),
        fault_profile_liveness_safe: input.fault_profile.is_liveness_safe(),
        prune_completed_epochs: false,
    })
    .is_checked()
}

/// Whether a run of scheme `P` must make progress ([`standard_liveness`]
/// under `P`'s [`elector_kind`] and effective term length).
fn should_bound_standard_liveness_for<P: simplex::Simplex>(input: &FuzzInput) -> bool {
    standard_liveness(
        input,
        elector_kind::<P>(),
        P::effective_term_length(input.term_length),
    )
}

/// Whether a run under a round-robin scheme must make progress
/// ([`standard_liveness`]), for the runners that run only those.
fn should_bound_standard_liveness(input: &FuzzInput) -> bool {
    standard_liveness(input, ElectorKind::Cyclic, input.term_length)
}

/// Mixed into every byte of the GST stream, so that it differs from the
/// runtime's stream over the same bytes.
const GST_TAG: u8 = 0x5a;

/// Mixed into every byte of the stream that picks the band of the pre-GST
/// fault window ([`gst_after`]), so that it differs from the GST stream and
/// every other tagged stream over the same bytes.
const LONG_GST_TAG: u8 = 0x6d;

/// One input in this many draws its pre-GST fault window from the long band,
/// [`LONG_GST_MIN`] to [`SIMPLEX_GST_MAX`] ([`gst_after`]).
const LONG_GST_ODDS: u32 = 4;

/// Upper bound of the short pre-GST fault window ([`gst_after`]). On 10 ms
/// links with 1 s leader and 2 s certification timeouts, 1 to 5 s covers
/// several leader and certification timeouts while bounding pre-GST churn and
/// post-GST backfill.
const SHORT_GST_MAX: Duration = Duration::from_secs(5);

/// Lower bound of the long pre-GST fault window ([`gst_after`]): 2 s above the
/// longest a default engine waits before it retries a nullify (the
/// certification timeout and `timeout_retry`), skips the view of a silent
/// leader (the skip timeout) or nullifies a stalled stable term (at most
/// [`simplex::DEFAULT_STALL_TIMEOUT`]), so each of those timers can fire before
/// GST.
pub(crate) const LONG_GST_MIN: Duration = Duration::from_secs(14);

/// Upper bound of the pre-GST fault window drawn by [`gst_after`] for Simplex
/// runs.
pub(crate) const SIMPLEX_GST_MAX: Duration = Duration::from_secs(18);

/// Maximum simulated time a safety-only run with a network fault waits after
/// its heal ([`progress::run_three_phase`]).
const POST_HEAL_SAFETY_TAIL: Duration = Duration::from_secs(3);

/// Maximum simulated time a connected safety-only `DropRecipient` run waits
/// for the non-withheld honest validators to pass the withheld view.
const DROP_RECIPIENT_WAIT_CAP: Duration = Duration::from_secs(5);

/// How long the network faults of a run last: from its network setup to the GST
/// of a run of [`gst_of`], and the fault phase of a run of [`fault_schedule`].
/// Whole seconds drawn from the runtime tape through [`FuzzRng`]s of their own
/// (each byte XOR a tag), so the input decodes as before: one input in
/// [`LONG_GST_ODDS`], picked by the stream of [`LONG_GST_TAG`], draws
/// [`LONG_GST_MIN`] to [`SIMPLEX_GST_MAX`], long enough for every default
/// engine timer; every other input draws 1 to [`SHORT_GST_MAX`] from the
/// stream of [`GST_TAG`].
fn gst_after(tape: &[u8]) -> Duration {
    let mut band = FuzzRng::new(tape.iter().map(|byte| byte ^ LONG_GST_TAG).collect());
    let mut stream = FuzzRng::new(tape.iter().map(|byte| byte ^ GST_TAG).collect());
    let range = if band.random_ratio(1, LONG_GST_ODDS) {
        LONG_GST_MIN.as_secs()..=SIMPLEX_GST_MAX.as_secs()
    } else {
        1..=SHORT_GST_MAX.as_secs()
    };
    Duration::from_secs(stream.random_range(range))
}

/// Mixed into every byte of the plans stream of an unframed runner
/// ([`draw_tagged_plans`]), so that it differs from the runtime's stream and
/// every other tagged stream over the same bytes.
const PLANS_TAG: u8 = 0xf3;

/// The extensions an unframed runner draws its engine and network plans from
/// ([`draw_tagged_plans`]).
type TaggedPlans = (
    commonware_consensus_fuzz_core::knobs::KnobsExt,
    congestion::CongestionExt,
    commonware_consensus_fuzz_core::hetero::HeteroExt,
    channel_cut::ChannelCutExt,
);

/// Which plans [`draw_tagged_plans`] draws in the liveness lane
/// ([`KnobsExt::liveness_lane`]) whatever the lane bit; the others draw in it
/// when the bit is set.
///
/// [`KnobsExt::liveness_lane`]: commonware_consensus_fuzz_core::knobs::KnobsExt::liveness_lane
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PlansLane {
    /// None of them.
    Drawn,
    /// The engine knobs and the heterogeneous settings.
    Engines,
}

/// Sets the engine knobs, the congestion, the heterogeneous settings and the
/// channel cut of `input`, for an unframed runner whose decoder reads none of
/// them: the extensions of [`TaggedPlans`] decoded from bytes drawn from the
/// runtime tape (each byte XOR [`PLANS_TAG`]) through a [`FuzzRng`] of their
/// own, so the input decodes as before, and resolved as a framed input
/// resolves them ([`FramedInput::into_fuzz_input`]), those `lane` names in
/// the liveness lane. An empty tape decodes the all-zero bytes, the default
/// plans. On either tape the knobs take the replay override
/// ([`KnobPlan::with_env_override`]), as a framed input's do.
///
/// [`KnobPlan::with_env_override`]: commonware_consensus_fuzz_core::knobs::KnobPlan::with_env_override
pub(crate) fn draw_tagged_plans(input: &mut FuzzInput, lane: PlansLane) {
    let tape = input.runtime_tape();
    let mut bytes = [0; FramedInput::<TaggedPlans>::PREFIX_LEN];
    if !tape.is_empty() {
        let mut stream = FuzzRng::new(tape.iter().map(|byte| byte ^ PLANS_TAG).collect());
        rand::Rng::fill_bytes(&mut stream, &mut bytes);
    }
    let resolve = |in_lane: bool| {
        let mut framed = FramedInput::<TaggedPlans>::decode(&bytes);
        if in_lane {
            framed.extensions.0.raw[0] |= commonware_consensus_fuzz_core::knobs::LIVENESS_LANE;
        }
        framed.into_fuzz_input()
    };
    let drawn = resolve(false);
    input.congestion = drawn.congestion;
    input.channel_cut = drawn.channel_cut;
    (input.knobs, input.hetero) = match lane {
        PlansLane::Drawn => (drawn.knobs, drawn.hetero),
        PlansLane::Engines => {
            let engines = resolve(true);
            (engines.knobs, engines.hetero)
        }
    };
}

/// Mixed into every byte of the scheme stream, so that it differs from the
/// runtime's stream and every other tagged stream over the same bytes.
#[cfg(any(feature = "mocks", test))]
const SCHEME_TAG: u8 = 0x8a;

/// Whether a run over the runtime tape `tape` signs with the attributable
/// certificate mock instead of the plain one: one input in four, drawn from
/// the tape (each byte XOR [`SCHEME_TAG`]) through a [`FuzzRng`] of its own, so
/// the input decodes as before. Under the attributable scheme a certificate
/// names its signers, so the signer and quorum-size checks judge it.
#[cfg(any(feature = "mocks", test))]
pub(crate) fn draws_attributable(tape: &[u8]) -> bool {
    let mut stream = FuzzRng::new(tape.iter().map(|byte| byte ^ SCHEME_TAG).collect());
    stream.random_ratio(1, 4)
}

/// [`fuzz`] over the certificate mock, with the scheme drawn per input: the
/// attributable mock ([`SimplexCertificateMockAttributable`]) for one input in
/// four, drawn from the runtime tape through a tagged stream of its own, the
/// plain one ([`SimplexCertificateMock`]) otherwise. Both use the same elector
/// and the same input decoding.
#[cfg(any(feature = "mocks", test))]
pub fn fuzz_cert_mock<M: FuzzMode, C: Coverage>(input: FuzzInput) {
    if draws_attributable(input.runtime_tape()) {
        fuzz::<SimplexCertificateMockAttributable, M, C>(input);
    } else {
        fuzz::<SimplexCertificateMock, M, C>(input);
    }
}

/// When the network of a Ghost run heals, counted from its network setup (see
/// [`gst_after`]). Only a run that is not a trusted continuation has a GST, and
/// only when its network is cut (a static or adaptive partition) or it has
/// degraded links ([`FuzzInput::degraded_links_active`]) and must make progress
/// (see [`should_bound_standard_liveness`]). Progress after GST is promised
/// only when no honest message is dropped, so the degraded links of a run that
/// must make progress end at GST. A degraded run that checks only safety has no
/// GST and keeps its lossy links.
fn gst_of(input: &FuzzInput, trusted: bool) -> Option<Duration> {
    let cut = !input.partition.is_connected();
    let degraded = input.degraded_links_active() && should_bound_standard_liveness(input);
    (!trusted && (cut || degraded)).then(|| gst_after(input.runtime_tape()))
}

/// Mixed into every byte of the lead-in stream, so that it differs from the
/// runtime's stream and the GST stream over the same bytes.
const LEAD_IN_TAG: u8 = 0x4b;

/// The most finalized views a lead-in waits for ([`FaultSchedule`]).
pub(crate) const MAX_LEAD_IN_BLOCKS: u64 = 5;

/// The longest a lead-in waits for its finalized views ([`FaultSchedule`]).
pub(crate) const LEAD_IN_TIMEOUT: Duration = Duration::from_secs(10);

/// The three phases of a Standard run with a network fault, drawn before its
/// runtime starts ([`fault_schedule`]).
///
/// The lead-in runs on the baseline topology with no network fault until any
/// honest reporter has finalized view `lead_in_blocks`, or `lead_in_timeout`
/// passes; with `lead_in_blocks == 0` it ends at once. Its end, `t0`, is the
/// fault onset: the cut, the degraded links, the slow links and the clogs all
/// start then, and all end at GST, `fault_duration` after `t0`. The heal at GST
/// restores the baseline topology, and a run that checks progress must then
/// make progress within [`post_gst_window`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FaultSchedule {
    /// The view whose finalization ends the lead-in.
    pub(crate) lead_in_blocks: u64,
    /// The longest the lead-in lasts.
    pub(crate) lead_in_timeout: Duration,
    /// The time from the fault onset to GST.
    pub(crate) fault_duration: Duration,
}

impl FaultSchedule {
    /// The latest GST, counted from the start of the runtime.
    fn latest_gst(&self) -> Duration {
        let lead_in = if self.lead_in_blocks > 0 {
            self.lead_in_timeout
        } else {
            Duration::ZERO
        };
        lead_in + self.fault_duration
    }
}

/// Whether a run has a network fault: a cut (a static or adaptive partition),
/// degraded links ([`FuzzInput::degraded_links_active`]), an armed clog plan
/// ([`clog::armed`]), an armed slow plan ([`slow::armed`]), bandwidth limits
/// ([`CongestionPlan::has_bandwidth_fault`]), a channel cut
/// ([`ChannelCutPlan::is_active`]) or a fault profile
/// ([`fault_profile::FaultProfilePlan::is_active`]). Unclog bursts alone are
/// none.
fn has_network_fault(input: &FuzzInput) -> bool {
    !input.partition.is_connected()
        || input.degraded_links_active()
        || clog::armed()
        || slow::armed()
        || input.congestion.has_bandwidth_fault()
        || input.channel_cut.is_active()
        || input.fault_profile.is_active()
}

/// How many views the lead-in of a run on the tape `tape` waits to see
/// finalized: 0 to [`MAX_LEAD_IN_BLOCKS`], drawn from the tape (each byte XOR a
/// tag) through a [`FuzzRng`] of its own, and 0 for an empty tape.
fn lead_in_blocks(tape: &[u8]) -> u64 {
    if tape.is_empty() {
        return 0;
    }
    let mut stream = FuzzRng::new(tape.iter().map(|byte| byte ^ LEAD_IN_TAG).collect());
    stream.random_range(0..=MAX_LEAD_IN_BLOCKS)
}

/// The fault schedule of a Standard run of `input`, read before its runtime
/// starts: `None` for a trusted continuation (`trusted`), which applies its
/// base's faults at its release and checks only safety, and for a run with no
/// network fault ([`has_network_fault`]), which then runs as one with no
/// schedule at all.
pub(crate) fn fault_schedule(input: &FuzzInput, trusted: bool) -> Option<FaultSchedule> {
    (!trusted && has_network_fault(input)).then(|| drawn_fault_schedule(input))
}

/// The fault schedule of a run of `input` that has a fault phase: its lead-in
/// ([`lead_in_blocks`], [`LEAD_IN_TIMEOUT`]) and its fault duration
/// ([`gst_after`]), drawn from the runtime tape.
fn drawn_fault_schedule(input: &FuzzInput) -> FaultSchedule {
    let lead_in_blocks = lead_in_blocks(input.runtime_tape());
    #[cfg(test)]
    let lead_in_blocks = tests::LEAD_IN.get().unwrap_or(lead_in_blocks);
    let fault_duration = gst_after(input.runtime_tape());
    #[cfg(test)]
    let fault_duration = tests::FAULT_DURATION.get().unwrap_or(fault_duration);
    FaultSchedule {
        lead_in_blocks,
        lead_in_timeout: LEAD_IN_TIMEOUT,
        fault_duration,
    }
}

/// The fault schedule of a Standard run of `input` ([`fault_schedule`]), or
/// one drawn as for a network fault ([`drawn_fault_schedule`]) when the run
/// executes its storage plan (`storage`) and has no network fault: the storage
/// faults run in the fault phase.
fn standard_fault_schedule(
    input: &FuzzInput,
    trusted: bool,
    storage: bool,
) -> Option<FaultSchedule> {
    fault_schedule(input, trusted).or_else(|| storage.then(|| drawn_fault_schedule(input)))
}

/// The runtime of a Standard run of `input` with the fault schedule
/// `schedule` ([`runtime_config`]), with room for the storage faults of a run
/// that executes its plan (`storage`, [`standard_storage::extra`]), whose
/// runtime also catches the panics the controllers' hook lets unwind.
fn standard_runtime_config(
    input: &FuzzInput,
    schedule: Option<&FaultSchedule>,
    storage: bool,
) -> deterministic::Config {
    let config = runtime_config(
        input.runtime_tape(),
        input,
        schedule.map(FaultSchedule::latest_gst),
    );
    if !storage {
        return config;
    }
    let timeout = config
        .timeout()
        .map(|timeout| timeout + standard_storage::extra(input));
    config.with_timeout(timeout).with_catch_panics(true)
}

/// The shortest post-GST window (see [`post_gst_window`]).
const POST_GST_WINDOW_FLOOR: Duration = Duration::from_secs(300);

/// The leader timeout of the Standard runner's engines.
const STANDARD_LEADER_TIMEOUT: Duration = Duration::from_secs(1);

/// The certification timeout of the Standard runner's engines.
const STANDARD_CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);

/// Slack of [`progress_gap_bound`] for link delays and resolver fetches.
const PROGRESS_GAP_MARGIN: Duration = Duration::from_secs(10);

/// The longest an honest node of a Standard run may go without finalizing a new
/// view inside its progress window ([`invariants::check_progress_gaps`]), with
/// `faults` Byzantine participants and the stall timeout `stall`.
///
/// After GST every honest-led term whose predecessor is honest-led finalizes. A
/// term that does not ends by a timeout within `stall` plus the leader and
/// certification timeouts: a view without a proposal by the leader timeout, one
/// without a certificate by the certification timeout, and a term whose views
/// certify without a finalization by the stall timeout. With leaders that cycle
/// through the participants ([`gaps_checked`]), at most `2 * faults + 1` such
/// terms come in a row (each Byzantine-led term and the honest term after it,
/// whose leader's pipelined handoff vote it can strand), then a finalizing one.
/// A node that entered the window backing off its nullify retries, or behind
/// its peers, may first wait a retry interval and a skip timeout.
fn progress_gap_bound(faults: u32, stall: Duration) -> Duration {
    let settings = commonware_consensus_fuzz_core::EngineSettings::default();
    let skip = match settings.skip {
        SkipPolicy::Enabled { timeout, .. } => timeout,
        SkipPolicy::Disabled => Duration::ZERO,
    };
    (stall + STANDARD_LEADER_TIMEOUT + STANDARD_CERTIFICATION_TIMEOUT) * (2 * faults + 2)
        + settings.timeout_retry
        + skip
        + PROGRESS_GAP_MARGIN
}

/// The record of finalization advances a Standard run's progress wait keeps for
/// [`check_gaps`], when the run is one [`progress_gap_bound`] holds for: `P`'s
/// leaders cycle through the participants ([`simplex::Simplex::CYCLIC_LEADERS`]), so a
/// Byzantine participant leads one term per cycle, and the timing is the one it
/// assumes: `default_timing` (no continuation, the default engines) and every
/// honest application certifying. A backlog past the heal moves the window the
/// check judges ([`gap_window`]).
fn gaps_checked<P: simplex::Simplex>(
    default_timing: bool,
    certify: CertifyChoice,
) -> Option<Advances> {
    (P::CYCLIC_LEADERS && default_timing && matches!(certify, CertifyChoice::Always))
        .then(Advances::default)
}

/// Whether the run has no clog, slow link or gray failure, each of which leaves
/// a backlog past its heal: held messages drained at most four per instant, and
/// a pair's link queue behind its last slow or gray arrival.
fn backlog_free() -> bool {
    !clog::clogged_run() && !slow::slowed_run() && gray_failure::armed().is_none()
}

/// Where the window of the progress-gap check opens ([`check_gaps`]): at
/// `since`, the opening of the progress window, for a run with no backlog past
/// its heal ([`backlog_free`]), and otherwise at `drained`, once
/// [`Healing::settle`] has let every message sent before the heal cross its
/// link, every clog drain and the nodes act on what they read. A run with a
/// backlog and no such instant is not judged (`None`).
fn gap_window(since: SystemTime, drained: Option<SystemTime>) -> Option<SystemTime> {
    if backlog_free() { Some(since) } else { drained }
}

/// Judges the advances of `gaps` ([`gaps_checked`]) from `since` on against
/// [`progress_gap_bound`] for `faults` Byzantine participants and the run's
/// stall timeout ([`simplex::stall_timeout`]).
fn check_gaps(gaps: Option<Advances>, since: SystemTime, faults: u32) {
    if let Some(gaps) = gaps {
        invariants::check_progress_gaps(
            &gaps.lock(),
            since,
            progress_gap_bound(faults, simplex::stall_timeout()),
        );
    }
}

/// The committees the gray-failure and rollback decoders draw for a non-empty
/// input, each entry equally likely: four honest validators for half the
/// draws, five or six for an eighth each, and seven for a quarter. Every one is
/// fault-free, so the validators without one victim are a quorum.
const DRAWN_COMMITTEES: [Configuration; 8] = [
    N4F0C4,
    N4F0C4,
    N4F0C4,
    N4F0C4,
    Configuration::new(5, 0, 5),
    Configuration::new(6, 0, 6),
    N7F0C7,
    N7F0C7,
];

/// The committee of a gray-failure or rollback input whose bytes are `bytes`:
/// [`N4F0C4`] for the empty input, otherwise one of [`DRAWN_COMMITTEES`] drawn
/// from `stream`.
pub(crate) fn draw_committee(bytes: &[u8], stream: &mut FuzzRng) -> Configuration {
    if bytes.is_empty() {
        return N4F0C4;
    }
    DRAWN_COMMITTEES[stream.random_range(0..DRAWN_COMMITTEES.len())]
}

/// How long after its GST a run has to reach its progress target:
/// `max(300 s, 14 s x required_containers)`.
fn post_gst_window(required_containers: u64) -> Duration {
    FUZZ_RUNTIME_TIMEOUT_PER_CONTAINER
        .saturating_mul(u32::try_from(required_containers).unwrap_or(u32::MAX))
        .max(POST_GST_WINDOW_FLOOR)
}

/// How long a connected run without a GST has, from the start of its runtime,
/// to reach its progress target: the deadline [`bounded_fuzz_runtime_config`]
/// would give it, `max(360 s, 14 s x required_containers)`.
fn connected_window(required_containers: u64) -> Duration {
    fuzz_runtime_timeout(required_containers, 0)
}

/// The runtime of a standard or Ghost run of `input` on the tape `tape`:
/// [`bounded_fuzz_runtime_config`], timing out [`progress::DEADLINE_MARGIN`]
/// after the end of the run's progress windows, so that the named failure of
/// its progress gate ([`progress::run_three_phase`]) comes first: [`connected_window`] after the start; for a
/// run with a `gst`, its latest GST ([`gst_of`], [`FaultSchedule::latest_gst`]),
/// `gst` plus [`post_gst_window`]; for a run with an armed gray-failure plan
/// ([`gray`]) two of its windows, each window stretched by the slowest engine
/// of the run ([`FuzzInput::window_scale`]). The timeout
/// also leaves room for the honest-term tail ([`honest_term_tail_max`]), which
/// starts once the progress windows are met.
fn runtime_config(tape: &[u8], input: &FuzzInput, gst: Option<Duration>) -> deterministic::Config {
    let scale = input.window_scale();
    let scaled = |window| scale.scale_window(window);
    let window_end = match gst {
        Some(gst) => gst + scaled(post_gst_window(input.required_containers)),
        None if gray_failure::armed().is_some() => {
            scaled(post_gst_window(input.required_containers)) * 2
        }
        None => scaled(connected_window(input.required_containers)),
    };
    bounded_fuzz_runtime_config(tape, input.required_containers, 0).with_timeout(Some(
        window_end + honest_term_tail_max(scale) + progress::DEADLINE_MARGIN,
    ))
}

/// A run at its heal, as [`Healing::read`] (or Ghost's [`Gst::heal`]) gives it.
pub(crate) struct Heal {
    /// The heal instant (GST, or earlier when an adaptive fault schedule
    /// completes before GST).
    at: SystemTime,
    /// The progress target: one above the highest view any reporter had
    /// finalized at heal time, and from [`Healing::read`] at least the run's
    /// `required_containers`.
    target: u64,
    /// The view each reporter had finalized at heal time, in reporter order.
    views: Vec<u64>,
}

/// Waits until `at` arrives or, when `scheduler` is `Some` (an adaptive cut),
/// until `scheduler` finishes (every scheduled fault view passed and the full
/// mesh was restored), whichever comes first. Then ends the fault phase of a
/// Ghost run with a GST (see [`gst_of`]) up to its heal: aborts `scheduler` if
/// still running, reads each reporter's finalized view and sets `healed` (the
/// block relay filter's partition part). The heal that follows
/// ([`progress::heal`], from [`progress::run_three_phase`]) ends the slow links,
/// restores the full mesh and releases every clog; it installs the loss-free
/// [`default_link`] on every pair, a degraded edge included, when the run
/// checks progress ([`HealMode::Progress`]): progress after GST is promised only
/// when no honest message is dropped. A run that checks safety only gets each
/// pair's underlying link back ([`HealMode::SafetyOnly`]). [`Gst::heal`] then
/// gives the progress target.
async fn reach_gst<K, R>(
    context: &deterministic::Context,
    at: SystemTime,
    scheduler: Option<Handle<()>>,
    healed: Option<&AtomicBool>,
    reporters: &mut [(K, R)],
) -> Gst
where
    K: Array,
    R: Monitor<Index = View>,
{
    let at = match scheduler {
        Some(mut scheduler) => {
            let finished = select! {
                res = &mut scheduler => {
                    res.expect("network fault scheduler failed");
                    true
                },
                _ = context.sleep_until(at) => false,
            };
            if !finished {
                scheduler.abort();
                let _ = scheduler.await;
            }
            context.current()
        }
        None => {
            context.sleep_until(at).await;
            at
        }
    };
    let views = finalized_views(reporters).await;
    if let Some(healed) = healed {
        healed.store(true, Ordering::Relaxed);
    }
    Gst { at, views }
}

/// A Ghost run at its GST, as [`reach_gst`] found it before the heal.
struct Gst {
    /// The heal instant.
    at: SystemTime,
    /// The view each reporter had finalized at the heal instant, in reporter
    /// order.
    views: Vec<u64>,
}

impl Gst {
    /// The run at its heal: the progress target is one above the highest
    /// finalized view at the heal instant
    /// ([`TargetPolicy::AdvanceGlobalMax`]). The caller requires it only when
    /// the run checks progress ([`should_bound_standard_liveness`]), within
    /// [`post_gst_window`]; a run that withholds a block runs only a short
    /// safety tail.
    fn heal(self, context: &deterministic::Context) -> Heal {
        let target = TargetPolicy::AdvanceGlobalMax { cap: None }
            .targets(&self.views)
            .first()
            .copied()
            .unwrap_or(1);
        fault_log::record(fault_log::Event::Heal {
            at: fault_log::now(context),
            views: self.views.clone(),
            target,
        });
        #[cfg(test)]
        tests::HEALS.with_borrow_mut(|heals| heals.push(target));
        #[cfg(test)]
        let target = tests::unreachable_or(target);
        Heal {
            at: self.at,
            target,
            views: self.views,
        }
    }
}

/// The network faults of a run with a [`FaultSchedule`] from their onset to GST
/// ([`start_fault_phase`], [`end_fault_phase`]).
pub(crate) struct FaultPhase<K: Array> {
    /// The run's GST.
    gst: SystemTime,
    /// The scheduler of an adaptive cut, if it runs.
    scheduler: Option<Handle<()>>,
    /// Whether the run heals once the scheduler finishes, before GST: true
    /// when the adaptive cut is the run's only network fault.
    early_heal: bool,
    /// The longest a message sent before the heal can take to cross its link
    /// ([`longest_in_flight`]).
    in_flight: Duration,
    /// The run's congestion, whose limits the heal lifts when they are
    /// temporary.
    congestion: CongestionPlan,
    /// The gate of the run's channel cut when the cut is temporary: the heal
    /// heals it ([`ChannelCutGate::heal`]).
    channel_cut: Option<Arc<ChannelCutGate<K>>>,
    /// The gray failure of the run's fault profile, if it has one.
    gray: Option<GrayController<K>>,
}

/// The longest a message sent before the heal can take to cross its link: the
/// longest latency ([`longest_latency`]) of the slowest link that the slow
/// plan makes ([`slow::slowest`]) of an edge of `baseline`, or of the degraded
/// link when `degraded`.
pub(crate) fn longest_in_flight(baseline: &BaselineTopology, degraded: bool) -> Duration {
    baseline
        .iter()
        .map(|(_, link)| link.clone())
        .chain(degraded.then(degraded_link))
        .map(|link| longest_latency(&slow::slowest(&link)))
        .max()
        .unwrap_or_default()
}

/// Waits until any reporter of `reporters` has finalized view `blocks`, or
/// until `timeout` passes, whichever comes first; returns at once for
/// `blocks == 0` or no reporters.
async fn wait_lead_in<K, R>(
    context: &deterministic::Context,
    reporters: &mut [(K, R)],
    blocks: u64,
    timeout: Duration,
) where
    R: Monitor<Index = View>,
{
    if blocks == 0 || reporters.is_empty() {
        return;
    }
    let mut subscriptions = Vec::with_capacity(reporters.len());
    for (_, reporter) in reporters.iter_mut() {
        subscriptions.push(reporter.subscribe().await);
    }
    let reached = subscriptions.into_iter().map(|(mut latest, mut monitor)| {
        Box::pin(async move {
            while latest.get() < blocks {
                match monitor.recv().await {
                    Some(view) => latest = view,
                    None => std::future::pending::<()>().await,
                }
            }
        })
    });
    select! {
        _ = futures::future::select_all(reached) => {},
        _ = context.sleep(timeout) => {},
    }
}

/// Runs the lead-in of `schedule` ([`wait_lead_in`]) and then starts the fault
/// phase of a run whose network was built by [`setup_baseline_network`] over
/// `baseline`, with every network fault of `input` at once, in this order:
///
/// 1. the cut: an adaptive schedule is moved as many views later as the
///    highest view a reporter has finalized, so its first scheduled view is
///    the one executing now, and its partition for that view, or a static
///    partition, is applied over `baseline` ([`apply_partition_over_topology`]);
///    `cut`, the block filter's partition part, gets the (moved) partition;
/// 2. the degraded links ([`setup_degraded_network`]) on the edges the cut
///    leaves linked;
/// 3. the slow links and their spells, fitted into the fault phase
///    ([`slow::start`]);
/// 4. the clogs, fitted into the fault phase ([`clog::start`]);
/// 5. the bandwidth and backlog limits of the congestion plan
///    ([`congestion::apply`]);
/// 6. the channel cut: `channel_cut`, the run's gate, is activated
///    ([`ChannelCutGate::activate`]), a temporary one until GST
///    ([`ChannelCutGate::activate_until`]);
/// 7. the gray failure of the run's fault profile ([`fault_profile::armed`]),
///    on the victim's pairs the cut leaves linked, over their slow and
///    degraded links ([`GrayController::arm_with_degraded`]), now or once a
///    reporter reaches its progress, by half the fault phase at the latest
///    ([`gray::start_after_progress`]);
/// 8. the scheduler of an adaptive cut, over `baseline`, last: until then
///    nothing but this function changes a link, so the links that steps 2, 3
///    and 7 install are the ones the cut of step 1 leaves. A cut it changes
///    keeps the gray failure on the pairs it links ([`slow::install`]).
///
/// GST is `fault_duration` after the onset. Steps 1 to 3, 5 and 7 await the
/// network, so they take time; the spells and the clogs still count their
/// times from the onset, so each ends by GST.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_fault_phase<P, R>(
    context: &deterministic::Context,
    schedule: &FaultSchedule,
    input: &mut FuzzInput,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    baseline: &BaselineTopology,
    cut: Option<&BlockCut>,
    channel_cut: &Arc<ChannelCutGate<PublicKeyOf<P>>>,
    reporters: &mut [(PublicKeyOf<P>, R)],
) -> FaultPhase<PublicKeyOf<P>>
where
    P: simplex::Simplex,
    R: Monitor<Index = View>,
{
    wait_lead_in(
        context,
        reporters,
        schedule.lead_in_blocks,
        schedule.lead_in_timeout,
    )
    .await;
    let onset = context.current();

    let offset = if matches!(input.partition, Partition::Adaptive(_)) {
        finalized_views(reporters)
            .await
            .into_iter()
            .max()
            .unwrap_or_default()
    } else {
        0
    };
    if let Partition::Adaptive(schedule) = &mut input.partition {
        for (view, _) in schedule.iter_mut() {
            *view = View::new(view.get().saturating_add(offset));
        }
    }
    let initial = input.partition.set_partition().copied().or_else(|| {
        input
            .partition
            .schedule()
            .and_then(|schedule| scheduled_partition(schedule, offset + 1))
    });
    if let Some(partition) = initial {
        apply_partition_over_topology(oracle, participants, baseline, Some(&partition)).await;
        fault_log::record(fault_log::Event::Cut {
            at: fault_log::now(context),
            partition,
        });
    }
    if let Some(cut) = cut {
        *cut.lock() = Some(input.partition.clone());
    }
    if input.degraded_links_active() {
        setup_degraded_network(
            oracle,
            participants,
            input.degraded_victim,
            baseline,
            initial.as_ref(),
        )
        .await;
    }
    slow::start(
        context,
        oracle,
        participants,
        baseline,
        initial.as_ref(),
        onset,
        schedule.fault_duration,
    )
    .await;
    let in_flight = longest_in_flight(baseline, input.degraded_links_active());
    clog::start(context, participants, onset, schedule.fault_duration);
    congestion::apply(oracle, participants, &input.congestion, input.configuration).await;
    let gst = onset + schedule.fault_duration;
    if input.channel_cut.is_temporary() {
        channel_cut.activate_until(context, gst);
    } else if input.channel_cut.is_active() {
        channel_cut.activate();
    }
    let mut gray = None;
    let degraded = input
        .degraded_links_active()
        .then(|| (input.degraded_victim, degraded_link()));
    if fault_profile::armed().is_some_and(|armed| armed.gray.is_some()) {
        gray = GrayController::arm_with_degraded(
            context,
            oracle,
            participants,
            &default_link(),
            degraded.clone(),
        )
        .await;
    }
    if let Some(controller) = gray.as_mut() {
        // A plan that waits for progress starts by half the fault phase, so a
        // cut that stops progress still meets the gray failure before GST.
        let deadline = onset + schedule.fault_duration / 2;
        gray::start_after_progress(context, controller, reporters, Some(deadline)).await;
    }
    let in_flight = gray.as_ref().map_or(in_flight, |controller| {
        std::iter::once(default_link())
            .chain(degraded.map(|(_, link)| link))
            .filter_map(|base| controller.plan().link(&base))
            .map(|link| longest_latency(&slow::slowest(&link)))
            .fold(in_flight, Duration::max)
    });
    let scheduler = spawn_network_fault_scheduler_over::<P, _>(
        context,
        oracle,
        participants,
        reporters,
        input.partition.clone(),
        input.required_containers + offset,
        initial,
        baseline,
    )
    .await;

    FaultPhase {
        gst,
        early_heal: !input.degraded_links_active()
            && !clog::armed()
            && !slow::armed()
            && !input.congestion.has_bandwidth_fault()
            && !input.channel_cut.is_active()
            && gray.is_none(),
        scheduler,
        in_flight,
        congestion: input.congestion,
        channel_cut: input
            .channel_cut
            .is_temporary()
            .then(|| channel_cut.clone()),
        gray,
    }
}

/// Ends the fault phase `phase` at its GST, or for an adaptive cut that is the
/// run's only network fault when its scheduler finishes first (every scheduled
/// view passed), up to its heal: stops the scheduler, sets `healed` (the block
/// filter's partition part), heals a temporary channel cut
/// ([`ChannelCutGate::heal`]; a persistent one stays) and lifts temporary
/// bandwidth and backlog limits ([`congestion::clear`]; persistent ones stay).
/// The heal that follows ([`progress::heal`], from [`progress::run_three_phase`])
/// installs each baseline edge's healthy link, a degraded or slow edge
/// included, in either [`HealMode`]; the mode decides only whether the heal
/// opens the measured window of an armed fault budget. After it,
/// [`Healing::settle`] and [`Healing::read`] give the run its baselines and
/// target.
///
/// The gray failure of a fault profile that lifts its faults before GST
/// ([`fault_profile::FaultProfilePlan::heals_before_gst`]) heals here
/// ([`GrayController::heal`]), and the budget records it, so the budget's heal
/// barrier finds every family healed. That of a persistent profile outlasts the
/// heal: [`Healing::settle`] degrades its pairs again
/// ([`GrayController::degrade`]).
pub(crate) async fn end_fault_phase<K: Array>(
    context: &deterministic::Context,
    phase: FaultPhase<K>,
    oracle: &Oracle<K, deterministic::Context>,
    participants: &[K],
    healed: &AtomicBool,
) -> Healing<K> {
    let FaultPhase {
        gst,
        scheduler,
        early_heal,
        in_flight,
        congestion,
        channel_cut,
        mut gray,
    } = phase;
    let at = match scheduler {
        Some(mut scheduler) if early_heal => {
            let finished = select! {
                res = &mut scheduler => {
                    res.expect("network fault scheduler failed");
                    true
                },
                _ = context.sleep_until(gst) => false,
            };
            if !finished {
                scheduler.abort();
                let _ = scheduler.await;
            }
            context.current()
        }
        scheduler => {
            context.sleep_until(gst).await;
            if let Some(scheduler) = scheduler {
                scheduler.abort();
                let _ = scheduler.await;
            }
            gst
        }
    };
    timers::record_before_gst(&context.encode());
    healed.store(true, Ordering::Relaxed);
    // A temporary cut has dropped nothing since GST (`activate_until`), also
    // what a clog released then; healed before the barrier of the heal reads
    // the budget, so the barrier finds the cut healed.
    if let Some(gate) = &channel_cut {
        gate.heal();
    }
    let persistent = fault_profile::armed().is_some_and(|armed| !armed.plan.heals_before_gst());
    if let Some(controller) = gray.as_mut().filter(|_| !persistent) {
        controller.heal(context).await;
        #[cfg(test)]
        let recorded = !tests::UNHEALED_GRAY.get();
        #[cfg(not(test))]
        let recorded = true;
        if recorded {
            fault_budget::healed(controller.plan().victim, Fault::Gray);
        }
    }
    // Lifted first, so what the limits held arrives within its link's latency
    // and the heal's barrier finds the congestion healed.
    if congestion.is_temporary() {
        congestion::clear(oracle, participants).await;
    }
    Healing {
        at,
        in_flight,
        gray: gray.filter(|_| persistent),
    }
}

/// A run whose fault phase [`end_fault_phase`] ended, before and after its heal.
pub(crate) struct Healing<K: Array> {
    /// The heal instant (GST, or earlier when an adaptive fault schedule
    /// completes before GST).
    at: SystemTime,
    /// The longest a message sent before the heal can take to cross its link
    /// ([`longest_in_flight`]).
    in_flight: Duration,
    /// The gray failure of a persistent fault profile, which outlasts the heal.
    gray: Option<GrayController<K>>,
}

impl<K: Array> Healing<K> {
    /// Runs right after the heal: degrades the pairs of a persistent gray
    /// failure again and, under [`HealMode::Progress`], waits until every
    /// message sent before the heal counts in the finalized views read next
    /// ([`progress::await_pre_heal_messages`] with the honest nodes `honest`
    /// and the phase's longest in-flight time), so a finalization that such a
    /// message completes is not progress after GST.
    ///
    /// # Panics
    ///
    /// With [`BLIND_AFTER_GST`] when an honest node leaves those messages
    /// unread past the drain's limit: [`progress::CLOG_DRAIN_BOUND`] plus the
    /// time the marked backlog needs at its paced rate.
    pub(crate) async fn settle(
        &self,
        context: &deterministic::Context,
        honest: &[K],
        mode: HealMode,
    ) {
        if let Some(controller) = &self.gray {
            controller.degrade(context).await;
        }
        if mode == HealMode::Progress {
            progress::await_pre_heal_messages(context, honest, self.in_flight, BLIND_AFTER_GST)
                .await;
        }
    }

    /// Reads each reporter's finalized view and returns the run at its heal:
    /// those views and the progress target, one above the highest of them
    /// ([`TargetPolicy::AdvanceGlobalMax`]) and at least `required_containers`.
    /// The caller requires the target only when the run checks progress
    /// ([`should_bound_standard_liveness_for`]), within [`post_gst_window`]; a
    /// run that withholds a block runs only a short safety tail.
    pub(crate) async fn read<R>(
        &self,
        context: &deterministic::Context,
        required_containers: u64,
        reporters: &mut [(K, R)],
    ) -> Heal
    where
        R: Monitor<Index = View>,
    {
        let views = finalized_views(reporters).await;
        let target = TargetPolicy::AdvanceGlobalMax { cap: None }
            .targets(&views)
            .first()
            .copied()
            .unwrap_or(1)
            .max(required_containers);
        fault_log::record(fault_log::Event::Heal {
            at: fault_log::now(context),
            views: views.clone(),
            target,
        });
        #[cfg(test)]
        tests::HEALS.with_borrow_mut(|heals| heals.push(target));
        #[cfg(test)]
        let target = tests::unreachable_or(target);
        Heal {
            at: self.at,
            target,
            views,
        }
    }
}

/// The view each reporter of `reporters` has finalized, in reporter order.
async fn finalized_views<K, R>(reporters: &mut [(K, R)]) -> Vec<u64>
where
    R: Monitor<Index = View>,
{
    let mut views = Vec::with_capacity(reporters.len());
    for (_, reporter) in reporters.iter_mut() {
        let (latest, _) = reporter.subscribe().await;
        views.push(latest.get());
    }
    views
}

/// The start of the failure message of a run whose heal cannot read fresh
/// baselines: an honest node has not read every message the network delivered
/// to it before the heal.
const BLIND_AFTER_GST: &str = "simplex: blind after GST";

/// The start of the failure message of a run that makes no progress after its
/// GST.
const NO_PROGRESS_AFTER_GST: &str = "simplex: no progress after GST";

/// The start of the failure message of a connected run without a GST, or of a
/// gray-failure phase, that makes no progress.
const NO_PROGRESS: &str = "simplex: no progress";
/// The failure of a Twins run whose honest nodes miss their progress after the
/// scripted prefix: for a campaign each node's count of finalizations after the
/// prefix, for a mutator its finalized view.
const NO_POST_PREFIX_PROGRESS: &str = "simplex Twins: no post-prefix progress";

/// Subscribes to each reporter of `reporters`, in order, except `skip`, and
/// spawns for it a task (`finalizer`) that ends once the reporter has finalized
/// `target`. Returns the tasks and one watch per task: the reporter's index in
/// `participants`, its baseline (its finalized view in `baselines`, in
/// reporter order, or else at its subscription) and `target`.
async fn spawn_finalizers<K, R>(
    context: &deterministic::Context,
    participants: &[K],
    reporters: &mut [(K, R)],
    target: u64,
    skip: Option<&K>,
    baselines: Option<&[u64]>,
) -> (Vec<Handle<()>>, Vec<Watch>)
where
    K: Array,
    R: Monitor<Index = View>,
{
    spawn_clocked_finalizers(
        context,
        participants,
        reporters,
        target,
        skip,
        baselines,
        None,
    )
    .await
}

/// The times each watched node's finalized view advanced, by participant index,
/// as [`spawn_clocked_finalizers`] records them.
type Advances = Arc<commonware_utils::sync::Mutex<Vec<(usize, Vec<SystemTime>)>>>;

/// [`spawn_finalizers`], with each task also recording in `advances`, when it is
/// given, the simulated time of every advance of its node's finalized view, under
/// the node's participant index. Reading the clock is no runtime event, so the
/// run is the same either way.
async fn spawn_clocked_finalizers<K, R>(
    context: &deterministic::Context,
    participants: &[K],
    reporters: &mut [(K, R)],
    target: u64,
    skip: Option<&K>,
    baselines: Option<&[u64]>,
    advances: Option<&Advances>,
) -> (Vec<Handle<()>>, Vec<Watch>)
where
    K: Array,
    R: Monitor<Index = View>,
{
    let mut finalizers = Vec::new();
    let mut watches = Vec::new();
    for (index, (validator, reporter)) in reporters.iter_mut().enumerate() {
        if skip == Some(validator) {
            continue;
        }
        let (mut latest, mut monitor): (View, IndexSubscription<View>) = reporter.subscribe().await;
        let node = participants
            .iter()
            .position(|key| key == validator)
            .expect("every reporter is a participant");
        watches.push(Watch {
            node,
            baseline: baselines.map_or(latest.get(), |views| views[index]),
            target,
        });
        let advances = advances.cloned();
        finalizers.push(
            context
                .child("finalizer")
                .with_attribute("public_key", validator)
                .spawn(move |context| async move {
                    let mut times = Vec::new();
                    while latest.get() < target {
                        let next = monitor.recv().await.expect("event missing");
                        if next > latest {
                            times.push(context.current());
                        }
                        latest = next;
                    }
                    if let Some(advances) = advances {
                        advances.lock().push((node, times));
                    }
                }),
        );
    }
    (finalizers, watches)
}

/// The run's state that a failure message of a progress wait gives after its
/// nodes: the voter gauges of the engines of `engines` (each a participant
/// index and the metric label its engine carries), the fault counts of the run
/// ([`fault_log::peek`]), and the messages that this run's clogs and pair holds
/// queued ([`clog::held_this_run`]).
fn stall_state(
    context: &deterministic::Context,
    engines: &[(usize, state_bounds::Node)],
) -> String {
    let mut state = progress::voter_gauges(&context.encode(), engines);
    if let Some(summary) = fault_log::peek() {
        let _ = write!(state, " {}", summary.counts());
    }
    let _ = write!(state, " held={}", clog::held_this_run());
    state
}

/// Waits until every task of `finalizers` has ended, within the window of
/// `phase` ([`progress::wait`]); `watches` gives the node, baseline and target
/// of each task. When the window ends first, the run fails with a named panic:
/// the phase, its window, each watched node's baseline, target and current
/// finalized view, then [`stall_state`]. The window's alarm is part of the
/// run's schedule: the runtime orders equal-time wakeups by its alarms.
async fn join_finalizers<K, R>(
    context: &deterministic::Context,
    phase: &Phase<'_>,
    finalizers: Vec<Handle<()>>,
    watches: &[Watch],
    participants: &[K],
    reporters: &mut [(K, R)],
) where
    K: Array,
    R: Monitor<Index = View>,
{
    progress::wait(
        context,
        phase,
        watches,
        async move {
            join_all(finalizers).await;
            true
        },
        async |node| reporter_view(participants, reporters, node).await,
        |stall| Some(watched_stall_state(context, participants, stall)),
    )
    .await;
}

/// The progress phase of a run on a connected network without a GST whose
/// honest nodes must each finalize `required` containers: [`connected_window`]
/// from `started`, the start of its runtime; a miss fails with `failure`. The
/// run's runtime times out at [`counted_deadline`], so the named failure of
/// [`join_counted`] comes first.
#[cfg(any(feature = "mocks", test))]
pub(crate) fn counted_phase(
    failure: &'static str,
    started: SystemTime,
    required: u64,
) -> Phase<'static> {
    Phase {
        failure,
        name: "connected",
        since: started,
        window: connected_window(required),
        mode: HealMode::Progress,
    }
}

/// The runtime timeout of a run whose progress phase is [`counted_phase`]: the
/// end of its window plus [`progress::DEADLINE_MARGIN`].
#[cfg(any(feature = "mocks", test))]
pub(crate) fn counted_deadline(required: u64) -> Duration {
    connected_window(required) + progress::DEADLINE_MARGIN
}

/// Waits until every task of `finalizers` has ended, within the window of
/// `phase` ([`progress::race`]), and returns what each task returned, in order.
/// `phase` checks progress ([`counted_phase`]). Each task
/// ends once its node's count of finalizations reaches its target: `watches`
/// gives the node (an index into `participants`), its count when the task
/// started and its target, and `count` reads a node's count now. When the
/// window ends first, the run fails with a named panic ([`progress::conclude`]):
/// the phase, its window, each watched node's count at the start, target and
/// count now, then [`stall_state`] and `extra` (each item starting with a space).
///
/// # Panics
///
/// Panics if `phase` checks safety only, or if a task did not run to its end.
#[cfg(any(feature = "mocks", test))]
pub(crate) async fn join_counted<K: Array, T: Send + 'static>(
    context: &deterministic::Context,
    phase: &Phase<'_>,
    finalizers: Vec<Handle<T>>,
    watches: &[Watch],
    participants: &[K],
    count: impl FnMut(usize) -> u64,
    extra: impl FnOnce() -> String,
) -> Vec<T> {
    assert_eq!(
        phase.mode,
        HealMode::Progress,
        "a counted phase checks progress"
    );
    let mut joined = None;
    let reached = progress::race(context, phase, async {
        joined = Some(join_all(finalizers).await);
        true
    })
    .await;
    progress::conclude(phase, watches, reached, count, |stall| {
        let engines: Vec<_> = stall
            .watched
            .iter()
            .map(|watch| {
                let key = &participants[watch.node];
                (watch.node, state_bounds::Node::public_key(key))
            })
            .collect();
        Some(stall_state(context, &engines) + &extra())
    });
    joined
        .expect("the finalizers ended within the window")
        .into_iter()
        .map(|finalized| finalized.expect("the finalizer ran to its end"))
        .collect()
}

/// The bounded wait of a run that checks safety only: the target it waits for
/// with the index of the validator it withholds a block from, if any, and its
/// cap ([`safety_tail`]).
struct SafetyTail {
    /// The target the non-withheld honest validators wait for, and the
    /// withheld validator; `None` for a wait that waits for nothing.
    wait: Option<(u64, Option<usize>)>,
    /// The longest the wait lasts.
    cap: Duration,
}

/// The bounded wait of a run that checks safety only:
///
/// - A trusted continuation (`trusted` is `true`) waits
///   [`MAX_SLEEP_DURATION`] for nothing.
/// - After a heal (`heal` is `Some`), the non-withheld honest validators wait
///   for the post-heal target (and the withheld view plus two when a block is
///   withheld), at most [`POST_HEAL_SAFETY_TAIL`].
/// - A connected run with a withheld block (`DropRecipient`) and no GST waits
///   for the non-withheld honest validators to reach
///   `required_containers.max(withheld_view + 2)`, at most
///   [`DROP_RECIPIENT_WAIT_CAP`].
/// - Any other safety-only run (an invalid configuration or aggressive
///   settings, with no GST and no withheld block) waits [`MAX_SLEEP_DURATION`]
///   for nothing, or [`POST_HEAL_SAFETY_TAIL`] when `scale` is not
///   liveness-safe.
fn safety_tail(
    trusted: bool,
    scale: WindowScale,
    heal: Option<&Heal>,
    block_filter: BlockFilterChoice,
    required_containers: u64,
) -> SafetyTail {
    if trusted {
        return SafetyTail {
            wait: None,
            cap: MAX_SLEEP_DURATION,
        };
    }
    match (heal, block_filter) {
        (Some(heal), BlockFilterChoice::DropRecipient { view, target_idx }) => SafetyTail {
            wait: Some((
                heal.target.max(view.get().saturating_add(2)),
                Some(target_idx as usize),
            )),
            cap: POST_HEAL_SAFETY_TAIL,
        },
        (Some(heal), BlockFilterChoice::None) => SafetyTail {
            wait: Some((heal.target, None)),
            cap: POST_HEAL_SAFETY_TAIL,
        },
        (None, BlockFilterChoice::DropRecipient { view, target_idx }) => SafetyTail {
            wait: Some((
                required_containers.max(view.get().saturating_add(2)),
                Some(target_idx as usize),
            )),
            cap: DROP_RECIPIENT_WAIT_CAP,
        },
        (None, BlockFilterChoice::None) => SafetyTail {
            wait: None,
            cap: if scale.is_liveness_safe() {
                MAX_SLEEP_DURATION
            } else {
                POST_HEAL_SAFETY_TAIL
            },
        },
    }
}

/// Subscribes to each reporter of `reporters`, in order, except `skip` and the
/// participant at index `withheld`, and spawns for it a task that ends once
/// the reporter has finalized `target`. Returns the tasks and one watch per
/// task (the reporter's index in `participants`, its finalized view at its
/// subscription, and `target`).
async fn spawn_tail_finalizers<K, R>(
    context: &deterministic::Context,
    participants: &[K],
    reporters: &mut [(K, R)],
    target: u64,
    skip: Option<&K>,
    withheld: Option<usize>,
) -> (Vec<Handle<()>>, Vec<Watch>)
where
    K: Array,
    R: Monitor<Index = View>,
{
    let withheld = withheld.and_then(|index| participants.get(index));
    let mut finalizers = Vec::new();
    let mut watches = Vec::new();
    for (validator, reporter) in reporters.iter_mut() {
        if skip == Some(validator) || withheld == Some(validator) {
            continue;
        }
        let (mut latest, mut monitor): (View, IndexSubscription<View>) = reporter.subscribe().await;
        watches.push(Watch {
            node: participants
                .iter()
                .position(|key| key == validator)
                .expect("every reporter is a participant"),
            baseline: latest.get(),
            target,
        });
        finalizers.push(
            context
                .child("finalizer")
                .with_attribute("public_key", validator)
                .spawn(move |_| async move {
                    while latest.get() < target {
                        latest = monitor.recv().await.expect("event missing");
                    }
                }),
        );
    }
    (finalizers, watches)
}

/// Waits until every task of `finalizers` has ended or the window of `phase`
/// ends ([`progress::race`]), and returns whether the tasks ended. Without a
/// task nothing can miss: a wait under [`HealMode::SafetyOnly`] (a safety tail
/// that waits for nothing, [`safety_tail`]) waits out the window and one under
/// [`HealMode::Progress`] ends at once. A wait under [`HealMode::SafetyOnly`]
/// that misses aborts the tasks.
async fn race_finalizers(
    context: &deterministic::Context,
    phase: &Phase<'_>,
    finalizers: &mut Vec<Handle<()>>,
) -> bool {
    if finalizers.is_empty() {
        if phase.mode == HealMode::SafetyOnly {
            context.sleep_until(phase.deadline()).await;
        }
        return true;
    }
    let reached = progress::race(context, phase, async {
        join_all(finalizers.iter_mut()).await;
        true
    })
    .await;
    if !reached && phase.mode == HealMode::SafetyOnly {
        for handle in finalizers.drain(..) {
            handle.abort();
        }
    }
    reached
}

/// The finalized view of the reporter of node `node`.
async fn reporter_view<K, R>(participants: &[K], reporters: &mut [(K, R)], node: usize) -> u64
where
    K: Array,
    R: Monitor<Index = View>,
{
    let (_, reporter) = reporters
        .iter_mut()
        .find(|(key, _)| *key == participants[node])
        .expect("every watched node has a reporter");
    reporter.subscribe().await.0.get()
}

/// [`stall_state`] over the engines of the watched nodes of `stall`.
fn watched_stall_state<K: Array>(
    context: &deterministic::Context,
    participants: &[K],
    stall: &progress::Stall<'_>,
) -> String {
    let engines: Vec<_> = stall
        .watched
        .iter()
        .map(|watch| {
            let key = &participants[watch.node];
            (watch.node, state_bounds::Node::public_key(key))
        })
        .collect();
    stall_state(context, &engines)
}

/// Terms past the sync point that [`wait_honest_terms`] waits for every honest
/// node to finalize.
const HONEST_TERM_TAIL_TERMS: u64 = 4;

/// Longest simulated time [`wait_honest_terms`] waits for its sync point.
const HONEST_TERM_SYNC_CAP: Duration = Duration::from_secs(30);

/// Simulated time [`wait_honest_terms`] allows each view of its tail after the
/// sync point at the default knobs: the default leader timeout (1 s) plus the
/// default certification timeout (2 s). [`honest_term_window`] stretches it by
/// the slowest engine ([`WindowScale::scale_window`]), so on liveness-safe
/// settings, the only kind the tail runs under, it covers every engine's leader
/// plus certification timeout. A view of a run with every participant honest on
/// loss-free links needs neither timeout.
const HONEST_TERM_VIEW_BUDGET: Duration = Duration::from_secs(3);

/// How long after its sync point [`wait_honest_terms`] gives every node to
/// finalize its tail target: [`HONEST_TERM_VIEW_BUDGET`] for each view of
/// [`HONEST_TERM_TAIL_TERMS`] terms plus two (the term after the frontier and
/// the term in progress), stretched by `scale` ([`WindowScale::scale_window`]).
fn honest_term_window(term_length: TermLength, scale: WindowScale) -> Duration {
    let views = (HONEST_TERM_TAIL_TERMS + 2) * term_length.get();
    scale.scale_window(
        HONEST_TERM_VIEW_BUDGET.saturating_mul(u32::try_from(views).unwrap_or(u32::MAX)),
    )
}

/// The longest tail [`wait_honest_terms`] can run under `scale`: its sync
/// search and its window at the longest term length.
fn honest_term_tail_max(scale: WindowScale) -> Duration {
    HONEST_TERM_SYNC_CAP
        + honest_term_window(
            TermLength::new(commonware_utils::NZU32!(MAX_TERM_LENGTH)),
            scale,
        )
}

/// How often [`wait_honest_terms`] looks for its sync point.
const HONEST_TERM_POLL: Duration = Duration::from_millis(50);

/// The tail of a run whose progress gate is met, for
/// [`invariants::check_honest_terms_finalize`]: waits at most
/// [`HONEST_TERM_SYNC_CAP`] for the sync point (every honest node heard a
/// notarize or finalize of every other honest node for a view above every
/// certificate and vote any reporter held at the gate,
/// [`invariants::heard_after`]), then at most [`honest_term_window`] under the
/// engines' `scale` until every reporter of `reporters` has finalized
/// [`HONEST_TERM_TAIL_TERMS`] terms past it. `summary` reads a reporter's
/// records; the participants at the indices in `byzantine` are not honest.
/// Returns the view the check judges terms after, one term past every
/// certificate and vote held at the sync point, or `None` when the sync point
/// did not come: such a run is not judged.
///
/// # Panics
///
/// With the prefix `HONEST-TERM violated` when a reporter has not finalized the
/// tail target within the window: after the sync point every term finalizes,
/// and a stall without a nullification breaks that as much as a nullified term.
async fn wait_honest_terms<K, R, E, S, L>(
    context: &deterministic::Context,
    participants: &[K],
    reporters: &mut [(K, R)],
    summary: impl Fn(&R) -> MockReporter<E, S, L, Sha256Digest>,
    byzantine: &HashSet<usize>,
    term_length: TermLength,
    scale: WindowScale,
) -> Option<u64>
where
    K: Array,
    R: Monitor<Index = View>,
    E: rand_core::CryptoRng,
    S: commonware_consensus::simplex::scheme::Scheme<Sha256Digest>,
    L: commonware_consensus::simplex::elector::Config<S>,
{
    let deadline = context.current() + HONEST_TERM_SYNC_CAP;
    let summaries = |reporters: &[(K, R)]| -> Vec<_> {
        reporters
            .iter()
            .filter_map(|(key, r)| {
                let index = participants.iter().position(|p| p == key)?;
                Some((index, summary(r)))
            })
            .collect()
    };
    let only = |summaries: &[invariants::OwnedReporter<E, S, L>]| -> Vec<_> {
        summaries.iter().map(|(_, r)| r.clone()).collect()
    };
    let at_gate = only(&summaries(reporters));
    let gate = invariants::certificate_frontier(&at_gate).max(invariants::vote_frontier(&at_gate));
    loop {
        let now = summaries(reporters);
        if invariants::heard_after(&now, byzantine, gate) {
            break;
        }
        if context.current() >= deadline {
            return None;
        }
        context.sleep(HONEST_TERM_POLL).await;
    }
    let synced = only(&summaries(reporters));
    let after = invariants::certificate_frontier(&synced).max(invariants::vote_frontier(&synced))
        + term_length.get();
    let target = after + HONEST_TERM_TAIL_TERMS * term_length.get();
    #[cfg(test)]
    let target = tests::tail_unreachable_or(target);
    let window = honest_term_window(term_length, scale);
    let (mut finalizers, _) =
        spawn_finalizers(context, participants, reporters, target, None, None).await;
    let reached = select! {
        _ = join_all(finalizers.iter_mut()) => true,
        _ = context.sleep(window) => false,
    };
    if !reached {
        for handle in finalizers {
            handle.abort();
        }
        let lowest = invariants::lowest_finalized_view(&only(&summaries(reporters)));
        panic!(
            "{}: a reporter finalized only view {lowest} of tail target {target} within {window:?} of the sync point (judging terms after view {after})",
            invariants::HONEST_TERM
        );
    }
    Some(after)
}

/// The progress phase of a [`join_finalizers`] wait: [`post_gst_window`]
/// after its GST when it has a `heal`, else [`connected_window`] from
/// `started`, the start of its runtime, stretched by the slowest of its engines
/// (`scale`, [`WindowScale::scale_window`]).
fn standard_phase(
    started: SystemTime,
    heal: Option<&Heal>,
    required_containers: u64,
    scale: WindowScale,
) -> Phase<'static> {
    match heal {
        Some(heal) => Phase {
            failure: NO_PROGRESS_AFTER_GST,
            name: "post-gst",
            since: heal.at,
            window: scale.scale_window(post_gst_window(required_containers)),
            mode: HealMode::Progress,
        },
        None => Phase {
            failure: NO_PROGRESS,
            name: "connected",
            since: started,
            window: scale.scale_window(connected_window(required_containers)),
            mode: HealMode::Progress,
        },
    }
}

/// Happens-before sink for a [`SniffingReceiver`].
pub(crate) struct Sniff<P: simplex::Simplex> {
    /// Receiving node id events are attributed to.
    node: u32,
    /// Shared event log.
    log: happens_before::capture::EventLog,
    /// Participant set used to resolve wire senders to node ids.
    peers: Arc<[PublicKeyOf<P>]>,
    /// Participant indices whose identity is ambiguous (a twin pair runs two
    /// engines under one key): a receive from them resolves to no sender, so
    /// neither half's history can be merged.
    ambiguous: Arc<[u32]>,
}

pub(crate) type SniffSink<P> = Option<Sniff<P>>;

pub(crate) fn sniff_sink<P: simplex::Simplex>(
    hb_log: &Option<happens_before::capture::EventLog>,
    node: u32,
    peers: &Arc<[PublicKeyOf<P>]>,
    ambiguous: &Arc<[u32]>,
) -> SniffSink<P> {
    hb_log.as_ref().map(|log| Sniff {
        node,
        log: log.clone(),
        peers: peers.clone(),
        ambiguous: ambiguous.clone(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunAudit {
    auditor_state: String,
    reporter_states: BTreeMap<String, types::ReporterReplicaStateData>,
    happens_before: Option<happens_before::Summary>,
}

fn spawn_disrupter_with_relay<P: simplex::Simplex>(
    context: deterministic::Context,
    scheme: P::Scheme,
    input: &FuzzInput,
    channels: NetworkChannels<PublicKeyOf<P>>,
    block_relay: Option<Arc<block_relay::Relay<PublicKeyOf<P>>>>,
) {
    let (vote_network, certificate_network, resolver_network) = channels;
    start_disrupter_with_epoch_and_relay::<P>(
        context.child("disrupter"),
        scheme,
        &input.strategy,
        input.required_containers,
        Epoch::new(EPOCH),
        vote_network,
        certificate_network,
        resolver_network,
        block_relay,
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_filtered_audited_validator<
    P,
    EC,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    tap: Option<Arc<continuation::ReplicaTap<P>>>,
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    elector: EC,
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    leader_timeout: Duration,
    certification_timeout: Duration,
    mailbox_size: NonZeroUsize,
    forwarding: ForwardPolicy,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
    certify: CertifyChoice,
    handoff: Handoff<()>,
    wiring: ReporterWiring,
    settings: EngineSettings,
) -> RecordingReporter<deterministic::Context, P::Scheme, EC, Sha256Digest>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    continuation::spawn_validator_with_settings::<
        P,
        EC,
        RecordingReporter<deterministic::Context, P::Scheme, EC, Sha256Digest>,
        _,
        _,
        _,
        _,
        _,
        _,
    >(
        tap,
        context,
        oracle,
        participants,
        scheme,
        validator,
        elector,
        relay,
        leader_timeout,
        certification_timeout,
        mailbox_size,
        forwarding,
        pending,
        recovered,
        resolver,
        certify,
        handoff,
        wiring,
        settings,
    )
}

/// The network of a Standard run as [`standard_network`] builds it.
struct StandardNetwork<P: simplex::Simplex> {
    oracle: Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: Vec<PublicKeyOf<P>>,
    schemes: Vec<P::Scheme>,
    registrations: HashMap<PublicKeyOf<P>, NetworkChannels<PublicKeyOf<P>>>,
    /// The run's baseline topology: a full mesh of [`default_link`].
    baseline: BaselineTopology,
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    /// The block filter's partition part, set when the fault phase starts.
    cut: Option<BlockCut>,
    /// Set at the heal: the block filter's partition part drops nothing.
    healed: Arc<AtomicBool>,
    /// The gate of the run's channel cut, inactive until the fault phase
    /// starts or a trusted continuation releases.
    channel_cut: Arc<ChannelCutGate<PublicKeyOf<P>>>,
}

/// Builds the network and the block relay of a Standard run of `input`, after
/// drawing an adaptive cut's schedule from the runtime.
///
/// A trusted continuation (`trusted`) gets the network of [`setup_network`],
/// with a static cut from the start; it applies an adaptive cut at its release.
/// Every other run gets the baseline topology alone
/// ([`setup_baseline_network`]): its network faults start with its fault phase
/// ([`start_fault_phase`]), and so does the partition part of its block filter.
/// The `DropRecipient` part of the filter applies from the start. The gate of
/// the input's channel cut ([`ChannelCutGate`]) is built inactive; the block
/// filter consults it when the cut includes the block relay.
async fn standard_network<P: simplex::Simplex>(
    context: &mut deterministic::Context,
    input: &mut FuzzInput,
    trusted: bool,
) -> StandardNetwork<P> {
    if matches!(input.partition, Partition::Adaptive(_)) {
        // A four-node run draws its schedule with `network_faults`; a larger
        // one gets partitions of all its nodes on the same views.
        input.partition = Partition::Adaptive(network_faults_for(
            input.strategy,
            input.required_containers,
            input.configuration.n as usize,
            context,
        ));
    }
    let baseline = BaselineTopology::full_mesh(input.configuration.n as usize, &default_link());
    let (oracle, participants, schemes, registrations) = if trusted {
        setup_network::<P>(context, input).await
    } else {
        setup_baseline_network::<P>(context, input.configuration, &baseline).await
    };
    let healed = Arc::new(AtomicBool::new(false));
    let channel_cut = Arc::new(ChannelCutGate::new(
        &input.channel_cut,
        &participants,
        input.configuration.faults as usize,
    ));
    let relay = Arc::new(block_relay::Relay::new());
    // A withheld block should hold certification pending only for the
    // DropRecipient scenario and a persistent cut of the block relay (whose
    // liveness is left unbounded); other runs certify per the Certifier as
    // the upstream mock does.
    relay.set_certify_requires_block(
        matches!(input.block_filter, BlockFilterChoice::DropRecipient { .. })
            || (input.channel_cut.is_persistent() && input.channel_cut.cuts_block_relay()),
    );
    // A trusted continuation sets its filter at its release.
    let cut = (!trusted && !input.partition.is_connected()).then(BlockCut::default);
    if !trusted {
        install_block_filter::<P>(
            &relay,
            &participants,
            input.block_filter,
            cut.clone(),
            healed.clone(),
            block_relay_gate(&input.channel_cut, &channel_cut),
        );
    }
    #[cfg(test)]
    tests::withhold_honest_blocks(&relay, &participants, input.configuration.faults);
    StandardNetwork {
        oracle,
        participants,
        schemes,
        registrations,
        baseline,
        relay,
        cut,
        healed,
        channel_cut,
    }
}

/// The network faults of a Standard run once its engines run, up to its heal,
/// and how they end ([`FaultPhaseOutcome`]).
///
/// A trusted continuation (`runner`) releases its prefix, applies the base's
/// adaptive cut and channel cut from there and has no heal: its wait counts
/// from the end of the release. A run with a `schedule` runs its lead-in and
/// its fault phase up to its heal ([`start_fault_phase`], [`end_fault_phase`])
/// and returns what the heal leaves to do ([`Healing`]). Any other run has no
/// network fault: its wait counts from `started`, the start of its runtime.
///
/// The storage faults of a run that executes its plan (`storage`) run in its
/// fault phase, from its onset; its GST waits for their last stop and restart
/// ([`standard_storage::StorageFaults::run`]).
#[allow(clippy::too_many_arguments)]
async fn standard_faults<P, R>(
    context: &deterministic::Context,
    started: SystemTime,
    schedule: Option<&FaultSchedule>,
    storage: Option<&mut standard_storage::StorageFaults<'_, P, R>>,
    runner: Option<&mut continuation::Runner<P>>,
    input: &mut FuzzInput,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    schemes: &[P::Scheme],
    relay: &Arc<block_relay::Relay<PublicKeyOf<P>>>,
    baseline: &BaselineTopology,
    cut: Option<&BlockCut>,
    healed: &AtomicBool,
    channel_cut: &Arc<ChannelCutGate<PublicKeyOf<P>>>,
    reporters: &mut [(PublicKeyOf<P>, R)],
) -> (FaultPhaseOutcome, Option<Healing<PublicKeyOf<P>>>)
where
    P: simplex::Simplex,
    R: Monitor<Index = View>,
{
    if let Some(runner) = runner {
        let (rebase, initial_partition) = trusted::release_standard(
            runner,
            context,
            input,
            participants,
            schemes,
            oracle,
            relay,
            channel_cut,
        )
        .await;
        // The scheduler runs to its last view: a continuation has no GST.
        let _scheduler = spawn_network_fault_scheduler::<P, _>(
            context,
            oracle,
            participants,
            reporters,
            input.partition.clone(),
            input.required_containers + rebase,
            initial_partition,
        )
        .await;
        let since = context.current();
        return (FaultPhaseOutcome::Connected { since }, None);
    }
    let Some(schedule) = schedule else {
        return (FaultPhaseOutcome::Connected { since: started }, None);
    };
    let mut phase = start_fault_phase::<P, _>(
        context,
        schedule,
        input,
        oracle,
        participants,
        baseline,
        cut,
        channel_cut,
        reporters,
    )
    .await;
    if let Some(storage) = storage {
        let onset = phase.gst - schedule.fault_duration;
        storage.run(context, onset, schedule.fault_duration).await;
        phase.gst = phase.gst.max(context.current());
    }
    let healing = end_fault_phase(context, phase, oracle, participants, healed).await;
    (FaultPhaseOutcome::Heal, Some(healing))
}

/// Builds an incarnation of storage victim `idx` of a Standard run of `input`
/// on `context`, on its durable partition and with the engine settings of its
/// node ([`FuzzInput::node_config`]), keeping `reporter` when it is given
/// ([`standard_storage::Builder`]).
#[allow(clippy::too_many_arguments)]
fn build_storage_victim<
    P,
    R,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    context: &deterministic::Context,
    input: &FuzzInput,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    relay: &Arc<block_relay::Relay<PublicKeyOf<P>>>,
    idx: usize,
    reporter: Option<R>,
    scheme: P::Scheme,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
) -> commonware_consensus_fuzz_core::ManagedValidator<P, R>
where
    P: simplex::Simplex,
    R: commonware_consensus_fuzz_core::HarnessReporter<
            P,
            P::Elector,
            block_relay::Mailbox<PublicKeyOf<P>>,
        >,
    PendingSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    PendingReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    RecoveredSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    ResolverSender: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    ResolverReceiver: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    let term_length = P::effective_term_length(input.term_length);
    let validator = participants[idx].clone();
    let node = input.node_config(idx, term_length);
    let ctx = context
        .child("validator")
        .with_attribute("public_key", &validator);
    commonware_consensus_fuzz_core::build_filtered_validator_with_floor::<
        P,
        P::Elector,
        R,
        _,
        _,
        _,
        _,
        _,
        _,
    >(
        reporter,
        ctx,
        oracle,
        participants,
        scheme,
        validator.clone(),
        P::elector(term_length, node.optimistic_views),
        relay.clone(),
        node.knobs.leader_timeout(),
        node.knobs.certification_timeout(),
        input.mailbox_size,
        node.forwarding,
        validator.to_string(),
        pending,
        recovered,
        resolver,
        input.certify,
        node.handoff,
        input.reporting,
        commonware_consensus_fuzz_core::genesis_floor::<P>(),
        EngineSettings::from_knobs(&node.knobs),
    )
}

/// The voter-trace capture of an audited engine: each voter trace its node's
/// subscriber reports is recorded in the audit log that `slot` holds once
/// the engine starts.
fn audit_capture<P: simplex::Simplex>(
    slot: Arc<OnceLock<simplex_audit::AuditLog<P::Scheme, Sha256Digest>>>,
) -> Arc<dyn Fn(happens_before::EventKind, u64, Option<u64>) + Send + Sync> {
    Arc::new(move |kind, view, parent: Option<u64>| {
        let kind = match kind {
            happens_before::EventKind::CertifyFailed => {
                simplex_audit::VoterTraceKind::CertifyFailed
            }
            happens_before::EventKind::SendNotarize => simplex_audit::VoterTraceKind::Notarize,
            happens_before::EventKind::SendFinalize => simplex_audit::VoterTraceKind::Finalize,
            _ => return,
        };
        slot.get()
            .expect("voter traced before audited engine started")
            .record(simplex_audit::Event::VoterTrace {
                kind,
                round: Round::new(Epoch::new(EPOCH), View::new(view)),
                parent: parent.map(View::new),
            });
    })
}

/// What the end-of-run checks of a Standard or audited Standard run take back
/// from its [`StandardDriver`].
struct StandardEnd<P: simplex::Simplex, R> {
    /// The honest reporters.
    reporters: Vec<(PublicKeyOf<P>, R)>,
    /// The storage victims down at the end of the run.
    down: Vec<usize>,
    /// The trusted continuation, if the run is one.
    runner: Option<continuation::Runner<P>>,
    /// The run's input.
    input: FuzzInput,
    /// The view the honest-term check judges terms after, when the run reached
    /// its sync point ([`wait_honest_terms`]).
    honest_terms_after: Option<u64>,
}

/// The [`progress::ThreePhaseDriver`] of a Standard or audited Standard run:
/// [`standard_faults`] for its fault phase, the finalized views of its honest
/// reporters for its progress, and `finish` for its end-of-run checks.
///
/// A run that checks progress waits for its honest reporters, except `skip`,
/// to finalize the target: the heal's ([`Healing::read`]) within
/// [`post_gst_window`] of the heal, or `required_containers` within
/// [`connected_window`] of `started`, each stretched by the slowest engine
/// ([`FuzzInput::window_scale`]). A run with a gray-failure plan (`gray`) runs
/// its phases instead ([`gray::phases`]). A passed gate is followed by the
/// progress-gap check ([`check_gaps`]), from the window [`gap_window`] opens,
/// and, when `honest_terms` is set and the run has no backlog past its heal
/// ([`backlog_free`]), the honest-term tail.
/// A run that checks safety only waits its [`safety_tail`].
///
/// The storage faults of a run that executes its plan (`storage`) run in its
/// fault phase ([`standard_faults`]). A victim they leave down for good is not
/// waited for and counts as a Byzantine leader in the progress-gap check; the
/// run turns safety-only when the victims down for good leave no progress to
/// check ([`standard_storage::keeps_progress`]).
struct StandardDriver<'a, P: simplex::Simplex, R, H, F> {
    mode: HealMode,
    started: SystemTime,
    schedule: Option<&'a FaultSchedule>,
    runner: Option<continuation::Runner<P>>,
    input: FuzzInput,
    oracle: &'a Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &'a [PublicKeyOf<P>],
    schemes: &'a [P::Scheme],
    relay: &'a Arc<block_relay::Relay<PublicKeyOf<P>>>,
    baseline: &'a BaselineTopology,
    cut: Option<&'a BlockCut>,
    healed: &'a AtomicBool,
    channel_cut: &'a Arc<ChannelCutGate<PublicKeyOf<P>>>,
    reporters: Vec<(PublicKeyOf<P>, R)>,
    gray: Option<&'a mut GrayController<PublicKeyOf<P>>>,
    skip: Option<&'a PublicKeyOf<P>>,
    /// The storage faults of a run that executes its plan.
    storage: Option<standard_storage::StorageFaults<'a, P, R>>,
    /// The victims the storage faults left down for good.
    down: Vec<usize>,
    /// Whether a planted post-heal outage applies ([`tests::plant_outage`]).
    #[cfg(test)]
    outage: bool,
    /// The honest-term tail, for a run whose honest applications always
    /// certify; it takes the honest reporters.
    honest_terms: Option<H>,
    finish: F,
    /// What the heal leaves to do.
    healing: Option<Healing<PublicKeyOf<P>>>,
    /// The run at its heal.
    heal: Option<Heal>,
    /// The progress target of a run that checks progress.
    target: u64,
    /// The gate's finalizer tasks.
    finalizers: Vec<Handle<()>>,
    /// The advances the progress-gap check judges.
    gaps: Option<Advances>,
    /// When the heal's settle ended ([`Healing::settle`]), the window a run
    /// with a backlog past its heal judges its gaps from ([`gap_window`]).
    drained: Option<SystemTime>,
    /// The view the honest-term check judges terms after.
    honest_terms_after: Option<u64>,
}

impl<P, R, H, F, T> ThreePhaseDriver for StandardDriver<'_, P, R, H, F>
where
    P: simplex::Simplex,
    R: Monitor<Index = View>,
    H: AsyncFnOnce(&mut [(PublicKeyOf<P>, R)]) -> Option<u64>,
    F: AsyncFnOnce(StandardEnd<P, R>) -> T,
{
    type Key = PublicKeyOf<P>;
    type EndResult = T;

    fn mode(&self) -> HealMode {
        self.mode
    }

    fn baseline(&self) -> BaselineTopology {
        self.baseline.clone()
    }

    fn failure_prefix(&self, healed: bool) -> &'static str {
        if healed {
            NO_PROGRESS_AFTER_GST
        } else {
            NO_PROGRESS
        }
    }

    async fn run_fault_phase(&mut self, context: &deterministic::Context) -> FaultPhaseOutcome {
        let (outcome, healing) = standard_faults::<P, _>(
            context,
            self.started,
            self.schedule,
            self.storage.as_mut(),
            self.runner.as_mut(),
            &mut self.input,
            self.oracle,
            self.participants,
            self.schemes,
            self.relay,
            self.baseline,
            self.cut,
            self.healed,
            self.channel_cut,
            &mut self.reporters,
        )
        .await;
        self.healing = healing;
        if let Some(storage) = &self.storage {
            self.down = storage.down();
            let config = self.input.configuration;
            if !standard_storage::keeps_progress(config.n, config.faults, &self.down) {
                self.mode = HealMode::SafetyOnly;
            }
            if self.skip.is_none() {
                self.skip = self.down.first().map(|idx| &self.participants[*idx]);
            }
        }
        outcome
    }

    async fn after_heal(&mut self, context: &deterministic::Context, _healed_at: SystemTime) {
        if let Some(healing) = &self.healing {
            let honest: Vec<_> = self.reporters.iter().map(|(key, _)| key.clone()).collect();
            healing.settle(context, &honest, self.mode).await;
            self.drained = Some(context.current());
        }
    }

    async fn plan_post_gst(
        &mut self,
        context: &deterministic::Context,
        healed_at: Option<SystemTime>,
    ) -> PostGstPlan {
        let required = self.input.required_containers;
        if let Some(healing) = &self.healing {
            self.heal = Some(healing.read(context, required, &mut self.reporters).await);
        }
        let scale = self.input.window_scale();
        let progress_window = scale.scale_window(match healed_at {
            Some(_) => post_gst_window(required),
            None => connected_window(required),
        });
        if self.mode == HealMode::SafetyOnly {
            let tail = safety_tail(
                self.runner.is_some(),
                scale,
                self.heal.as_ref(),
                self.input.block_filter,
                required,
            );
            let watches = match tail.wait {
                Some((target, withheld)) => {
                    let (finalizers, watches) = spawn_tail_finalizers(
                        context,
                        self.participants,
                        &mut self.reporters,
                        target,
                        self.skip,
                        withheld,
                    )
                    .await;
                    self.finalizers = finalizers;
                    watches
                }
                None => Vec::new(),
            };
            return PostGstPlan::Wait {
                watches,
                progress_window,
                safety_tail: tail.cap,
            };
        }
        let target = self.heal.as_ref().map_or(required, |heal| heal.target);
        if self.gray.is_some() {
            self.target = target;
            return PostGstPlan::Wait {
                watches: Vec::new(),
                progress_window,
                safety_tail: POST_HEAL_SAFETY_TAIL,
            };
        }
        #[cfg(test)]
        let target = tests::unreachable_or(target);
        #[cfg(test)]
        if self.outage {
            tests::plant_outage(
                context,
                self.oracle,
                self.participants,
                self.baseline,
                self.heal.as_ref(),
                &mut self.reporters,
            )
            .await;
        }
        self.gaps = gaps_checked::<P>(
            self.runner.is_none()
                && self.input.knobs.is_default()
                && self.input.hetero.is_homogeneous(),
            self.input.certify,
        );
        let (finalizers, watches) = spawn_clocked_finalizers(
            context,
            self.participants,
            &mut self.reporters,
            target,
            self.skip,
            self.heal.as_ref().map(|heal| heal.views.as_slice()),
            self.gaps.as_ref(),
        )
        .await;
        self.finalizers = finalizers;
        PostGstPlan::Wait {
            watches,
            progress_window,
            safety_tail: POST_HEAL_SAFETY_TAIL,
        }
    }

    async fn wait_gate(
        &mut self,
        context: &deterministic::Context,
        phase: &Phase<'_>,
        _watches: &[Watch],
    ) -> bool {
        if let Some(controller) = self
            .gray
            .as_deref_mut()
            .filter(|_| self.mode == HealMode::Progress)
        {
            gray::phases(
                context,
                self.oracle,
                controller,
                self.participants,
                &mut self.reporters,
                self.target,
            )
            .await;
            return true;
        }
        race_finalizers(context, phase, &mut self.finalizers).await
    }

    async fn current_progress(&mut self, node: usize) -> u64 {
        reporter_view(self.participants, &mut self.reporters, node).await
    }

    fn on_stall(
        &mut self,
        context: &deterministic::Context,
        stall: &progress::Stall<'_>,
    ) -> Option<String> {
        // A stray panic or a victim's engine that returned stalls the run;
        // either fails it here, before the stall does.
        if let Some(storage) = &mut self.storage {
            storage.finish();
        }
        Some(watched_stall_state(context, self.participants, stall))
    }

    async fn after_gate(
        &mut self,
        _context: &deterministic::Context,
        phase: Option<&Phase<'_>>,
        outcome: PipelineOutcome,
    ) {
        let (Some(phase), Some(true)) = (phase, outcome.gate_reached) else {
            return;
        };
        if self.mode == HealMode::SafetyOnly || self.gray.is_some() {
            return;
        }
        let faults = self.input.configuration.faults + self.down.len() as u32;
        if let Some(since) = gap_window(phase.since, self.drained) {
            check_gaps(self.gaps.take(), since, faults);
        }
        if backlog_free()
            && let Some(honest_terms) = self.honest_terms.take()
        {
            self.honest_terms_after = honest_terms(&mut self.reporters).await;
        }
    }

    async fn check_safety(
        mut self,
        _context: &deterministic::Context,
        _outcome: PipelineOutcome,
    ) -> T {
        let mut storage = self.storage.take();
        let down = storage.as_mut().map_or_else(Vec::new, |storage| {
            storage.finish();
            storage.down()
        });
        #[cfg(test)]
        if storage.is_some()
            && standard_storage::seams::take(standard_storage::seams::Plant::StrayAtEnd)
        {
            let planted = _context.child("unrelated").spawn(|_| async move {
                panic!("{}", chaos::storage::UNRELATED_ASSERTION);
            });
            assert!(
                planted.await.is_err(),
                "the runtime catches the planted panic"
            );
        }
        // The storage faults' scope outlives the end-of-run checks, so the
        // hook keeps judging panics until they end, and the storage faults'
        // checks run again after their last await.
        let checked = (self.finish)(StandardEnd {
            reporters: self.reporters,
            down,
            runner: self.runner,
            input: self.input,
            honest_terms_after: self.honest_terms_after,
        })
        .await;
        if let Some(storage) = &mut storage {
            storage.finish();
        }
        checked
    }
}

/// The trace-collection stack: a shared registry with a filtered
/// [CollectingLayer] over the given storage.
fn warn_trace_dispatch(trace_store: TraceStorage) -> Dispatch {
    let collecting_layer = CollectingLayer::new(trace_store).with_filter(filter_fn(|metadata| {
        (metadata.is_span()
            && metadata
                .target()
                .contains("commonware_consensus::simplex::actors::"))
            || (metadata.is_event() && *metadata.level() <= Level::WARN)
            || (metadata.is_event()
                && *metadata.level() == Level::DEBUG
                && (metadata
                    .target()
                    .contains("commonware_consensus::simplex::actors::resolver")
                    || metadata
                        .target()
                        .contains("commonware_consensus::simplex::actors::voter")))
    }));
    Dispatch::new(tracing_subscriber::registry().with(collecting_layer))
}

/// Collect WARN events from the whole protocol run and feed bounded tokens into
/// state coverage.
///
/// Reporter-derived state is filtered to honest reporters in twins modes because
/// those tokens model protocol-state correctness. WARN events intentionally stay
/// whole-network: tracing events do not carry the emitting validator identity
/// without adding protocol instrumentation, and adversarial twin engines hitting
/// rejection paths is useful reachability feedback.
///
/// The collector dispatch is passed to `run` so paths that install per-node
/// subscribers (happens-before) can tee validator-task traces back into it.
fn run_with_warn_trace_collection<T>(run: impl FnOnce(&Dispatch) -> T) -> T {
    run_with_trace_collection(false, run)
}

/// [`run_with_warn_trace_collection`] that also checks the collected events
/// against the tracing oracle when `oracle` is set.
fn run_with_trace_collection<T>(oracle: bool, run: impl FnOnce(&Dispatch) -> T) -> T {
    let trace_store = TraceStorage::default();
    let dispatch = warn_trace_dispatch(trace_store.clone());

    let output = dispatcher::with_default(&dispatch, || run(&dispatch));

    let events = trace_store.get_all();
    state_cov::observe_trace_events(&events);
    if oracle {
        trace_oracle::check_events(&events, trace_oracle::FORBIDDEN_SITES);
    }
    output
}

/// The consensus channel a [`SniffingReceiver`] decodes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SniffChannel {
    Vote,
    Certificate,
    Resolver,
}

/// Decode a sniffed payload into its wire-arrival event (view, kind). Vote and
/// certificate channels carry the message directly; the resolver channel frames
/// it, with backfill responses delivering certificates (requests and errors
/// carry none and record nothing). `None` when the payload does not decode.
fn sniff_event<P: simplex::Simplex>(
    channel: SniffChannel,
    payload: &IoBuf,
    cert_cfg: &CertCfgOf<P>,
) -> Option<(u64, happens_before::EventKind)> {
    let cert_event = |cert: Certificate<P::Scheme, Sha256Digest>| {
        let kind = match &cert {
            Certificate::Notarization(_) => happens_before::EventKind::ReceiveNotarization,
            Certificate::Nullification(_) => happens_before::EventKind::ReceiveNullification,
            Certificate::Finalization(_) => happens_before::EventKind::ReceiveFinalization,
        };
        (cert.view().get(), kind)
    };
    match channel {
        SniffChannel::Vote => Vote::<P::Scheme, Sha256Digest>::decode(payload.clone())
            .ok()
            .map(|vote| {
                let kind = match &vote {
                    Vote::Notarize(_) => happens_before::EventKind::ReceiveNotarize,
                    Vote::Nullify(_) => happens_before::EventKind::ReceiveNullify,
                    Vote::Finalize(_) => happens_before::EventKind::ReceiveFinalize,
                };
                (vote.view().get(), kind)
            }),
        SniffChannel::Certificate => {
            Certificate::<P::Scheme, Sha256Digest>::decode_cfg(payload.clone(), cert_cfg)
                .ok()
                .map(cert_event)
        }
        SniffChannel::Resolver => match ResolverMessage::<U64>::decode(payload.clone())
            .ok()?
            .payload
        {
            ResolverPayload::Response(bytes) => {
                Certificate::<P::Scheme, Sha256Digest>::decode_cfg(bytes, cert_cfg)
                    .ok()
                    .map(cert_event)
            }
            ResolverPayload::Request(_) | ResolverPayload::Error => None,
        },
    }
}

/// p2p-boundary capture: wraps a validator's vote, certificate, or resolver
/// receiver, decodes each incoming message and records the wire RECEIVE into the
/// happens-before log, attributed to the receiving node and tagged with the
/// real sender's node id (resolved against the participant set, so the
/// send-before-receive merge uses that exact sender's history). This is the
/// arrival of a message, distinct from the node later PROCESSING it (a separate
/// tracing event): a message can arrive and be dropped without being processed.
/// Transparent (forwards the message unchanged); a `None` sink is a zero-decode
/// pass-through for runs without happens-before capture.
pub(crate) struct SniffingReceiver<P: simplex::Simplex, R> {
    inner: R,
    channel: SniffChannel,
    cert_cfg: CertCfgOf<P>,
    sink: SniffSink<P>,
    _p: std::marker::PhantomData<fn() -> P>,
}

impl<P: simplex::Simplex, R> SniffingReceiver<P, R> {
    pub(crate) fn new(
        inner: R,
        channel: SniffChannel,
        cert_cfg: CertCfgOf<P>,
        sink: SniffSink<P>,
    ) -> Self {
        Self {
            inner,
            channel,
            cert_cfg,
            sink,
            _p: std::marker::PhantomData,
        }
    }
}

impl<P: simplex::Simplex, R> fmt::Debug for SniffingReceiver<P, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SniffingReceiver").finish()
    }
}

impl<P, R> commonware_p2p::Receiver for SniffingReceiver<P, R>
where
    P: simplex::Simplex,
    R: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    type Error = R::Error;
    type Name = PublicKeyOf<P>;

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }

    async fn recv(&mut self) -> Result<commonware_p2p::Message<Self::Name>, Self::Error> {
        let (sender, payload) = self.inner.recv().await?;
        if let Some(sniff) = &self.sink
            && let Some((view, kind)) = sniff_event::<P>(self.channel, &payload, &self.cert_cfg)
        {
            let from = sniff
                .peers
                .iter()
                .position(|p| p == &sender)
                .map(|i| i as u32)
                .filter(|i| !sniff.ambiguous.contains(i));
            sniff.log.record(happens_before::Event {
                node: sniff.node,
                view,
                kind,
                sender: from,
            });
        }
        Ok((sender, payload))
    }
}

/// An honest engine whose state bounds are measured: its metric label and its
/// recorder.
type MeasuredEngine<P, EC> = (
    state_bounds::Node,
    RecordingReporter<deterministic::Context, <P as simplex::Simplex>::Scheme, EC, Sha256Digest>,
);

/// The engines of `reporters` that run at the end of the run. `reporters` holds
/// the honest participants in index order from `first`; a trusted continuation
/// may have crashed some of them, and storage faults left the participants in
/// `down` down. An engine restarted since its start is measured over its
/// current incarnation ([`check_state_bounds`]).
fn measured_engines<P, EC, R>(
    runner: Option<&continuation::Runner<P>>,
    first: usize,
    reporters: &[(PublicKeyOf<P>, R)],
    down: &[usize],
    recorder: impl Fn(&R) -> &RecordingReporter<deterministic::Context, P::Scheme, EC, Sha256Digest>,
) -> Vec<MeasuredEngine<P, EC>>
where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    reporters
        .iter()
        .enumerate()
        .filter(|(offset, _)| {
            !runner.is_some_and(|runner| runner.crashed(first + offset))
                && !down.contains(&(first + offset))
        })
        .map(|(_, (validator, reporter))| {
            (
                state_bounds::Node::public_key(validator),
                recorder(reporter).clone(),
            )
        })
        .collect()
}

/// Judges the engines of the correct `validators` with
/// [`invariants::check_engines_running`]: the running ones, and those a crash
/// or restart took after they returned on their own
/// (`ManagedValidator::engine_returned`).
pub(crate) fn check_managed_engines<'a, P, R>(
    validators: impl IntoIterator<Item = &'a mut commonware_consensus_fuzz_core::ManagedValidator<P, R>>,
) where
    P: simplex::Simplex,
    R: Clone + 'a,
{
    let returned: Vec<usize> = validators
        .into_iter()
        .filter_map(|validator| validator.engine_returned().then(|| validator.idx()))
        .collect();
    invariants::check_engines_running(&returned);
}

/// The safety checks of a run whose committee exceeds the fault bound, over its
/// honest recorders `honest` (every participant outside `byzantine`): the
/// local rules of the honest engines ([`invariants::check_honest_local`]).
/// The Byzantine participants can form a quorum there, so no cross-node
/// agreement or progress is checked.
fn check_invalid_committee<P: simplex::Simplex>(
    byzantine: &HashSet<usize>,
    honest: &[AuditedRecorder<P>],
) {
    if honest.is_empty() {
        return;
    }
    invariants::check_honest_local(byzantine, honest);
    reach::record(reach::labels::oracle::INVALID_COMMITTEE_LOCAL_CHECKED);
}

/// Reads the blocks of the network of `oracle` and judges them with
/// [`invariants::check_no_honest_blocks`]; `byzantine` holds the indices in
/// `participants` that are not honest.
///
/// The read is a request to the network actor, so a driver calls this after it
/// has taken the auditor state its tests pin.
pub(crate) async fn check_honest_blocks<K: Array>(
    oracle: &Oracle<K, deterministic::Context>,
    participants: &[K],
    byzantine: &HashSet<usize>,
) {
    check_honest_blocks_with_corrupted(oracle, participants, byzantine, &HashSet::new()).await;
}

/// [`check_honest_blocks`] for a run whose harness may corrupt the packets of
/// the participants in `corrupted`: a block of one of them is not judged.
pub(crate) async fn check_honest_blocks_with_corrupted<K: Array>(
    oracle: &Oracle<K, deterministic::Context>,
    participants: &[K],
    byzantine: &HashSet<usize>,
    corrupted: &HashSet<usize>,
) {
    #[cfg(test)]
    tests::plant_block(oracle, participants, byzantine);
    let index = |key: &K| {
        participants
            .iter()
            .position(|participant| participant == key)
            .expect("the network blocks only participants")
    };
    let blocked: Vec<_> = oracle
        .blocked()
        .await
        .expect("the network runs")
        .iter()
        .map(|(blocker, blocked)| (index(blocker), index(blocked)))
        .collect();
    invariants::check_no_honest_blocks(byzantine, corrupted, &blocked);
}

/// Checks the bounds on the state peer traffic can make an honest engine hold (see
/// [`state_bounds`]), for every engine in `engines`, each configured with the
/// lookahead and view retention `settings` gives its participant and the run's
/// sections, then the runtime's open blobs against the section blobs of every voter
/// journal ([`state_bounds::check_journal_open_blobs`]). An engine's gauges belong
/// to its current incarnation, so its log is read from that incarnation's start
/// ([`simplex_audit::AuditLog::current_incarnation_events`]).
///
/// Reading the metrics is an auditor event, so a driver calls this last, after it
/// has taken the auditor state its tests pin.
fn check_state_bounds<P, EC>(
    context: &deterministic::Context,
    configuration: Configuration,
    term_length: TermLength,
    settings: impl Fn(Participant) -> (ViewDelta, ViewDelta),
    engines: &[MeasuredEngine<P, EC>],
) where
    P: simplex::Simplex,
    EC: ElectorConfig<P::Scheme>,
{
    #[cfg(test)]
    if invariants::planted(invariants::Plant::PeerVoteBeyondAdmission)
        && let Some((_, recorder)) = engines.last()
    {
        let mut vote = invariants::unentered_notarize(recorder);
        vote.attestation.signer =
            Participant::new((vote.attestation.signer.get() + 1) % configuration.n);
        recorder.audit().record(simplex_audit::Event::Activity {
            valid: true,
            activity: commonware_consensus::simplex::types::Activity::Notarize(vote),
        });
    }
    let metrics = context.encode();
    #[cfg(test)]
    let metrics = if invariants::planted(invariants::Plant::TrackedBeyondRetention) {
        tests::tracked_beyond_retention::<P, EC>(metrics, engines)
    } else {
        metrics
    };
    let views_per_section = sizes::views_per_section(VIEWS_PER_SECTION);
    for (node, recorder) in engines {
        let me = recorder.me().expect("an honest engine signs");
        let (optimistic_views, view_retention) = settings(me);
        let audit = recorder.audit();
        let events = audit.current_incarnation_events();
        if events.len() < audit.len() {
            reach::record(state_bounds::RESTARTED_MEASURED);
        }
        state_bounds::check_with_retention(
            &metrics,
            node,
            &events,
            me,
            term_length,
            optimistic_views,
            configuration.can_finalize(),
            view_retention,
            views_per_section,
        );
    }
    if let Err(failure) = state_bounds::check_journal_open_blobs(&metrics) {
        panic!("{failure}");
    }
}

/// The lookahead and view retention of participant `me`'s engine in a run of
/// `input` under the effective term length `term_length`
/// ([`FuzzInput::node_config`]), for [`check_state_bounds`].
fn node_state_settings(
    input: &FuzzInput,
    term_length: TermLength,
) -> impl Fn(Participant) -> (ViewDelta, ViewDelta) + '_ {
    move |me| {
        let config = input.node_config(me.get() as usize, term_length);
        (
            config.optimistic_views,
            ViewDelta::new(config.knobs.view_retention()),
        )
    }
}

/// Label a run whose storage plan, or the plan of its second victim
/// ([`StorageIoPlan::draw_second`]), fails the victim's restarts
/// ([`StorageIoMode::IoErrorOnRestart`]) counts under ([`reach`]), beside
/// [`reach::labels::fault::STORAGE_IO_ACTIVE`].
///
/// [`StorageIoMode::IoErrorOnRestart`]: commonware_consensus_fuzz_core::storage_io::StorageIoMode::IoErrorOnRestart
/// [`StorageIoPlan::draw_second`]: commonware_consensus_fuzz_core::storage_io::StorageIoPlan::draw_second
pub const STORAGE_IO_RESTART: &str = "fault_storage_io_restart";

/// Records the modes of a run of `input` under the effective term length
/// `term_length` ([`reach::record_fuzz_input_modes`]), a storage plan of
/// either victim that fails restarts ([`STORAGE_IO_RESTART`]) and the fault
/// plans armed around it on this thread: clogs, slow links, a gray failure
/// and a rollback. A run of [`CertifyChoice::RejectView`] rejects
/// certification of its view.
pub(crate) fn record_run_modes(input: &FuzzInput, term_length: TermLength) {
    use commonware_consensus_fuzz_core::{rollback, storage_io::StorageIoMode};
    use reach::labels::fault;
    let reject_cert = matches!(input.certify, CertifyChoice::RejectView { .. });
    reach::record_fuzz_input_modes(input, term_length, reject_cert);
    let second = input
        .storage_io
        .draw_second(
            input.configuration.n as usize,
            input.configuration.faults as usize,
            input.runtime_tape(),
        )
        .map(|(_, plan)| plan);
    if std::iter::once(input.storage_io)
        .chain(second)
        .any(|plan| plan.mode == StorageIoMode::IoErrorOnRestart)
    {
        reach::record(STORAGE_IO_RESTART);
    }
    if clog::armed() {
        reach::record(fault::CLOG_ACTIVE);
    }
    if slow::armed() {
        reach::record(fault::SLOW_ACTIVE);
    }
    if gray_failure::armed().is_some() {
        reach::record(fault::GRAY_FAILURE_ACTIVE);
    }
    if rollback::armed().is_some() {
        reach::record(fault::ROLLBACK_ACTIVE);
    }
}

/// Arms per-request handoff answers for a run of `input`: one run in four
/// answers each handoff request on its own ([`block_relay::arm_per_request`]),
/// and every run whose heterogeneous settings force it
/// ([`FuzzInput::hetero`]).
pub(crate) fn arm_per_request(input: &FuzzInput) -> Option<block_relay::PerRequestGuard> {
    if input.hetero.forces_per_request_handoff() {
        block_relay::arm_per_request_forced(input.runtime_tape())
    } else {
        block_relay::arm_per_request(input.runtime_tape())
    }
}

/// Records the static handoff decision of each engine of a run of `input`
/// ([`FuzzInput::node_config`]) for the checks, when the engines decide
/// differently ([`block_relay::arm_per_node_handoff`]).
pub(crate) fn arm_per_node_handoff<K: AsRef<[u8]>>(
    input: &FuzzInput,
    participants: &[K],
    term_length: TermLength,
) -> Option<block_relay::PerNodeHandoffGuard> {
    if input.hetero.is_homogeneous() {
        return None;
    }
    block_relay::arm_per_node_handoff(
        input.handoff,
        participants.iter().enumerate().map(|(node, participant)| {
            (
                participant.as_ref().to_vec(),
                input.node_config(node, term_length).handoff,
            )
        }),
    )
}

/// The families that the fault profile of a Standard run of `input` arms on
/// `runner`'s table ([`fault_profile::admit`]), and the fault budget that
/// admits them, which [`fault_profile::run`] arms. Every family lifts its
/// temporary faults by the run's GST ([`gst_after`], counted from the onset of
/// its fault phase), and the budget checks safety only unless the run must make
/// progress ([`should_bound_standard_liveness`]). When an outer wrapper armed a
/// budget (the compound target's), the profile's requests go to it and no
/// budget is returned. An admitted cut becomes the run's static partition. A
/// trusted continuation (`trusted`) and a run without an active profile arm
/// nothing.
fn admit_profile(
    input: &mut FuzzInput,
    trusted: bool,
    runner: ProfileRunner,
) -> (Admitted, Option<FaultBudget>) {
    if trusted || !input.fault_profile.is_active() {
        return (Admitted::default(), None);
    }
    let plan = input.fault_profile.on(runner);
    let n = input.configuration.n as usize;
    let faults = input.configuration.faults as usize;
    let gst = gst_after(input.runtime_tape());
    let liveness = should_bound_standard_liveness(input);
    let admission = Admission {
        tape: input.runtime_tape(),
        n,
        faults,
        target: input.required_containers,
        gst,
        connected: input.partition.is_connected(),
        outer: Outer::armed(),
    };
    let (admitted, budget) = if fault_budget::armed() {
        let admitted = fault_profile::admit(plan, &admission, fault_budget::request);
        (admitted, None)
    } else {
        let mut budget = fault_profile::prepare_budget(n, faults, gst, liveness);
        let admitted = fault_profile::admit(plan, &admission, |node, fault, lifetime| {
            budget.request(node, fault, lifetime)
        });
        (admitted, Some(budget))
    };
    if let Some(cut) = admitted.cut {
        input.partition = Partition::Static(cut);
    }
    (admitted, budget)
}

/// Runs [`run_standard_once_armed`] under the fault profile of `input`
/// ([`admit_profile`] on [`ProfileRunner::Standard`]).
fn run_standard_once<P: simplex::Simplex>(
    mut input: FuzzInput,
    state_coverage: bool,
    collect_audit: bool,
    happens_before: bool,
    warn_dispatch: Option<Dispatch>,
    hook: Option<continuation::Hook<P>>,
) -> Option<RunAudit> {
    let (admitted, budget) = admit_profile(&mut input, hook.is_some(), ProfileRunner::Standard);
    fault_profile::run(admitted, budget, move || {
        run_standard_once_armed::<P>(
            input,
            state_coverage,
            collect_audit,
            happens_before,
            warn_dispatch,
            hook,
        )
    })
}

fn run_standard_once_armed<P: simplex::Simplex>(
    mut input: FuzzInput,
    state_coverage: bool,
    collect_audit: bool,
    happens_before: bool,
    warn_dispatch: Option<Dispatch>,
    hook: Option<continuation::Hook<P>>,
) -> Option<RunAudit> {
    let storage_armed = standard_storage::admit(&mut input, hook.is_some());
    let schedule = standard_fault_schedule(&input, hook.is_some(), storage_armed);
    let _per_request = arm_per_request(&input);
    // The engines take a stall timeout drawn per input, and every run without
    // a continuation whose input enables the fuzzed sizes a size plan.
    let _stall = hook.is_none().then(|| {
        #[cfg(test)]
        if let Some(stall) = tests::STALL.get() {
            return simplex::force_stall_timeout(stall, input.max_honest_certification_timeout());
        }
        simplex::arm_stall_timeout(
            input.runtime_tape(),
            input.max_honest_certification_timeout(),
        )
    });
    let _sizes = (hook.is_none() && input.sizes_enable).then(|| sizes::arm(input.runtime_tape()));
    record_run_modes(&input, P::effective_term_length(input.term_length));
    // And what its Disrupter adds to its strategy.
    let _disrupter = hook.is_none().then(|| {
        disrupter::arm(
            input.runtime_tape(),
            P::effective_term_length(input.term_length),
        )
    });
    let executor = deterministic::Runner::new(standard_runtime_config(
        &input,
        schedule.as_ref(),
        storage_armed,
    ));
    // Syncs suspend for a few turns, so a victim's restart judges what its
    // journal holds against what its reporter saw.
    let _suspend = storage_armed.then(|| {
        commonware_consensus_fuzz_core::yielding_sync::scope(
            commonware_consensus_fuzz_core::yielding_sync::SYNC_SUSPEND_TURNS,
        )
    });
    let hb_log = happens_before.then(happens_before::capture::EventLog::new);

    executor.start_recorded(move |mut context| async move {
        let started = context.current();
        let StandardNetwork {
            oracle,
            participants,
            schemes,
            mut registrations,
            baseline,
            relay,
            cut,
            healed,
            channel_cut,
        } = standard_network::<P>(&mut context, &mut input, hook.is_some()).await;
        let mut reporters = Vec::new();
        let config = input.configuration;
        let term_length = P::effective_term_length(input.term_length);
        // The cluster-wide checks allow the largest lookahead any honest engine
        // runs with, and ask each leader's own handoff decision.
        let max_lookahead = input.max_honest_optimistic_views(term_length);
        let _per_node_handoff = arm_per_node_handoff(&input, &participants, term_length);
        let mut runner = hook.map(|hook| {
            trusted::start_standard(
                hook,
                &context,
                &input,
                &participants,
                &schemes,
                &oracle,
                &relay,
            )
        });
        let quiet = checked_as_quiet(&input, runner.is_some(), term_length);
        if slow_pair(&input, runner.is_some()) {
            for slow in participants.iter().rev().take(SLOW_CERTIFIERS) {
                relay.set_latency(
                    slow,
                    Some(continuation::Latencies {
                        propose: BASE_APP_LATENCY,
                        verify: BASE_APP_LATENCY,
                        certify: SLOW_CERTIFY_LATENCY,
                    }),
                );
            }
        }

        // A gray-failure plan degrades its victim from here, before the engines
        // start, unless it waits for progress (see [`gray`]). That of a fault
        // profile starts with the fault phase instead ([`start_fault_phase`]).
        let profile_gray = fault_profile::armed().is_some_and(|armed| armed.gray.is_some());
        let mut gray = if runner.is_none() && !profile_gray {
            gray_failure::GrayController::arm(&context, &oracle, &participants, &default_link())
                .await
        } else {
            None
        };

        // Spawn Byzantine nodes (Disrupters only)
        for i in 0..config.faults as usize {
            let validator = participants[i].clone();
            let channels = registrations.remove(&validator).unwrap();
            if let Some(runner) = runner.as_mut() {
                // The prefix acts as B; its Disrupter starts at the release.
                runner.adopt(channels);
                continue;
            }
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            spawn_disrupter_with_relay::<P>(
                ctx,
                schemes[i].clone(),
                &input,
                channels,
                Some(relay.clone()),
            );
        }

        // Spawn honest validators
        let peers: Arc<[PublicKeyOf<P>]> = participants.clone().into();
        let ambiguous: Arc<[u32]> = Vec::new().into();
        let mut storage = storage_armed.then(|| {
            let build_input = input.clone();
            let (oracle, participants, relay, channel_cut) =
                (&oracle, &participants, &relay, &channel_cut);
            let (hb_log, warn_dispatch, peers, ambiguous) =
                (&hb_log, &warn_dispatch, &peers, &ambiguous);
            let builder: standard_storage::Builder<'_, P, StandardRecorder<P>> =
                Box::new(move |context, rebuild| {
                    let i = rebuild.idx;
                    let (pending, recovered, resolver) =
                        channel_cut::wrap(channel_cut, &participants[i], rebuild.channels);
                    let Some(log) = hb_log else {
                        return build_storage_victim(
                            context,
                            &build_input,
                            oracle,
                            participants,
                            relay,
                            i,
                            rebuild.reporter,
                            rebuild.scheme,
                            pending,
                            recovered,
                            resolver,
                        );
                    };
                    // As for every honest engine: sniffing over the channel
                    // cut, under the node's subscriber.
                    let cfg = rebuild.scheme.certificate_codec_config();
                    let sink = || sniff_sink(hb_log, i as u32, peers, ambiguous);
                    let pending = (
                        pending.0,
                        SniffingReceiver::<P, _>::new(
                            pending.1,
                            SniffChannel::Vote,
                            cfg.clone(),
                            sink(),
                        ),
                    );
                    let recovered = (
                        recovered.0,
                        SniffingReceiver::<P, _>::new(
                            recovered.1,
                            SniffChannel::Certificate,
                            cfg.clone(),
                            sink(),
                        ),
                    );
                    let resolver = (
                        resolver.0,
                        SniffingReceiver::<P, _>::new(
                            resolver.1,
                            SniffChannel::Resolver,
                            cfg,
                            sink(),
                        ),
                    );
                    let mut subscriber =
                        happens_before::capture::NodeSubscriber::new(i as u32, log.clone());
                    if let Some(inner) = warn_dispatch {
                        subscriber = subscriber.with_inner(inner.clone());
                    }
                    let dispatch = Dispatch::new(subscriber);
                    dispatcher::with_default(&dispatch, || {
                        build_storage_victim(
                            context,
                            &build_input,
                            oracle,
                            participants,
                            relay,
                            i,
                            rebuild.reporter,
                            rebuild.scheme,
                            pending,
                            recovered,
                            resolver,
                        )
                    })
                });
            standard_storage::StorageFaults::arm(
                &input,
                participants,
                oracle,
                builder,
                StandardRecorder::<P>::recording,
            )
        });
        for i in (config.faults as usize)..(config.n as usize) {
            let validator = participants[i].clone();
            if let Some(storage) = storage.as_mut().filter(|storage| storage.is_victim(i)) {
                let channels = registrations.remove(&validator).unwrap();
                let reporter = storage.spawn(&context, i, channels, schemes[i].clone());
                reporters.push((validator, reporter));
                continue;
            }
            // The channel cut sits under the sniffing, so a dropped message is
            // never recorded as an arrival.
            let (pending, recovered, resolver) = channel_cut::wrap(
                &channel_cut,
                &validator,
                registrations.remove(&validator).unwrap(),
            );
            // A planted fault: this node accepts a second proposal in a view and
            // sends the extra votes through its own vote sender.
            #[cfg(test)]
            if trace_oracle::plant::fault(i) == Some(trace_oracle::plant::Fault::AcceptSecond) {
                let mut sender = pending.0.clone();
                trace_oracle::plant::send_with(move |vote| {
                    let _ = commonware_p2p::Sender::send(
                        &mut sender,
                        commonware_p2p::Recipients::All,
                        vote,
                        true,
                    );
                });
            }
            // A planted fault: the second honest participant sends the first one a
            // vote that does not decode, so the first one's engine blocks it.
            #[cfg(test)]
            if i == config.faults as usize + 1 && tests::MALFORMED_HONEST_VOTE.take() {
                let mut sender = pending.0.clone();
                let _ = commonware_p2p::Sender::send(
                    &mut sender,
                    commonware_p2p::Recipients::One(participants[i - 1].clone()),
                    bytes::Bytes::from_static(&[0xff; 3]),
                    false,
                );
            }
            // p2p-boundary sniffing: capture wire arrivals of votes,
            // certificates, and resolver backfill responses (distinct from the
            // node processing them, which the tracing source records).
            // Pass-through when not capturing.
            let pending = {
                let (vote_sender, vote_receiver) = pending;
                let sink = sniff_sink(&hb_log, i as u32, &peers, &ambiguous);
                let cfg = schemes[i].certificate_codec_config();
                (
                    vote_sender,
                    SniffingReceiver::<P, _>::new(vote_receiver, SniffChannel::Vote, cfg, sink),
                )
            };
            let recovered = {
                let (cert_sender, cert_receiver) = recovered;
                let sink = sniff_sink(&hb_log, i as u32, &peers, &ambiguous);
                let cfg = schemes[i].certificate_codec_config();
                (
                    cert_sender,
                    SniffingReceiver::<P, _>::new(
                        cert_receiver,
                        SniffChannel::Certificate,
                        cfg,
                        sink,
                    ),
                )
            };
            let resolver = {
                let (backfill_sender, backfill_receiver) = resolver;
                let sink = sniff_sink(&hb_log, i as u32, &peers, &ambiguous);
                let cfg = schemes[i].certificate_codec_config();
                (
                    backfill_sender,
                    SniffingReceiver::<P, _>::new(
                        backfill_receiver,
                        SniffChannel::Resolver,
                        cfg,
                        sink,
                    ),
                )
            };
            let node = input.node_config(i, term_length);
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            let tap = runner.as_ref().and_then(|runner| runner.tap(i));
            let spawn = || {
                // A planted fault: this engine's application answers every
                // verification or every certification with false.
                #[cfg(test)]
                if trace_oracle::plant::fault(i).is_some() {
                    return continuation::spawn_validator_with_settings::<
                        P,
                        _,
                        trace_oracle::plant::Faulty<
                            ActivityRecorder<
                                deterministic::Context,
                                P::Scheme,
                                P::Elector,
                                Sha256Digest,
                            >,
                        >,
                        _,
                        _,
                        _,
                        _,
                        _,
                        _,
                    >(
                        tap,
                        ctx,
                        &oracle,
                        &participants,
                        schemes[i].clone(),
                        validator.clone(),
                        P::elector(term_length, node.optimistic_views),
                        relay.clone(),
                        node.knobs.leader_timeout(),
                        node.knobs.certification_timeout(),
                        input.mailbox_size,
                        node.forwarding,
                        pending,
                        recovered,
                        resolver,
                        input.certify,
                        node.handoff,
                        input.reporting,
                        EngineSettings::from_knobs(&node.knobs),
                    )
                    .inner;
                }
                continuation::spawn_validator_with_settings::<
                    P,
                    _,
                    ActivityRecorder<deterministic::Context, P::Scheme, P::Elector, Sha256Digest>,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                >(
                    tap,
                    ctx,
                    &oracle,
                    &participants,
                    schemes[i].clone(),
                    validator.clone(),
                    P::elector(term_length, node.optimistic_views),
                    relay.clone(),
                    node.knobs.leader_timeout(),
                    node.knobs.certification_timeout(),
                    input.mailbox_size,
                    node.forwarding,
                    pending,
                    recovered,
                    resolver,
                    input.certify,
                    node.handoff,
                    input.reporting,
                    EngineSettings::from_knobs(&node.knobs),
                )
            };
            // Dispatch propagation: every task the engine spawns inherits this
            // per-node subscriber, so its tracing events are attributed to node
            // `i`. The subscriber shadows the whole-run trace collector for
            // those tasks, so tee it back in when one is installed.
            let reporter = match &hb_log {
                Some(log) => {
                    let mut subscriber =
                        happens_before::capture::NodeSubscriber::new(i as u32, log.clone());
                    if let Some(inner) = &warn_dispatch {
                        subscriber = subscriber.with_inner(inner.clone());
                    }
                    let dispatch = Dispatch::new(subscriber);
                    dispatcher::with_default(&dispatch, spawn)
                }
                None => spawn(),
            };
            reporters.push((validator, reporter));
        }

        let mode = if runner.is_none() && should_bound_standard_liveness_for::<P>(&input) {
            HealMode::Progress
        } else {
            HealMode::SafetyOnly
        };
        // The sync point of a run whose honest applications always certify. A
        // quiet run has none: its own check judges every term. Clogs, slow links
        // and gray failures leave backlogs past their heal ([`backlog_free`]), so
        // those runs have none either. Simplex promises honest terms only with
        // every participant honest (see `invariants::check_honest_terms_finalize`)
        // and one lookahead for every engine (see
        // `FuzzInput::honest_lookaheads_agree`).
        let honest_terms = (!quiet
            && config.faults == 0
            && matches!(input.certify, CertifyChoice::Always)
            && input.honest_lookaheads_agree(term_length))
        .then(|| {
            let scale = input.window_scale();
            let byzantine: HashSet<usize> = (0..config.faults as usize).collect();
            let (context, participants) = (&context, &participants);
            async move |reporters: &mut [(PublicKeyOf<P>, StandardRecorder<P>)]| {
                wait_honest_terms(
                    context,
                    participants,
                    reporters,
                    |r| r.recording().inner().clone(),
                    &byzantine,
                    term_length,
                    scale,
                )
                .await
            }
        });
        let finish = async |StandardEnd {
                                reporters,
                                down,
                                runner,
                                input,
                                honest_terms_after,
                            }: StandardEnd<P, StandardRecorder<P>>| {
            if let Some(runner) = &runner {
                runner.check("end");
            }
            #[cfg(test)]
            tests::close_vote_channel(&context, &oracle, &participants).await;

            let audit = if config.is_valid() {
                // Feedback stays behind the validity gate (like protocol-state
                // coverage): invalid configurations never reach the invariant
                // checks, so their interleavings must not be retained as novel.
                let hb_summary = hb_log.as_ref().map(|log| log.summary());
                if let Some(summary) = &hb_summary {
                    let mut tokens = summary.tokens();
                    if let Some(bucket) = summary.dispersion_bucket() {
                        tokens.insert(format!("hb:dispersion={bucket}"));
                    }
                    tokens.extend(summary.lsh_tokens());
                    state_cov::observe_tokens(tokens);
                }
                let recordings: Vec<_> = reporters
                    .iter()
                    .map(|(_, r)| r.recording().clone())
                    .collect();
                let mut returned = invariants::returned_engines(&recordings);
                if let Some(runner) = &runner {
                    returned.extend(runner.returned_engines());
                }
                invariants::check_engines_running(&returned);
                let reporter_only = summaries(&recordings);
                invariants::check_no_invalid_certificates(&recordings);
                if quiet {
                    reach::record(reach::labels::oracle::QUIET_CHECKED);
                    // A term start lost to a handoff vote on the nullified startup view is the
                    // documented cost of that vote, so it is not judged at a reporter that holds
                    // the startup nullification.
                    let startup = startup_view(term_length);
                    let lost = invariants::handoff_vote_on_startup_view(
                        &recordings,
                        Epoch::new(EPOCH),
                        term_length,
                        input.handoff,
                        startup,
                    );
                    invariants::check_no_nullification_in_quiet_run(
                        &invariants::without_handoff_loss(
                            invariants::nullified_views(&reporter_only),
                            startup,
                            lost,
                        ),
                        startup,
                    );
                }
                invariants::check_no_invalid_reports_if_no_faults(config.faults, &reporter_only);
                let elector = || P::elector(term_length, max_lookahead);
                invariants::check_recorded_vote_invariants(
                    config.faults as usize,
                    elector(),
                    Epoch::new(EPOCH),
                    term_length,
                    max_lookahead,
                    input.handoff,
                    &recordings,
                );
                // Read before the safety checks consume the reporters, judged after them.
                let terms = honest_terms_after.map(|after| {
                    let startup = startup_view(term_length);
                    let lost = invariants::handoff_vote_on_startup_view(
                        &recordings,
                        Epoch::new(EPOCH),
                        term_length,
                        input.handoff,
                        startup,
                    );
                    (
                        after,
                        invariants::term_leaders(
                            &reporter_only,
                            elector(),
                            Epoch::new(EPOCH),
                            term_length,
                        ),
                        [Some(startup), lost].into_iter().flatten().collect(),
                        invariants::lowest_finalized_view(&reporter_only),
                        invariants::nullified_views(&reporter_only),
                    )
                });
                let reporter_states = (state_coverage || collect_audit)
                    .then(|| state_cov::encode_reporter_states(&reporter_only, config.n as usize));
                if state_coverage {
                    let metrics = context.encode();
                    state_cov::observe_with_metrics(
                        reporter_states
                            .as_ref()
                            .expect("state coverage needs reporter states"),
                        &metrics,
                    );
                }
                let audit = collect_audit.then(|| RunAudit {
                    auditor_state: context.auditor().state(),
                    reporter_states: reporter_states.unwrap_or_default(),
                    happens_before: hb_summary,
                });
                #[cfg(test)]
                tests::plant_unentered_vote::<P>(&schemes, &recordings);
                invariants::check_history(term_length, input.handoff, &recordings);
                let states = invariants::extract(reporter_only, config.n as usize);
                reach::record(reach::labels::oracle::SAFETY_MEASURED);
                invariants::check::<P>(config, term_length, max_lookahead, states);
                if let Some((after, leaders, exempt, finalized, nullified)) = terms {
                    invariants::check_honest_terms_finalize(
                        term_length,
                        after,
                        &leaders,
                        &(0..config.faults as usize).collect(),
                        |start, leader| {
                            block_relay::may_vote_early(
                                input.handoff,
                                participants[leader].as_ref(),
                                start,
                            )
                        },
                        &exempt,
                        finalized,
                        &nullified,
                    );
                }
                audit
            } else {
                None
            };
            let byzantine = (0..config.faults as usize).collect();
            if config.is_valid() {
                check_honest_blocks(&oracle, &participants, &byzantine).await;
            } else {
                // The Byzantine participants can form a quorum on their own, so
                // only the local rules of the honest engines hold.
                let honest: Vec<_> = reporters
                    .iter()
                    .map(|(_, r)| r.recording().clone())
                    .collect();
                let mut returned = invariants::returned_engines(&honest);
                if let Some(runner) = &runner {
                    returned.extend(runner.returned_engines());
                }
                invariants::check_engines_running(&returned);
                check_invalid_committee::<P>(&byzantine, &honest);
            }
            check_state_bounds::<P, _>(
                &context,
                config,
                term_length,
                node_state_settings(&input, term_length),
                &measured_engines(
                    runner.as_ref(),
                    config.faults as usize,
                    &reporters,
                    &down,
                    ActivityRecorder::recording,
                ),
            );
            audit
        };
        let driver = StandardDriver {
            mode,
            started,
            schedule: schedule.as_ref(),
            runner,
            input,
            oracle: &oracle,
            participants: &participants,
            schemes: &schemes,
            relay: &relay,
            baseline: &baseline,
            cut: cut.as_ref(),
            healed: &healed,
            channel_cut: &channel_cut,
            reporters,
            gray: gray.as_mut(),
            skip: None,
            storage,
            down: Vec::new(),
            #[cfg(test)]
            outage: true,
            honest_terms,
            finish,
            healing: None,
            heal: None,
            target: 0,
            finalizers: Vec::new(),
            gaps: None,
            drained: None,
            honest_terms_after: None,
        };
        progress::run_three_phase(&context, &oracle, &participants, driver).await
    })
}

/// The omission model of [`fuzz_audit_notarize_omission`]: the victim drops every
/// notarize vote and finalization certificate it receives, counted here.
#[derive(Clone)]
struct NotarizeOmission {
    victim: usize,
    omitted_notarizes: Arc<AtomicUsize>,
    omitted_finalizations: Arc<AtomicUsize>,
}

impl NotarizeOmission {
    fn new(victim: usize) -> Self {
        Self {
            victim,
            omitted_notarizes: Arc::new(AtomicUsize::new(0)),
            omitted_finalizations: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// `omission-incomplete` when the victim omitted no notarize vote or no
    /// finalization certificate, so the model never acted.
    fn incomplete(&self) -> Option<&'static str> {
        (self.omitted_notarizes.load(Ordering::Relaxed) == 0
            || self.omitted_finalizations.load(Ordering::Relaxed) == 0)
            .then_some("omission-incomplete")
    }
}

/// Forces the fields [`fuzz_audit_notarize_omission`] runs with: four correct
/// nodes on a connected network, single-view terms, at least four containers,
/// certification and reporting as the omission model expects, and no fault
/// profile, which the omission target does not take.
fn force_notarize_omission(input: &mut FuzzInput) {
    input.configuration = N4F0C4;
    input.partition = Partition::Connected;
    input.degraded_network = false;
    input.block_filter = BlockFilterChoice::None;
    input.required_containers = input.required_containers.max(4);
    input.term_length = TermLength::ONE;
    input.certify = CertifyChoice::Always;
    input.reporting = ReporterWiring::Solo;
    input.fault_profile = fault_profile::FaultProfilePlan::OFF;
}

/// The node that omits: the first raw byte modulo the node count, node 0 without one.
fn notarize_omission_victim(input: &FuzzInput) -> usize {
    usize::from(input.raw_bytes.first().copied().unwrap_or_default())
        % usize::try_from(input.configuration.n).expect("node count exceeds usize")
}

/// How an audited Standard run ended.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the auditor state and time are for tests")
)]
struct AuditRun {
    /// Whether the configuration was valid, so the oracles ran.
    valid: bool,
    /// Whether an audited voter consumed a false certification result.
    rejected: bool,
    /// Whether the voter trace captured a notarize and a finalize broadcast.
    #[cfg(test)]
    traced_votes: (bool, bool),
    /// Whether a restarted voter wrote an action to its audit history.
    #[cfg(test)]
    traced_after_restart: bool,
    /// The runtime's auditor state at the end.
    auditor: String,
    /// The simulated time at the end.
    end: Duration,
}

/// One audited Standard run, checked by the tracing oracle when it is clean
/// and all honest (see [`trace_oracle::is_clean_all_honest`]).
fn run_audited_standard_once<P: simplex::Simplex>(input: FuzzInput) -> (bool, bool) {
    let oracle =
        trace_oracle::is_clean_all_honest(&input.configuration, input.certify, false, false);
    let run = trace_oracle::run_checked(oracle, |_| {
        run_audited_standard_once_with::<P>(input, None, None)
    });
    (run.valid, run.rejected)
}

/// Run the Standard harness with append-only Simplex activity and automaton
/// recording enabled.
///
/// This path exists only for the dedicated Standard audit fuzz targets. The
/// shared [`run_standard_once`] path continues to use the consensus mock
/// reporter and application automaton directly.
///
/// The run takes the fault profile of `input` ([`admit_profile`] on
/// [`ProfileRunner::N7Audit`], whose table is the Standard runner's).
fn run_audited_standard_once_with<P: simplex::Simplex>(
    mut input: FuzzInput,
    notarize_omission: Option<NotarizeOmission>,
    hook: Option<continuation::Hook<P>>,
) -> AuditRun {
    let (admitted, budget) = admit_profile(&mut input, hook.is_some(), ProfileRunner::N7Audit);
    fault_profile::run(admitted, budget, move || {
        run_audited_standard_once_armed::<P>(input, notarize_omission, hook)
    })
}

fn run_audited_standard_once_armed<P: simplex::Simplex>(
    mut input: FuzzInput,
    notarize_omission: Option<NotarizeOmission>,
    hook: Option<continuation::Hook<P>>,
) -> AuditRun {
    // The omission model's victim restarts without it, so its runs execute
    // no storage plan.
    let storage_armed =
        standard_storage::admit(&mut input, hook.is_some() || notarize_omission.is_some());
    let schedule = standard_fault_schedule(&input, hook.is_some(), storage_armed);
    let _per_request = arm_per_request(&input);
    // The engines take a stall timeout drawn per input, and a size plan when
    // the input enables the fuzzed sizes.
    let _stall = hook.is_none().then(|| {
        simplex::arm_stall_timeout(
            input.runtime_tape(),
            input.max_honest_certification_timeout(),
        )
    });
    let _sizes = (hook.is_none() && input.sizes_enable).then(|| sizes::arm(input.runtime_tape()));
    record_run_modes(&input, P::effective_term_length(input.term_length));
    // And what its Disrupter adds to its strategy.
    let _disrupter = hook.is_none().then(|| {
        disrupter::arm(
            input.runtime_tape(),
            P::effective_term_length(input.term_length),
        )
    });
    let executor = deterministic::Runner::new(standard_runtime_config(
        &input,
        schedule.as_ref(),
        storage_armed,
    ));
    // Syncs suspend for a few turns, so a victim's restart judges what its
    // journal holds against what its reporter saw.
    let _suspend = storage_armed.then(|| {
        commonware_consensus_fuzz_core::yielding_sync::scope(
            commonware_consensus_fuzz_core::yielding_sync::SYNC_SUSPEND_TURNS,
        )
    });

    executor.start_recorded(move |mut context| async move {
        let started = context.current();
        let StandardNetwork {
            oracle,
            participants,
            schemes,
            mut registrations,
            baseline,
            relay,
            cut,
            healed,
            channel_cut,
        } = standard_network::<P>(&mut context, &mut input, hook.is_some()).await;
        let mut reporters = Vec::new();
        let config = input.configuration;
        let term_length = P::effective_term_length(input.term_length);
        // The cluster-wide checks allow the largest lookahead any honest engine
        // runs with, and ask each leader's own handoff decision.
        let max_lookahead = input.max_honest_optimistic_views(term_length);
        let _per_node_handoff = arm_per_node_handoff(&input, &participants, term_length);
        let mut runner = hook.map(|hook| {
            trusted::start_standard(
                hook,
                &context,
                &input,
                &participants,
                &schemes,
                &oracle,
                &relay,
            )
        });

        // The faulty participants that run Byzantine code. One that runs its
        // normal engine below is checked as correct.
        let mut byzantine = HashSet::new();
        // Raw reporters of faulty slots that run a normal engine. They observe
        // for the per-signer vote invariants only.
        let mut observers = Vec::new();
        for i in 0..config.faults as usize {
            let validator = participants[i].clone();
            let channels = registrations.remove(&validator).unwrap();
            if let Some(runner) = runner.as_mut() {
                // The prefix acts as B; its Disrupter starts at the release.
                runner.adopt(channels);
                byzantine.insert(i);
                continue;
            }
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            if matches!(input.certify, CertifyChoice::RejectView { .. }) {
                // A Byzantine participant may behave correctly. For the audit
                // rejection campaign, run its normal engine so the designated
                // Byzantine-led view reliably has a well-formed proposal. Its
                // application always certifies its own proposal, while all
                // correct applications consistently reject it. Its raw reporter
                // is excluded from the correct application audit below, but it
                // is checked as a correct signer, so its reporter joins the
                // per-signer vote invariants: it alone may hold the vote that
                // proves its own entry (e.g. the predecessor notarize of a
                // pipelined handoff that no audited peer received).
                let (pending, recovered, resolver) = channels;
                let node = input.node_config(i, term_length);
                observers.push(spawn_filtered_validator_with_settings_in::<
                    P,
                    _,
                    MockReporter<deterministic::Context, P::Scheme, _, Sha256Digest>,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                >(
                    validator.to_string(),
                    ctx,
                    &oracle,
                    &participants,
                    schemes[i].clone(),
                    validator,
                    P::elector(term_length, node.optimistic_views),
                    relay.clone(),
                    node.knobs.leader_timeout(),
                    node.knobs.certification_timeout(),
                    input.mailbox_size,
                    node.forwarding,
                    pending,
                    recovered,
                    resolver,
                    CertifyChoice::Always,
                    node.handoff,
                    ReporterWiring::Solo,
                    EngineSettings::from_knobs(&node.knobs),
                ));
            } else {
                spawn_disrupter_with_relay::<P>(
                    ctx,
                    schemes[i].clone(),
                    &input,
                    channels,
                    Some(relay.clone()),
                );
                byzantine.insert(i);
            }
        }

        let mut storage = storage_armed.then(|| {
            let build_input = input.clone();
            let (oracle, participants, relay, channel_cut) =
                (&oracle, &participants, &relay, &channel_cut);
            let builder: standard_storage::Builder<'_, P, AuditedRecorder<P>> =
                Box::new(move |context, rebuild| {
                    let i = rebuild.idx;
                    let (pending, recovered, resolver) =
                        channel_cut::wrap(channel_cut, &participants[i], rebuild.channels);
                    // As for every honest engine: the node's audit subscriber,
                    // whose voter traces reach the audit log the victim keeps.
                    let audit_slot = Arc::new(OnceLock::new());
                    if let Some(reporter) = &rebuild.reporter {
                        assert!(audit_slot.set(reporter.audit()).is_ok());
                    }
                    let capture = audit_capture::<P>(audit_slot.clone());
                    let inner = dispatcher::get_default(Dispatch::clone);
                    let subscriber =
                        happens_before::capture::NodeSubscriber::for_audit(i as u32, capture)
                            .with_inner(inner);
                    let dispatch = Dispatch::new(subscriber);
                    let mv = dispatcher::with_default(&dispatch, || {
                        build_storage_victim(
                            context,
                            &build_input,
                            oracle,
                            participants,
                            relay,
                            i,
                            rebuild.reporter,
                            rebuild.scheme,
                            pending,
                            recovered,
                            resolver,
                        )
                    });
                    let _ = audit_slot.set(mv.reporter().audit());
                    mv
                });
            standard_storage::StorageFaults::arm(&input, participants, oracle, builder, |r| r)
        });
        for i in (config.faults as usize)..(config.n as usize) {
            let validator = participants[i].clone();
            if let Some(storage) = storage.as_mut().filter(|storage| storage.is_victim(i)) {
                let channels = registrations.remove(&validator).unwrap();
                let reporter = storage.spawn(&context, i, channels, schemes[i].clone());
                reporters.push((validator, reporter));
                continue;
            }
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            let (pending, recovered, resolver) = channel_cut::wrap(
                &channel_cut,
                &validator,
                registrations.remove(&validator).unwrap(),
            );
            let node = input.node_config(i, term_length);
            let tap = runner.as_ref().and_then(|runner| runner.tap(i));
            let spawn = || {
                if let Some(omission) = &notarize_omission
                    && omission.victim == i
                {
                    let (sender, receiver) = pending;
                    let receiver = NotarizeOmissionReceiver::<P::Scheme, Sha256Digest, _>::new(
                        receiver,
                        omission.omitted_notarizes.clone(),
                    );
                    let (certificate_sender, certificate_receiver) = recovered;
                    let certificate_receiver =
                        FinalizationOmissionReceiver::<P::Scheme, Sha256Digest, _>::new(
                            certificate_receiver,
                            schemes[i].clone(),
                            FinalizationOmissionChannel::Certificate,
                            omission.omitted_finalizations.clone(),
                        );
                    let (resolver_sender, resolver_receiver) = resolver;
                    let resolver_receiver =
                        FinalizationOmissionReceiver::<P::Scheme, Sha256Digest, _>::new(
                            resolver_receiver,
                            schemes[i].clone(),
                            FinalizationOmissionChannel::Resolver,
                            omission.omitted_finalizations.clone(),
                        );
                    spawn_filtered_audited_validator::<P, _, _, _, _, _, _, _>(
                        tap,
                        ctx,
                        &oracle,
                        &participants,
                        schemes[i].clone(),
                        validator.clone(),
                        P::elector(term_length, node.optimistic_views),
                        relay.clone(),
                        node.knobs.leader_timeout(),
                        node.knobs.certification_timeout(),
                        input.mailbox_size,
                        node.forwarding,
                        (sender, receiver),
                        (certificate_sender, certificate_receiver),
                        (resolver_sender, resolver_receiver),
                        input.certify,
                        node.handoff,
                        input.reporting,
                        EngineSettings::from_knobs(&node.knobs),
                    )
                } else {
                    spawn_filtered_audited_validator::<P, _, _, _, _, _, _, _>(
                        tap,
                        ctx,
                        &oracle,
                        &participants,
                        schemes[i].clone(),
                        validator.clone(),
                        P::elector(term_length, node.optimistic_views),
                        relay.clone(),
                        node.knobs.leader_timeout(),
                        node.knobs.certification_timeout(),
                        input.mailbox_size,
                        node.forwarding,
                        pending,
                        recovered,
                        resolver,
                        input.certify,
                        node.handoff,
                        input.reporting,
                        EngineSettings::from_knobs(&node.knobs),
                    )
                }
            };
            let audit_slot =
                Arc::new(OnceLock::<simplex_audit::AuditLog<P::Scheme, Sha256Digest>>::new());
            let capture = audit_capture::<P>(audit_slot.clone());
            let inner = dispatcher::get_default(Dispatch::clone);
            let subscriber = happens_before::capture::NodeSubscriber::for_audit(i as u32, capture)
                .with_inner(inner);
            let dispatch = Dispatch::new(subscriber);
            let reporter = dispatcher::with_default(&dispatch, spawn);
            assert!(audit_slot.set(reporter.audit()).is_ok());
            reporters.push((validator, reporter));
        }

        let mode = if runner.is_none() && should_bound_standard_liveness_for::<P>(&input) {
            HealMode::Progress
        } else {
            HealMode::SafetyOnly
        };
        // The sync point of a run whose honest applications always certify and
        // whose honest nodes receive every message, with no backlog past the
        // heal ([`backlog_free`]).
        let honest_terms = (notarize_omission.is_none()
            && config.faults == 0
            && matches!(input.certify, CertifyChoice::Always)
            && input.honest_lookaheads_agree(term_length))
        .then(|| {
            let scale = input.window_scale();
            let byzantine: HashSet<usize> = (0..config.faults as usize).collect();
            let (context, participants) = (&context, &participants);
            async move |reporters: &mut [(PublicKeyOf<P>, AuditedRecorder<P>)]| {
                wait_honest_terms(
                    context,
                    participants,
                    reporters,
                    |r| r.inner().clone(),
                    &byzantine,
                    term_length,
                    scale,
                )
                .await
            }
        });
        let finish = async |StandardEnd {
                                reporters,
                                down,
                                runner,
                                input,
                                honest_terms_after,
                            }: StandardEnd<P, AuditedRecorder<P>>| {
            if let Some(runner) = &runner {
                // The omission model is the base's fault: a run without it is not the base's. A
                // crashed victim restarts without it.
                let base = notarize_omission.as_ref().and_then(|omission| {
                    omission.incomplete().or_else(|| {
                        runner
                            .was_crashed(omission.victim)
                            .then_some("omission-incomplete")
                    })
                });
                runner.check_with("end", base);
            }

            let measured = measured_engines(
                runner.as_ref(),
                config.faults as usize,
                &reporters,
                &down,
                |r| r,
            );
            if !config.is_valid() {
                // The Byzantine participants can form a quorum on their own, so
                // only the local rules of the honest engines hold.
                let honest: Vec<_> = reporters.iter().map(|(_, r)| r.clone()).collect();
                let mut returned = invariants::returned_engines(&honest);
                if let Some(runner) = &runner {
                    returned.extend(runner.returned_engines());
                }
                invariants::check_engines_running(&returned);
                #[cfg(test)]
                tests::plant_honest_local::<P>(&schemes, &honest);
                check_invalid_committee::<P>(&byzantine, &honest);
                let run = AuditRun {
                    valid: false,
                    rejected: false,
                    #[cfg(test)]
                    traced_votes: (false, false),
                    #[cfg(test)]
                    traced_after_restart: false,
                    auditor: context.auditor().state(),
                    end: context.current().epoch(),
                };
                check_state_bounds::<P, _>(
                    &context,
                    config,
                    term_length,
                    node_state_settings(&input, term_length),
                    &measured,
                );
                return run;
            }

            let omitted_reporter = notarize_omission.as_ref().and_then(|omission| {
                let victim = &participants[omission.victim];
                reporters
                    .iter()
                    .position(|(validator, _)| validator == victim)
            });
            let reporter_only: Vec<_> = reporters
                .into_iter()
                .map(|(_, reporter)| reporter)
                .collect();
            let summary_reporters = summaries(&reporter_only);
            let rejected_certification_observed = reporter_only.iter().any(|reporter| {
                reporter.audit().events().iter().any(|recorded| {
                    matches!(
                        &recorded.event,
                        simplex_audit::Event::VoterTrace {
                            kind: simplex_audit::VoterTraceKind::CertifyFailed,
                            ..
                        }
                    )
                })
            });
            #[cfg(test)]
            let traced_votes = reporter_only
                .iter()
                .fold((false, false), |mut found, reporter| {
                    for recorded in reporter.audit().events() {
                        if let simplex_audit::Event::VoterTrace { kind, .. } = recorded.event {
                            match kind {
                                simplex_audit::VoterTraceKind::Notarize => found.0 = true,
                                simplex_audit::VoterTraceKind::Finalize => found.1 = true,
                                simplex_audit::VoterTraceKind::CertifyFailed => {}
                            }
                        }
                    }
                    found
                });
            #[cfg(test)]
            let traced_after_restart = reporter_only.iter().any(|reporter| {
                reporter.audit().events().iter().any(|recorded| {
                    recorded.generation >= 1
                        && matches!(recorded.event, simplex_audit::Event::VoterTrace { .. })
                })
            });
            let mut returned = invariants::returned_engines(&reporter_only);
            if let Some(runner) = &runner {
                returned.extend(runner.returned_engines());
            }
            invariants::check_engines_running(&returned);
            invariants::check_no_invalid_certificates(&reporter_only);
            // Without a participant running Byzantine code, as when the faulty slot
            // runs a normal engine under rejected certification (see the spawn
            // above), every report must be valid.
            #[cfg(test)]
            if let Some(observer) = observers.first_mut() {
                let mut forged = context.child("forged");
                tests::forge_observer_accusation::<P, _>(&mut forged, observer);
            }
            if byzantine.is_empty() {
                invariants::check_no_invalid_reports(&summary_reporters);
                invariants::check_no_invalid_reports(&observers);
            }
            // The observer runs the run's own settings, which no honest engine may
            // hold.
            let observed_lookahead = max_lookahead.max(invariants::effective_lookahead(
                term_length,
                input.optimistic_views,
            ));
            invariants::check_recorded_vote_invariants_with_observers(
                &byzantine,
                P::elector(term_length, observed_lookahead),
                Epoch::new(EPOCH),
                term_length,
                observed_lookahead,
                input.handoff,
                &reporter_only,
                &observers,
            );
            reach::record(reach::labels::oracle::SAFETY_MEASURED);
            invariants::check::<P>(config, term_length, max_lookahead, reporter_only.as_slice());
            #[cfg(test)]
            tests::AUDITED_LEADERS.set(invariants::term_leaders(
                &summary_reporters,
                P::elector(term_length, max_lookahead),
                Epoch::new(EPOCH),
                term_length,
            ));
            if let Some(after) = honest_terms_after {
                let startup = startup_view(term_length);
                let lost = invariants::handoff_vote_on_startup_view(
                    &reporter_only,
                    Epoch::new(EPOCH),
                    term_length,
                    input.handoff,
                    startup,
                );
                invariants::check_honest_terms_finalize(
                    term_length,
                    after,
                    &invariants::term_leaders(
                        &summary_reporters,
                        P::elector(term_length, max_lookahead),
                        Epoch::new(EPOCH),
                        term_length,
                    ),
                    &(0..config.faults as usize).collect(),
                    |start, leader| {
                        block_relay::may_vote_early(
                            input.handoff,
                            participants[leader].as_ref(),
                            start,
                        )
                    },
                    &[Some(startup), lost].into_iter().flatten().collect(),
                    invariants::lowest_finalized_view(&summary_reporters),
                    &invariants::nullified_views(&summary_reporters),
                );
            }
            // A recovery the victim leaves pending is a progress property, which a
            // continuation does not check.
            if let Some(index) = omitted_reporter.filter(|_| runner.is_none()) {
                // The finalizer wait excludes the victim, so a recovery whose
                // trigger is already in its log can still be in flight between
                // batcher and voter. Recovery is message-driven: one quiescing
                // sleep drains it, and only a recovery pending across both
                // snapshots is genuinely stuck.
                let earlier = invariants::unresolved_finalize_recoveries(&reporter_only[index]);
                if !earlier.is_empty() {
                    context.sleep(MAX_SLEEP_DURATION).await;
                    invariants::check_finalize_recoveries_drained(&reporter_only[index], &earlier);
                }
            }
            let run = AuditRun {
                valid: true,
                rejected: rejected_certification_observed,
                #[cfg(test)]
                traced_votes,
                #[cfg(test)]
                traced_after_restart,
                auditor: context.auditor().state(),
                end: context.current().epoch(),
            };
            check_honest_blocks(&oracle, &participants, &byzantine).await;
            check_state_bounds::<P, _>(
                &context,
                config,
                term_length,
                node_state_settings(&input, term_length),
                &measured,
            );
            run
        };
        let driver = StandardDriver {
            mode,
            started,
            schedule: schedule.as_ref(),
            runner,
            input,
            oracle: &oracle,
            participants: &participants,
            schemes: &schemes,
            relay: &relay,
            baseline: &baseline,
            cut: cut.as_ref(),
            healed: &healed,
            channel_cut: &channel_cut,
            reporters,
            gray: None,
            skip: notarize_omission
                .as_ref()
                .map(|omission| &participants[omission.victim]),
            storage,
            down: Vec::new(),
            #[cfg(test)]
            outage: false,
            honest_terms,
            finish,
            healing: None,
            heal: None,
            target: 0,
            finalizers: Vec::new(),
            gaps: None,
            drained: None,
            honest_terms_after: None,
        };
        progress::run_three_phase(&context, &oracle, &participants, driver).await
    })
}

/// One Standard run. With `oracle` set, a clean all-honest run (see
/// [`trace_oracle::is_clean_all_honest`]) is also checked by the tracing
/// oracle.
fn run<P: simplex::Simplex>(
    input: FuzzInput,
    state_coverage: bool,
    happens_before: bool,
    oracle: bool,
    hook: Option<continuation::Hook<P>>,
) {
    let oracle = oracle
        && trace_oracle::is_clean_all_honest(
            &input.configuration,
            input.certify,
            false,
            hook.is_some(),
        );
    if state_coverage || happens_before {
        state_cov::reset();
    }
    // Per-node subscribers (happens-before) shadow a whole-run collector for
    // validator tasks, so its dispatch is teed through them to keep it fed.
    if state_coverage {
        let _ = run_with_trace_collection(oracle, |dispatch| {
            let tee = happens_before.then(|| dispatch.clone());
            run_standard_once::<P>(input, true, false, happens_before, tee, hook)
        });
    } else {
        let _ = trace_oracle::run_checked(oracle, |dispatch| {
            let tee = dispatch.filter(|_| happens_before).cloned();
            run_standard_once::<P>(input, false, false, happens_before, tee, hook)
        });
    }
}

/// Role of the secondary half in a twin pair.
#[derive(Clone, Copy)]
enum TwinsRole {
    /// Secondary runs `Disrupter` over `input.strategy` (TwinsMutator mode).
    /// A run that [`should_check_twins_mutator_liveness`] admits counts
    /// finalizations *after* the adversarial prefix, as a campaign does; every
    /// other run checks safety only.
    Mutator,
    /// Secondary runs a full legitimate engine and contributes a reporter
    /// (TwinsCampaign mode). Liveness wait counts finalizations *after* the
    /// adversarial prefix.
    Campaign,
}

/// Whether a TwinsMutator run of `input` under scheme `P` checks post-prefix
/// progress: four nodes with one fault, every honest application certifying,
/// a Disrupter strategy that acts only on the fault views it samples
/// (`SmallScope` or `FutureScope`), and a run the shared table checks
/// ([`should_bound_standard_liveness_for`]). After the prefix both halves
/// address every participant and the three honest validators form a quorum on
/// loss-free links. A Disrupter without a fault bound keeps acting for the
/// whole run and can slow the honest finalizations past the run's window
/// without stopping them. As in the table, the term length, the lookahead and
/// the handoff decide nothing under a cyclic or a dynamic elector: a `Vote`
/// handoff loses at most two consecutive terms to the Byzantine outgoing
/// leader. The honest engines keep the Twins timers or longer ones
/// ([`twins_timers_hold`]).
fn should_check_twins_mutator_liveness<P: simplex::Simplex>(input: &FuzzInput) -> bool {
    input.configuration == N4F1C3
        && matches!(
            input.strategy,
            StrategyChoice::SmallScope { .. } | StrategyChoice::FutureScope { .. }
        )
        && !matches!(input.certify, CertifyChoice::RejectView { .. })
        && should_bound_standard_liveness_for::<P>(input)
        && twins_timers_hold::<P>(input)
}

/// Whether no honest engine of a Twins run of `input` under scheme `P` runs a
/// leader, certification or fetch timeout below the primary's
/// ([`twin_config::HalfSettings::primary`]): the liveness-safe knob values are
/// safe on 10 ms links, while a hop on [`TWINS_LINK`] takes up to a second,
/// so a shorter timer can time out most views.
fn twins_timers_hold<P: simplex::Simplex>(input: &FuzzInput) -> bool {
    let term_length = P::effective_term_length(input.term_length);
    let primary = twin_config::HalfSettings::primary(input, term_length);
    let honest = input.configuration.faults as usize..input.configuration.n as usize;
    honest.into_iter().all(|slot| {
        let settings = twin_config::HalfSettings::of_node(input, slot, term_length);
        settings.leader_timeout >= primary.leader_timeout
            && settings.certification_timeout >= primary.certification_timeout
            && settings.fetch_timeout >= primary.fetch_timeout
    })
}

fn run_with_twins_mutator<P: simplex::Simplex>(
    input: FuzzInput,
    state_coverage: bool,
    happens_before: bool,
) {
    let _ = run_twins::<P>(
        input,
        TwinsRole::Mutator,
        state_coverage,
        happens_before,
        false,
        None,
        None,
    );
}

fn run_with_twins_campaign<P: simplex::Simplex>(
    input: FuzzInput,
    state_coverage: bool,
    happens_before: bool,
) {
    reject_override("TwinsCampaign");
    let _ = run_twins::<P>(
        input,
        TwinsRole::Campaign,
        state_coverage,
        happens_before,
        false,
        None,
        None,
    );
}

/// The link the mock Twins backend sets between every pair of participants.
const TWINS_LINK: Link = Link {
    latency: Duration::from_millis(500),
    jitter: Duration::from_millis(500),
    success_rate: probability!(1.0),
};

struct MockTwinsBackend<P: simplex::Simplex> {
    input: FuzzInput,
    role: TwinsRole,
    state_coverage: bool,
    record_audit: bool,
    hb_log: Option<happens_before::capture::EventLog>,
    warn_dispatch: Option<Dispatch>,
    /// The honest engines of a Twins run that run at the end of the run, kept
    /// by `check_invariants` for [`Self::check_state_bounds`]. An engine a
    /// trusted continuation restarted is measured over its current incarnation.
    measured: Vec<MeasuredEngine<P, TwinsElector<P>>>,
    /// Settings of the secondary half and the Twins case; `None` keeps the
    /// primary's settings and draws the case from the scenario RNG.
    plan: Option<twin_config::ConfigPlan>,
    /// Whether the secondary half also gets the plan's term step.
    terms: bool,
    /// The storage-copy composition of the copied identity; `None` runs the
    /// ordinary campaign.
    copy: Option<storage_copy::Setup<P>>,
    /// The participants that are not honest, as the end checks of a valid
    /// configuration judged them; `None` until then.
    judged_byzantine: Option<HashSet<usize>>,
    /// The slot of each participant in the run's engine and network plans
    /// ([`FuzzInput::node_config`] and the honest targets of the congestion
    /// and the channel cut): the compromised participants first, then the
    /// honest ones, each in index order, once the case is chosen
    /// ([`TwinsBackend::configure_topology`]).
    slots: Vec<usize>,
    _marker: std::marker::PhantomData<fn() -> P>,
}

struct MockTwinsState<P: simplex::Simplex> {
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    reporters: Vec<TwinsReporter<P>>,
    twin_observers: Vec<TwinsReporter<P>>,
    honest_start: usize,
    /// A trusted continuation's taps, by participant; empty without one.
    taps: Vec<Option<Arc<continuation::ReplicaTap<P>>>>,
    /// The twin engines' tasks, by role, kept only under a continuation.
    actors: commonware_utils::sync::Mutex<Vec<(continuation::Role, Handle<()>)>>,
    /// Honest reporters pushed before the twin pair started (a continuation
    /// starts the pair at its release).
    honest_before: usize,
    twins_finished: bool,
    /// When the run started: the progress window of a campaign, and of a
    /// checked mutator run, counts from it.
    started: SystemTime,
    /// The run's channel cut, on the receivers of its honest engines.
    channel_cut: Arc<ChannelCutGate<PublicKeyOf<P>>>,
    /// The static handoff decision of each engine, for the checks, while the
    /// engines decide differently ([`arm_per_node_handoff`]).
    _per_node_handoff: Option<block_relay::PerNodeHandoffGuard>,
    /// The context and the network that arm the run's congestion and channel
    /// cut once the case is chosen, and the GST of temporary ones.
    plans: (
        deterministic::Context,
        Oracle<PublicKeyOf<P>, deterministic::Context>,
        SystemTime,
    ),
    /// Whether the run's congestion is in force, which every engine the
    /// backend starts requires.
    congestion_installed: bool,
}

/// The start of the panic of a Twins engine started before the run's
/// congestion was in force.
const CONGESTION_NOT_INSTALLED: &str =
    "twins: an engine started before the congestion was in force";

impl<P: simplex::Simplex> MockTwinsBackend<P> {
    fn new(
        input: FuzzInput,
        role: TwinsRole,
        state_coverage: bool,
        record_audit: bool,
        hb_log: Option<happens_before::capture::EventLog>,
        warn_dispatch: Option<Dispatch>,
        plan: Option<twin_config::ConfigPlan>,
    ) -> Self {
        let slots = (0..input.configuration.n as usize).collect();
        Self {
            input,
            role,
            state_coverage,
            record_audit,
            hb_log,
            warn_dispatch,
            measured: Vec::new(),
            plan,
            terms: false,
            copy: None,
            judged_byzantine: None,
            slots,
            _marker: std::marker::PhantomData,
        }
    }

    /// The settings of the engine of participant `node`: those of its slot
    /// ([`Self::slots`], [`twin_config::HalfSettings::of_node`]).
    fn settings_of(&self, node: usize) -> twin_config::HalfSettings {
        twin_config::HalfSettings::of_node(
            &self.input,
            self.slots[node],
            P::effective_term_length(self.input.term_length),
        )
    }

    /// Orders the slots of the case whose `compromised` participants
    /// [`TwinsBackend::select_case`] chose ([`Self::slots`]) and
    /// arms the run's channel cut, its congestion and the per-node handoff
    /// decisions over them, so a plan's honest targets are honest engines. The
    /// congestion is in force when this returns, before any engine starts; a
    /// task spawned here lifts a temporary one at the run's GST.
    async fn arm_plans(
        &mut self,
        state: &mut MockTwinsState<P>,
        compromised: &HashSet<usize>,
        participants: &[PublicKeyOf<P>],
    ) {
        let n = participants.len();
        let order: Vec<usize> = (0..n)
            .filter(|node| compromised.contains(node))
            .chain((0..n).filter(|node| !compromised.contains(node)))
            .collect();
        for (slot, &node) in order.iter().enumerate() {
            self.slots[node] = slot;
        }
        let ordered: Vec<_> = order
            .iter()
            .map(|&node| participants[node].clone())
            .collect();
        let (context, oracle, gst) = &state.plans;
        let channel_cut = ChannelCutGate::new(&self.input.channel_cut, &ordered, compromised.len());
        if self.input.channel_cut.is_temporary() {
            channel_cut.activate_until(context, *gst);
        } else if self.input.channel_cut.is_active() {
            channel_cut.activate();
        }
        state.channel_cut = Arc::new(channel_cut);
        let congestion = self.input.congestion;
        if congestion.has_bandwidth_fault() {
            congestion::apply(oracle, &ordered, &congestion, self.input.configuration).await;
            state.congestion_installed = true;
            if congestion.is_temporary() {
                let (oracle, ordered, gst) = (oracle.clone(), ordered.clone(), *gst);
                context
                    .child("congestion")
                    .spawn(move |context| async move {
                        context.sleep_until(gst).await;
                        congestion::clear(&oracle, &ordered).await;
                    });
            }
        }
        state._per_node_handoff = arm_per_node_handoff(
            &self.input,
            &ordered,
            P::effective_term_length(self.input.term_length),
        );
        state.congestion_installed |= !congestion.has_bandwidth_fault();
    }

    /// Checks the state bounds of the engines `check_invariants` kept.
    ///
    /// Reading the metrics is an auditor event, so this runs after the shared Twins
    /// driver has returned and not inside `check_invariants`. A storage-copy run
    /// stops its copy tasks first (`storage_copy::Setup::quiesce`).
    fn check_state_bounds(&self, context: &deterministic::Context) {
        let term_length = P::effective_term_length(self.input.term_length);
        check_state_bounds::<P, _>(
            context,
            self.input.configuration,
            term_length,
            |me| {
                let settings = self.settings_of(me.get() as usize);
                (settings.optimistic_views, settings.view_retention)
            },
            &self.measured,
        );
    }

    /// The largest lookahead of an honest engine of the run, outside
    /// `compromised` (`base` when there is none): the lookahead the
    /// cluster-wide checks of the honest engines allow, which the audited
    /// electors of their recorders carry.
    fn max_honest_lookahead(&self, compromised: &HashSet<usize>, base: ViewDelta) -> ViewDelta {
        (0..self.input.configuration.n as usize)
            .filter(|node| !compromised.contains(node))
            .map(|node| self.settings_of(node).optimistic_views)
            .max()
            .unwrap_or(base)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_twin_engine(
        &self,
        context: deterministic::Context,
        state: &MockTwinsState<P>,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, ()>,
        partition: String,
        relay_tag: u64,
        vote: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        certificate: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        resolver: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
    ) -> ActivityRecorder<deterministic::Context, P::Scheme, TwinsElector<P>, Sha256Digest> {
        let reporter_cfg = reporter::Config {
            participants: participants
                .as_ref()
                .try_into()
                .expect("public keys are unique"),
            scheme: scheme.clone(),
            elector: topology.elector.clone(),
        };
        let reporter =
            ActivityRecorder::new(context.child("reporter"), validator.clone(), reporter_cfg);
        let app_cfg = block_relay::Config::<_> {
            relay: state.relay.clone(),
            me: validator.clone(),
            propose_latency: (10.0, 5.0),
            verify_latency: (10.0, 5.0),
            certify_latency: (10.0, 5.0),
            should_certify: application::Certifier::Always,
        };
        let (mut actor, application) = block_relay::Application::new_with_relay_tag(
            context.child("application"),
            app_cfg,
            relay_tag,
        );
        let term_length = P::effective_term_length(self.input.term_length);
        let settings = match self.plan {
            Some(plan) if relay_tag == block_relay::RELAY_TAG_TWIN_SECONDARY => {
                plan.secondary(&self.input, term_length, self.terms)
            }
            _ => self.settings_of(idx),
        };
        actor.set_handoff(settings.handoff);
        actor.start();
        let elector = if settings.term_length != topology.term_length
            || settings.optimistic_views != topology.optimistic_views
        {
            twins::Elector::new(
                P::elector(settings.term_length, settings.optimistic_views),
                &topology.scenario,
                participants.len(),
            )
        } else {
            topology.elector.clone()
        };
        #[cfg(test)]
        twin_config::observe::engine(
            if relay_tag == block_relay::RELAY_TAG_TWIN_SECONDARY {
                twin_config::observe::Engine::Secondary
            } else {
                twin_config::observe::Engine::Primary
            },
            settings,
            twin_config::observe::terms::<P>(&elector, participants),
            twin_config::observe::terms::<P>(&topology.elector, participants),
        );
        let engine = Engine::new(
            context.child("engine"),
            config::Config {
                blocker: oracle.control(validator),
                scheme,
                elector,
                automaton: application.clone(),
                relay: application,
                reporter: reporter.clone(),
                partition,
                mailbox_size: self.input.mailbox_size,
                epoch: Epoch::new(EPOCH),
                floor: Floor::Genesis(application::genesis::<Sha256>(Epoch::new(EPOCH))),
                leader_timeout: NonZeroDuration::new_panic(settings.leader_timeout),
                certification_timeout: settings.certification_timeout,
                timeout_retry: NonZeroDuration::new_panic(settings.timeout_retry),
                fetch_timeout: settings.fetch_timeout,
                fetch_retry_delay: settings.fetch_retry_delay,
                view_retention: settings.view_retention,
                skip: settings.skip,
                views_per_section: sizes::views_per_section(VIEWS_PER_SECTION),
                replay_buffer: sizes::replay_buffer(NZUsize!(1024 * 1024)),
                write_buffer: sizes::write_buffer(NZUsize!(1024 * 1024)),
                page_cache: CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE)),
                strategy: Sequential,
                forward: settings.forward,
                track_historical_votes: settings.track_historical_votes,
            },
        );
        let handle = engine.start(vote, certificate, resolver);
        if !state.taps.is_empty() {
            let role = if relay_tag == block_relay::RELAY_TAG_TWIN_PRIMARY {
                continuation::Role::Primary
            } else {
                continuation::Role::Secondary
            };
            state.actors.lock().push((role, handle));
        }
        let _ = idx;
        reporter
    }

    /// Builds a storage-copy engine half of the copied identity: its reporter and
    /// application now, and an [`storage_copy::Instance`] that starts a production
    /// engine on `partition` with the configuration of `spawn_twin_engine`, again
    /// after each stop.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn copy_engine<VS, VR, CS, CR, RS, RR>(
        &self,
        context: deterministic::Context,
        state: &MockTwinsState<P>,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        topology: &TwinsTopology<P, ()>,
        partition: String,
        relay_tag: u64,
        vote: (VS, VR),
        certificate: (CS, CR),
        resolver: (RS, RR),
    ) -> (
        ActivityRecorder<deterministic::Context, P::Scheme, TwinsElector<P>, Sha256Digest>,
        Box<dyn storage_copy::Instance>,
    )
    where
        VS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        VR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        CS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        CR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        RS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        RR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    {
        let reporter_cfg = reporter::Config {
            participants: participants
                .as_ref()
                .try_into()
                .expect("public keys are unique"),
            scheme: scheme.clone(),
            elector: topology.elector.clone(),
        };
        let reporter =
            ActivityRecorder::new(context.child("reporter"), validator.clone(), reporter_cfg);
        let app_cfg = block_relay::Config::<_> {
            relay: state.relay.clone(),
            me: validator.clone(),
            propose_latency: (10.0, 5.0),
            verify_latency: (10.0, 5.0),
            certify_latency: (10.0, 5.0),
            should_certify: application::Certifier::Always,
        };
        let (mut actor, application) = block_relay::Application::new_with_relay_tag(
            context.child("application"),
            app_cfg,
            relay_tag,
        );
        actor.set_handoff(self.input.handoff);
        actor.start();
        let (leader_timeout, certification_timeout) = match self.plan {
            Some(plan) if relay_tag == block_relay::RELAY_TAG_TWIN_SECONDARY => {
                (plan.leader_timeout, plan.certification_timeout)
            }
            _ => (Duration::from_secs(1), Duration::from_millis(1_500)),
        };
        let oracle = oracle.clone();
        let elector = topology.elector.clone();
        let mailbox_size = self.input.mailbox_size;
        let forward = self.input.forwarding;
        let engine_reporter = reporter.clone();
        let start = move |context: deterministic::Context,
                          partition: String,
                          vote: (VS, storage_copy::Leased<VR>),
                          certificate: (CS, storage_copy::Leased<CR>),
                          resolver: (RS, storage_copy::Leased<RR>)| {
            let engine = Engine::new(
                context,
                config::Config {
                    blocker: oracle.control(validator.clone()),
                    scheme: scheme.clone(),
                    elector: elector.clone(),
                    automaton: application.clone(),
                    relay: application.clone(),
                    reporter: engine_reporter.clone(),
                    partition,
                    mailbox_size,
                    epoch: Epoch::new(EPOCH),
                    floor: Floor::Genesis(application::genesis::<Sha256>(Epoch::new(EPOCH))),
                    leader_timeout: NonZeroDuration::new_panic(leader_timeout),
                    certification_timeout,
                    timeout_retry: NZDuration!(Duration::from_secs(10)),
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    fetch_retry_delay: Duration::from_millis(100),
                    view_retention: Delta::new(10),
                    skip: SkipPolicy::Enabled {
                        timeout: Duration::from_secs(11),
                        budget: SkipBudget::Participants,
                    },
                    views_per_section: sizes::views_per_section(VIEWS_PER_SECTION),
                    replay_buffer: sizes::replay_buffer(NZUsize!(1024 * 1024)),
                    write_buffer: sizes::write_buffer(NZUsize!(1024 * 1024)),
                    page_cache: CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE)),
                    strategy: Sequential,
                    forward,
                    track_historical_votes: false,
                },
            );
            engine.start(vote, certificate, resolver)
        };
        let instance = storage_copy::Engine {
            context,
            partition,
            vote: (vote.0, storage_copy::slot(vote.1)),
            certificate: (certificate.0, storage_copy::slot(certificate.1)),
            resolver: (resolver.0, storage_copy::slot(resolver.1)),
            start,
        };
        (reporter, Box::new(instance))
    }
}

impl<P: simplex::Simplex> TwinsBackend<P> for MockTwinsBackend<P> {
    type State = MockTwinsState<P>;
    type Case = ();
    type Digest = Sha256Digest;

    async fn setup(&mut self, context: &mut deterministic::Context) -> TwinsSetup<P, Self::State> {
        let (mut oracle, participants, schemes, registrations) =
            setup_network::<P>(context, &self.input).await;
        link_peers(
            &mut oracle,
            &participants,
            Action::Update(TWINS_LINK),
            self.input.partition.set_partition(),
        )
        .await;
        let started = context.current();
        // The congestion and the channel cut hold from the start; temporary
        // ones until the run's GST ([`twins_gst`]). Their honest targets are
        // known once the case is chosen (`configure_topology`).
        let gst = started + twins_gst(&self.input);
        let plans = (context.child("plans"), oracle.clone(), gst);
        let channel_cut = Arc::new(ChannelCutGate::new(&ChannelCutPlan::OFF, &participants, 0));
        TwinsSetup {
            oracle,
            participants,
            schemes,
            registrations,
            state: MockTwinsState {
                relay: Arc::new(block_relay::Relay::new()),
                reporters: Vec::new(),
                twin_observers: Vec::new(),
                honest_start: 0,
                taps: Vec::new(),
                actors: commonware_utils::sync::Mutex::new(Vec::new()),
                honest_before: 0,
                twins_finished: false,
                started,
                channel_cut,
                _per_node_handoff: None,
                plans,
                congestion_installed: false,
            },
        }
    }

    fn term_length(&self) -> TermLength {
        P::effective_term_length(self.input.term_length)
    }

    fn optimistic_views(&self) -> ViewDelta {
        self.input.optimistic_views
    }

    fn framework(&mut self, rng: &mut FuzzRng, participants: usize) -> twins::Framework {
        let mode = match self.plan.and_then(|plan| plan.scenario) {
            Some((true, _)) => twins::Mode::Sustained,
            Some((false, _)) => twins::Mode::Sampled,
            None if rand::RngExt::random_bool(rng, 0.5) => twins::Mode::Sampled,
            None => twins::Mode::Sustained,
        };
        twins::Framework {
            participants,
            faults: self.input.configuration.faults as usize,
            rounds: self.input.required_containers.clamp(1, TWINS_MAX_ROUNDS) as usize,
            mode,
            max_cases: 16,
        }
    }

    fn select_case(
        &mut self,
        rng: &mut FuzzRng,
        _participants: &[PublicKeyOf<P>],
        cases: Vec<twins::Case>,
    ) -> Option<TwinsCase<Self::Case>> {
        if cases.is_empty() {
            return None;
        }
        let case_idx = match self.plan.and_then(|plan| plan.scenario) {
            Some((_, case)) => usize::from(case) % cases.len(),
            None => rand::RngExt::random_range(rng, 0..cases.len()),
        };
        let case = cases.into_iter().nth(case_idx)?;
        let scenario = match &self.copy {
            Some(copy) => {
                storage_copy::scenario(copy.kind, &copy.plan, _participants.len(), &case.scenario)
            }
            None => case.scenario,
        };
        Some(TwinsCase {
            scenario,
            compromised: case.compromised,
            data: (),
        })
    }

    fn configure_topology(
        &mut self,
        state: &mut Self::State,
        topology: &TwinsTopology<P, Self::Case>,
        participants: &Arc<[PublicKeyOf<P>]>,
    ) -> impl std::future::Future<Output = ()> + Send {
        let compromised = topology.compromised.clone();
        let armed_participants = participants.clone();
        let scenario = topology.scenario.clone();
        let term_length = topology.term_length;
        let participants = participants.clone();
        state.relay.set_filter(
            move |sender, sender_tag, recipient, recipient_tag, _, contents| {
                let Some(view) = block_relay::mock_block_view(contents) else {
                    return true;
                };
                if !participants.iter().any(|participant| participant == sender) {
                    return true;
                }
                let (primary, secondary) =
                    scenario.partitions(view, term_length, participants.as_ref());
                let sender_permits_recipient = match sender_tag {
                    Some(block_relay::RELAY_TAG_TWIN_PRIMARY) => primary.contains(recipient),
                    Some(block_relay::RELAY_TAG_TWIN_SECONDARY) => secondary.contains(recipient),
                    _ => true,
                };
                if !sender_permits_recipient {
                    return false;
                }

                match recipient_tag {
                    block_relay::RELAY_TAG_TWIN_PRIMARY => matches!(
                        scenario.route(view, term_length, sender, participants.as_ref()),
                        SplitTarget::Primary | SplitTarget::Both
                    ),
                    block_relay::RELAY_TAG_TWIN_SECONDARY => matches!(
                        scenario.route(view, term_length, sender, participants.as_ref()),
                        SplitTarget::Secondary | SplitTarget::Both
                    ),
                    _ => true,
                }
            },
        );
        async move {
            self.arm_plans(state, &compromised, &armed_participants)
                .await;
        }
    }

    fn spawn_primary(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        vote: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        certificate: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        resolver: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
    ) {
        assert!(state.congestion_installed, "{CONGESTION_NOT_INSTALLED}");
        if self.copy.is_some() {
            let (reporter, mut instance) = self.copy_engine(
                context,
                state,
                oracle,
                participants,
                scheme,
                validator.clone(),
                topology,
                format!("twin_{idx}_primary"),
                block_relay::RELAY_TAG_TWIN_PRIMARY,
                vote,
                certificate,
                resolver,
            );
            let handle = instance.start(0);
            if let Some(copy) = &mut self.copy {
                copy.first_started(
                    idx,
                    validator,
                    reporter.recording().clone(),
                    instance,
                    handle,
                );
            }
            state.reporters.push(TwinsReporter::Activities(reporter));
            return;
        }
        let reporter = self.spawn_twin_engine(
            context,
            state,
            oracle,
            participants,
            scheme,
            validator,
            idx,
            topology,
            format!("twin_{idx}_primary"),
            block_relay::RELAY_TAG_TWIN_PRIMARY,
            vote,
            certificate,
            resolver,
        );
        match self.role {
            TwinsRole::Campaign => state.reporters.push(TwinsReporter::Activities(reporter)),
            TwinsRole::Mutator => state
                .twin_observers
                .push(TwinsReporter::Activities(reporter)),
        }
    }

    fn disrupter(&self) -> Option<TwinsDisrupter> {
        (matches!(self.role, TwinsRole::Mutator)).then_some(TwinsDisrupter {
            strategy: self.input.strategy,
            required_containers: self.input.required_containers,
            epoch: Epoch::new(EPOCH),
        })
    }

    fn disrupter_block_relay(
        &self,
        state: &Self::State,
    ) -> Option<Arc<block_relay::Relay<PublicKeyOf<P>>>> {
        Some(state.relay.clone())
    }

    fn disrupter_block_relay_tag(&self) -> Option<u64> {
        Some(block_relay::RELAY_TAG_TWIN_SECONDARY)
    }

    fn spawn_secondary(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        vote: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        certificate: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
        resolver: (
            impl commonware_p2p::Sender<Name = PublicKeyOf<P>>,
            impl commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        ),
    ) {
        assert!(
            matches!(self.role, TwinsRole::Campaign),
            "mock secondary engine is only used by TwinsCampaign"
        );
        assert!(state.congestion_installed, "{CONGESTION_NOT_INSTALLED}");
        if self.copy.is_some() {
            let events = context.child("storage_copy");
            let (reporter, instance) = self.copy_engine(
                context,
                state,
                oracle,
                participants,
                scheme,
                validator,
                topology,
                format!("twin_{idx}_secondary"),
                block_relay::RELAY_TAG_TWIN_SECONDARY,
                vote,
                certificate,
                resolver,
            );
            if let Some(copy) = &mut self.copy {
                copy.spawn_events(events, reporter.recording().clone(), instance, idx);
            }
            state.reporters.push(TwinsReporter::Activities(reporter));
            return;
        }
        let reporter = self.spawn_twin_engine(
            context,
            state,
            oracle,
            participants,
            scheme,
            validator,
            idx,
            topology,
            format!("twin_{idx}_secondary"),
            block_relay::RELAY_TAG_TWIN_SECONDARY,
            vote,
            certificate,
            resolver,
        );
        state.reporters.push(TwinsReporter::Activities(reporter));
    }

    fn finish_twins(&mut self, state: &mut Self::State, _topology: &TwinsTopology<P, Self::Case>) {
        // Under a trusted continuation the honest reporters came first: the twins'
        // go first, as in an ordinary run, where `honest_before` is zero.
        state.reporters.rotate_left(state.honest_before);
        state.honest_start = state.reporters.len() - state.honest_before;
        state.twins_finished = true;
    }

    fn spawn_honest(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        channels: NetworkChannels<PublicKeyOf<P>>,
    ) {
        assert!(state.congestion_installed, "{CONGESTION_NOT_INSTALLED}");
        if !state.twins_finished {
            state.honest_before += 1;
        }
        let tap = state.taps.get(idx).cloned().flatten();
        let ambiguous: Arc<[u32]> = {
            let mut indices = topology
                .compromised
                .iter()
                .map(|&index| index as u32)
                .collect::<Vec<_>>();
            indices.sort_unstable();
            indices.into()
        };
        let (pending, recovered, resolver) =
            channel_cut::wrap(&state.channel_cut, &validator, channels);
        let pending = {
            let (vote_sender, vote_receiver) = pending;
            let sink = sniff_sink(&self.hb_log, idx as u32, participants, &ambiguous);
            let cfg = scheme.certificate_codec_config();
            (
                vote_sender,
                SniffingReceiver::<P, _>::new(vote_receiver, SniffChannel::Vote, cfg, sink),
            )
        };
        let recovered = {
            let (cert_sender, cert_receiver) = recovered;
            let sink = sniff_sink(&self.hb_log, idx as u32, participants, &ambiguous);
            let cfg = scheme.certificate_codec_config();
            (
                cert_sender,
                SniffingReceiver::<P, _>::new(cert_receiver, SniffChannel::Certificate, cfg, sink),
            )
        };
        let resolver = {
            let (backfill_sender, backfill_receiver) = resolver;
            let sink = sniff_sink(&self.hb_log, idx as u32, participants, &ambiguous);
            let cfg = scheme.certificate_codec_config();
            (
                backfill_sender,
                SniffingReceiver::<P, _>::new(backfill_receiver, SniffChannel::Resolver, cfg, sink),
            )
        };
        let settings = self.settings_of(idx);
        let (leader_timeout, certification_timeout) =
            (settings.leader_timeout, settings.certification_timeout);
        let elector = if settings.optimistic_views != topology.optimistic_views {
            twins::Elector::new(
                P::elector(settings.term_length, settings.optimistic_views),
                &topology.scenario,
                participants.len(),
            )
        } else {
            topology.elector.clone()
        };
        #[cfg(test)]
        {
            let terms = twin_config::observe::terms::<P>(&elector, participants);
            twin_config::observe::engine(
                twin_config::observe::Engine::Honest,
                settings,
                terms,
                terms,
            );
        }
        let spawn = || {
            if self.record_audit {
                TwinsReporter::Recording(
                    spawn_filtered_audited_validator::<P, _, _, _, _, _, _, _>(
                        tap,
                        context,
                        oracle,
                        participants.as_ref(),
                        scheme,
                        validator,
                        elector,
                        state.relay.clone(),
                        leader_timeout,
                        certification_timeout,
                        self.input.mailbox_size,
                        settings.forward,
                        pending,
                        recovered,
                        resolver,
                        self.input.certify,
                        settings.handoff,
                        self.input.reporting,
                        settings.engine_settings(),
                    ),
                )
            } else {
                TwinsReporter::Activities(continuation::spawn_validator_with_settings::<
                    P,
                    _,
                    ActivityRecorder<
                        deterministic::Context,
                        P::Scheme,
                        TwinsElector<P>,
                        Sha256Digest,
                    >,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                >(
                    tap,
                    context,
                    oracle,
                    participants.as_ref(),
                    scheme,
                    validator,
                    elector,
                    state.relay.clone(),
                    leader_timeout,
                    certification_timeout,
                    self.input.mailbox_size,
                    settings.forward,
                    pending,
                    recovered,
                    resolver,
                    self.input.certify,
                    settings.handoff,
                    self.input.reporting,
                    settings.engine_settings(),
                ))
            }
        };
        let reporter = match &self.hb_log {
            Some(log) => {
                let mut subscriber =
                    happens_before::capture::NodeSubscriber::new(idx as u32, log.clone());
                if let Some(inner) = &self.warn_dispatch {
                    subscriber = subscriber.with_inner(inner.clone());
                }
                let dispatch = Dispatch::new(subscriber);
                dispatcher::with_default(&dispatch, spawn)
            }
            None => spawn(),
        };
        if let Some(copy) = &self.copy {
            copy.honest_started(reporter.activities());
        }
        state.reporters.push(reporter);
    }

    async fn observe_liveness(
        &mut self,
        context: &deterministic::Context,
        state: &mut Self::State,
        prefix_end: View,
    ) {
        if !self.input.configuration.is_valid()
            || (matches!(self.role, TwinsRole::Mutator)
                && !should_check_twins_mutator_liveness::<P>(&self.input))
        {
            reach::record(reach::labels::oracle::LIVENESS_SAFETY_ONLY);
            context.sleep(MAX_SLEEP_DURATION).await;
            return;
        }
        let mut finalizers = Vec::new();
        let mut watches = Vec::new();
        let mut seen = Vec::new();
        for (i, reporter) in state
            .reporters
            .iter_mut()
            .skip(state.honest_start)
            .enumerate()
        {
            let required = self.input.required_containers;
            #[cfg(test)]
            let required = tests::unreachable_or(required);
            let node = usize::from(reporter.activities().me().expect("an honest engine signs"));
            let progress = Arc::new(AtomicU64::new(0));
            let (_latest, mut monitor) = reporter.subscribe().await;
            let counted = progress.clone();
            finalizers.push(context.child("finalizer").with_attribute("index", i).spawn(
                move |_| async move {
                    let mut count = 0u64;
                    while count < required {
                        let view = monitor.recv().await.expect("event missing");
                        if view > prefix_end {
                            count += 1;
                            counted.store(count, Ordering::Relaxed);
                        }
                    }
                },
            ));
            watches.push(Watch {
                node,
                baseline: 0,
                target: required,
            });
            seen.push(progress);
        }
        let phase = Phase {
            failure: NO_POST_PREFIX_PROGRESS,
            name: "post-prefix",
            since: state.started,
            window: twins_window::<P>(&self.input, self.copy.is_some(), self.plan.is_some()).1,
            mode: HealMode::Progress,
        };
        let engines: Vec<_> = watches
            .iter()
            .map(|watch| (watch.node, state_bounds::Node::index(watch.node)))
            .collect();
        #[cfg(test)]
        let held = tests::POST_PREFIX_HOLD
            .get()
            .map(|hold| state.started + hold);
        let reached = progress::race(context, &phase, async move {
            join_all(finalizers).await;
            #[cfg(test)]
            if let Some(until) = held {
                context.sleep_until(until).await;
            }
            true
        })
        .await;
        #[cfg(test)]
        if reached {
            twin_config::observe::progressed(
                context
                    .current()
                    .duration_since(state.started)
                    .unwrap_or_default(),
            );
        }
        let passed = progress::conclude(
            &phase,
            &watches,
            reached,
            |node| {
                let index = watches
                    .iter()
                    .position(|watch| watch.node == node)
                    .expect("every watched node has a counter");
                seen[index].load(Ordering::Relaxed)
            },
            |_| Some(stall_state(context, &engines)),
        );
        if passed {
            reach::record(reach::labels::oracle::LIVENESS_CHECKED);
        }
    }

    async fn check_blocks(
        &mut self,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
    ) {
        if let Some(byzantine) = self.judged_byzantine.take() {
            check_honest_blocks(oracle, participants, &byzantine).await;
        }
    }

    fn install_taps(
        &mut self,
        state: &mut Self::State,
        taps: Vec<Option<Arc<continuation::ReplicaTap<P>>>>,
    ) -> bool {
        state.taps = taps;
        true
    }

    fn take_actors(&mut self, state: &mut Self::State) -> Vec<(continuation::Role, Handle<()>)> {
        std::mem::take(&mut *state.actors.lock())
    }

    fn link(&self) -> Link {
        TWINS_LINK
    }

    fn check_invariants(
        &mut self,
        context: &deterministic::Context,
        state: &mut Self::State,
        topology: &TwinsTopology<P, Self::Case>,
    ) {
        let config = self.input.configuration;
        self.measured = state.reporters[state.honest_start..]
            .iter()
            .map(TwinsReporter::activities)
            .filter_map(|recorder| {
                let index = usize::from(recorder.me().expect("an honest engine signs"));
                let crashed = state
                    .taps
                    .get(index)
                    .and_then(Option::as_ref)
                    .is_some_and(|tap| tap.crashed());
                (!crashed).then(|| (state_bounds::Node::index(index), recorder))
            })
            .collect();
        if !config.is_valid() {
            return;
        }
        let byzantine = match &self.copy {
            Some(copy) => copy.end(&topology.compromised),
            None => topology.compromised.clone(),
        };
        self.judged_byzantine = Some(byzantine.clone());
        if let Some(log) = &self.hb_log {
            let summary = log.summary();
            let mut tokens = summary.tokens();
            if let Some(bucket) = summary.dispersion_bucket() {
                tokens.insert(format!("hb:dispersion={bucket}"));
            }
            tokens.extend(summary.lsh_tokens());
            state_cov::observe_tokens(tokens);
        }
        let honest_reporters = &state.reporters[state.honest_start..];
        // A continuation keeps the engines of its replicas in their taps.
        let mut returned = invariants::returned_engines(
            &honest_reporters
                .iter()
                .map(TwinsReporter::activities)
                .collect::<Vec<_>>(),
        );
        returned.extend(state.taps.iter().enumerate().filter_map(|(index, tap)| {
            tap.as_ref()
                .is_some_and(|tap| tap.engine_returned())
                .then_some(index)
        }));
        invariants::check_engines_running(&returned);
        let honest_summaries = honest_reporters
            .iter()
            .map(TwinsReporter::summary)
            .collect::<Vec<_>>();
        #[cfg(test)]
        twin_config::observe::faults::<P>(&honest_summaries);
        let observers = state
            .twin_observers
            .iter()
            .chain(state.reporters.iter())
            .map(TwinsReporter::activities)
            .collect::<Vec<_>>();
        invariants::check_no_invalid_certificates(
            &honest_reporters
                .iter()
                .map(TwinsReporter::activities)
                .collect::<Vec<_>>(),
        );
        #[cfg(test)]
        twin_config::observe::checked(twin_config::observe::Checked {
            term_length: topology.term_length,
            optimistic_views: topology.optimistic_views,
            handoff: self.input.handoff,
        });
        // The cluster-wide checks allow the largest lookahead of an honest
        // engine.
        let lookahead = self.max_honest_lookahead(&topology.compromised, topology.optimistic_views);
        invariants::check_recorded_vote_invariants_with_byzantine(
            &byzantine,
            topology.elector.clone(),
            Epoch::new(EPOCH),
            topology.term_length,
            lookahead,
            self.input.handoff,
            &observers,
        );
        if self.state_coverage {
            let reporter_states =
                state_cov::encode_reporter_states(&honest_summaries, config.n as usize);
            state_cov::observe_with_metrics(&reporter_states, &context.encode());
        }
        if self.record_audit {
            let recordings = honest_reporters
                .iter()
                .filter_map(TwinsReporter::recording)
                .collect::<Vec<_>>();
            assert_eq!(
                recordings.len(),
                honest_reporters.len(),
                "every correct Twins reporter must record in audit mode"
            );
            invariants::check::<P>(
                config,
                topology.term_length,
                lookahead,
                recordings.as_slice(),
            );
        } else {
            let activities = honest_reporters
                .iter()
                .map(TwinsReporter::activities)
                .collect::<Vec<_>>();
            invariants::check_history(topology.term_length, self.input.handoff, &activities);
            invariants::check::<P>(
                config,
                topology.term_length,
                lookahead,
                invariants::extract(honest_summaries, config.n as usize),
            );
        }
    }
}

/// Unified twins driver. The two existing modes (TwinsMutator / TwinsCampaign)
/// share scenario sampling, forwarders/routers, twin-half splitting, the
/// primary engine, the honest validators, and the byzantine-aware invariants.
/// Only the secondary half (Disrupter vs full engine) and whether the
/// liveness wait runs differ, both keyed on `role`: a campaign, and a mutator
/// run that [`should_check_twins_mutator_liveness`] admits, count each honest
/// node's finalizations past the prefix; every other mutator run checks safety
/// only. Liveness and state extraction run over honest reporters only;
/// signer-filtered vote/fault checks also observe twin reporters (Campaign
/// halves and the retained Mutator primary).
///
/// Happens-before capture covers honest validators only: twin halves share
/// one identity across two engines, so neither tracing attribution nor
/// sender-resolved merges are sound for them; honest receives from a twin
/// resolve to no sender. When `record_audit` is true, only correct engines use
/// the append-only reporter and automaton wrappers. Returns the summary when
/// capture is enabled.
fn run_twins<P: simplex::Simplex>(
    input: FuzzInput,
    role: TwinsRole,
    state_coverage: bool,
    happens_before: bool,
    record_audit: bool,
    hook: Option<continuation::Hook<P>>,
    plan: Option<twin_config::ConfigPlan>,
) -> Option<happens_before::Summary> {
    run_twins_full::<P>(
        input,
        role,
        state_coverage,
        happens_before,
        record_audit,
        hook,
        plan,
        false,
        None,
        None,
    )
}

/// One TwinsCampaign run whose secondary half is built with `plan`, with the
/// plan's term step when `terms` is set, on a runtime seeded from `tape`.
fn run_twins_planned<P: simplex::Simplex>(
    input: FuzzInput,
    plan: twin_config::ConfigPlan,
    terms: bool,
    tape: Vec<u8>,
) -> Option<happens_before::Summary> {
    run_twins_full::<P>(
        input,
        TwinsRole::Campaign,
        false,
        false,
        false,
        None,
        Some(plan),
        terms,
        None,
        Some(tape),
    )
}

/// [`run_twins`] with a storage-copy composition of the copied identity; `None`
/// runs the ordinary driver.
#[cfg(any(feature = "mocks", test))]
#[allow(clippy::too_many_arguments)]
fn run_twins_with_copy<P: simplex::Simplex>(
    input: FuzzInput,
    role: TwinsRole,
    state_coverage: bool,
    happens_before: bool,
    record_audit: bool,
    hook: Option<continuation::Hook<P>>,
    plan: Option<twin_config::ConfigPlan>,
    copy: Option<storage_copy::Setup<P>>,
) -> Option<happens_before::Summary> {
    run_twins_full::<P>(
        input,
        role,
        state_coverage,
        happens_before,
        record_audit,
        hook,
        plan,
        false,
        copy,
        None,
    )
}

/// Pins the channel cut of a Twins run of `input` to the P2P channels
/// ([`ChannelCutPlan::for_p2p_only`]): the cut acts on the receivers of the
/// honest engines, not on the block relay, whose filter carries the Twins
/// routes.
pub(crate) fn pin_twins_channel_cut(input: &mut FuzzInput) {
    input.channel_cut = input.channel_cut.for_p2p_only();
}

/// How long after its start a Twins run of `input` lifts its temporary
/// congestion and channel cut: [`gst_after`] of its runtime tape when it has
/// either, else zero.
fn twins_gst(input: &FuzzInput) -> Duration {
    let congested = input.congestion.is_temporary() && input.congestion.has_bandwidth_fault();
    if congested || input.channel_cut.is_temporary() {
        gst_after(input.runtime_tape())
    } else {
        Duration::ZERO
    }
}

/// The scripted prefix views of a Twins run of `input` (with a storage copy
/// when `copied`) and its progress window: the computed deadline
/// ([`fuzz_runtime_timeout`]), stretched by the slowest engine
/// ([`FuzzInput::window_scale`]) and moved past the GST of a temporary
/// congestion or channel cut ([`twins_gst`]), doubled for a run with a twin
/// config plan (`planned`), because a secondary engine on its own settings
/// (timers, lookahead or term length) slows the honest quorum's finalizations
/// after the prefix. The window stays finite so a real stall fails.
fn twins_window<P: simplex::Simplex>(
    input: &FuzzInput,
    copied: bool,
    planned: bool,
) -> (u64, Duration) {
    let term_length = P::effective_term_length(input.term_length);
    let prefix_views = twins_prefix_views(input.required_containers, term_length)
        + if copied {
            storage_copy::COPY_VIEWS[7] + 5 * term_length.get()
        } else {
            0
        };
    let window = input.window_scale().scale_window(fuzz_runtime_timeout(
        input.required_containers,
        prefix_views,
    )) + twins_gst(input);
    (
        prefix_views,
        if planned {
            window.saturating_mul(2)
        } else {
            window
        },
    )
}

/// [`run_twins_with_copy`] whose secondary half also gets the plan's term step
/// when `terms` is set, on a runtime seeded from `runtime_tape` (from the
/// input's own runtime tape when `None`).
#[allow(clippy::too_many_arguments)]
fn run_twins_full<P: simplex::Simplex>(
    mut input: FuzzInput,
    role: TwinsRole,
    state_coverage: bool,
    happens_before: bool,
    record_audit: bool,
    hook: Option<continuation::Hook<P>>,
    plan: Option<twin_config::ConfigPlan>,
    terms: bool,
    copy: Option<storage_copy::Setup<P>>,
    runtime_tape: Option<Vec<u8>>,
) -> Option<happens_before::Summary> {
    if state_coverage || happens_before {
        state_cov::reset();
    }
    input.partition = Partition::Connected;
    // A standard input may be decoded for five or six nodes: its withheld
    // block and degraded victim are fitted to the four-node Twins run.
    input.set_configuration(N4F1C3);
    // Twins reuse the standard input; a certify variant sampled for an
    // all-honest configuration would stall this quorum-tight one.
    input.certify = CertifyChoice::Always;
    // The Twins setup replaces every link with `TWINS_LINK` before any engine
    // starts, so a degraded link drawn by the decode has no meaning here.
    input.degraded_network = false;
    pin_twins_channel_cut(&mut input);
    if hook.is_some() {
        // A trusted continuation runs every engine on the Twins settings over
        // the Twins links: its prefix and its taps describe those.
        input.knobs = commonware_consensus_fuzz_core::knobs::KnobPlan::default();
        input.congestion = CongestionPlan::default();
        input.hetero = commonware_consensus_fuzz_core::hetero::HeteroPlan::default();
        input.channel_cut = ChannelCutPlan::OFF;
    }
    let mode = match role {
        TwinsRole::Mutator => Mode::TwinsMutator,
        TwinsRole::Campaign => Mode::TwinsCampaign,
    };
    print_fuzz_input::<P>(mode, &input);
    if let Some(plan) = plan
        && std::env::var_os(FUZZ_LOG_ENV).is_some()
    {
        eprintln!("consensus fuzz twin config: {plan:?} terms: {terms}");
    }
    if matches!(role, TwinsRole::Mutator) {
        reach::record_engine_and_network_plans(&input);
    }

    let (prefix_views, window) = twins_window::<P>(&input, copy.is_some(), plan.is_some());
    let mut cfg = bounded_fuzz_runtime_config(
        runtime_tape
            .as_deref()
            .unwrap_or_else(|| input.runtime_tape()),
        input.required_containers,
        prefix_views,
    );
    match role {
        // A campaign, and a mutator run that checks its progress, check it
        // within `window` (see `observe_liveness`), so their runtime times out
        // only after the named failure.
        TwinsRole::Campaign => {
            cfg = cfg.with_timeout(Some(window + progress::DEADLINE_MARGIN));
        }
        TwinsRole::Mutator if should_check_twins_mutator_liveness::<P>(&input) => {
            cfg = cfg.with_timeout(Some(window + progress::DEADLINE_MARGIN));
        }
        TwinsRole::Mutator if plan.is_some() => cfg = cfg.with_timeout(Some(window)),
        TwinsRole::Mutator => {}
    }
    // A run without a continuation whose input enables the fuzzed sizes takes
    // a size plan.
    let _sizes = (hook.is_none() && input.sizes_enable).then(|| sizes::arm(input.runtime_tape()));
    let executor = deterministic::Runner::new(cfg);
    let hb_log = happens_before.then(happens_before::capture::EventLog::new);

    let hb_log_run = hb_log.clone();
    let execute = |warn_dispatch: Option<Dispatch>| {
        executor.start_recorded(|mut context| async move {
            let scenario_entropy = input.runtime_tape().to_vec();
            let mut backend = MockTwinsBackend::<P>::new(
                input,
                role,
                state_coverage,
                record_audit,
                hb_log_run,
                warn_dispatch,
                plan,
            );
            backend.terms = terms;
            backend.copy = copy;
            run_twins_with_backend_and_hook::<P, _>(
                &mut context,
                &mut backend,
                scenario_entropy,
                hook,
            )
            .await;
            if let Some(copy) = &backend.copy {
                copy.quiesce().await;
            }
            backend.check_state_bounds(&context);
            #[cfg(test)]
            twin_config::observe::auditor(context.auditor().state());
        });
    };

    if happens_before {
        if state_coverage {
            // Per-node subscribers shadow the collector for validator tasks, so
            // its dispatch is teed through them to keep trace-event tokens fed.
            run_with_warn_trace_collection(|dispatch| execute(Some(dispatch.clone())));
        } else {
            execute(None);
        }
    } else if state_coverage {
        run_with_warn_trace_collection(|_| execute(None));
    } else {
        execute(None);
    }

    // Tokens are observed inside `execute` (before the invariant checks) so a
    // bug-finding panic still credits its interleaving. Here we only surface the
    // summary for the return value.
    hb_log.as_ref().map(|log| log.summary())
}

pub trait FuzzMode {
    const MODE: Mode;
}

/// Whether a harness run also emits protocol-state coverage feedback.
///
/// Orthogonal to [`FuzzMode`]: any honest-reporter mode (Standard, FaultyNet,
/// TwinsMutator, TwinsCampaign) can run with or without the [`state_cov`] signal.
pub trait Coverage {
    /// When `true`, the run projects its honest reporters through
    /// [`state_cov::observe_with_metrics`] so libFuzzer also tracks protocol-state novelty.
    const STATE: bool;
    /// When `true`, per-node subscribers capture a happens-before summary of the run
    /// (see [`happens_before`]) and fold its causal-pair tokens into the same table.
    const HAPPENS_BEFORE: bool = false;
}

/// Only libFuzzer's default code-edge coverage; no protocol-state feedback (the
/// baseline).
pub struct CodeCoverage;
impl Coverage for CodeCoverage {
    const STATE: bool = false;
}

/// Protocol-state coverage feedback enabled (see [`state_cov`]).
pub struct StateCoverage;
impl Coverage for StateCoverage {
    const STATE: bool = true;
}

/// Happens-before coverage only: per-node causal-interleaving novelty without the
/// protocol-state signal (see [`happens_before`]). The baseline HB target.
pub struct HappensBeforeCoverage;
impl Coverage for HappensBeforeCoverage {
    const STATE: bool = false;
    const HAPPENS_BEFORE: bool = true;
}

/// Happens-before coverage layered on top of the protocol-state signal: both feed
/// the same table so their contributions combine (see [`happens_before`] and
/// [`state_cov`]).
pub struct HappensBeforeStateCoverage;
impl Coverage for HappensBeforeStateCoverage {
    const STATE: bool = true;
    const HAPPENS_BEFORE: bool = true;
}

/// **Standard mode** - the baseline harness.
///
/// Configured byzantine validators run as `Disrupter` (mutating outgoing messages
/// per `input.strategy`); the remaining validators run honestly. Network
/// topology follows `input.partition` (`Connected`, a `Static` set partition,
/// or an `Adaptive` round-indexed schedule).
///
/// Use this for general protocol-level fuzzing of consensus under byzantine
/// message mutations and optional partition faults.
pub struct Standard;
impl FuzzMode for Standard {
    const MODE: Mode = Mode::Standard;
}

/// **TwinsMutator mode** - twin pairs with a `Disrupter` on the secondary half.
///
/// Each compromised participant (from a sampled `twins::cases` scenario) runs
/// two halves: a legitimate primary engine and a secondary `Disrupter` that
/// equivocates per `input.strategy`. The two halves see different network
/// views per the scenario's per-round partitions, and all engines use the
/// twins-aware elector for scripted leaders.
///
/// Use this to fuzz byzantine *content* mutations layered on top of twins-style
/// network splits.
pub struct TwinsMutator;
impl FuzzMode for TwinsMutator {
    const MODE: Mode = Mode::TwinsMutator;
}

/// **TwinsCampaign mode** - twin pairs where both halves are full engines.
///
/// Mirrors `consensus/src/simplex/mod.rs::twins_campaign`: no `Disrupter`,
/// both halves run as legitimate engines under the twins-aware elector and
/// see different network partitions per round. Liveness counts finalizations
/// only past the adversarial prefix; safety invariants run only over honest
/// reporters.
pub struct TwinsCampaign;
impl FuzzMode for TwinsCampaign {
    const MODE: Mode = Mode::TwinsCampaign;
}

/// **FaultyNet mode** - round-indexed set-partition faults at the network layer.
///
/// Coerces `input.partition` to `Adaptive(_)` so the per-view fault scheduler
/// activates a sampled `SetPartition` for each scheduled view, reverting to
/// fully connected outside scheduled views. Each strategy guarantees at least
/// one entry, so every run exercises an actual partition window.
pub struct FaultyNet;
impl FuzzMode for FaultyNet {
    const MODE: Mode = Mode::FaultyNet;
}

/// **Byzzfuzz mode** - sampled network and process faults checked against
/// safety *and* liveness on every run.
///
/// Runs four honest engines plus a per-message intercept layer. Faults are
/// sampled per iteration:
/// - **Network faults**: a schedule of `(view, partition)` entries. At a
///   scheduled view, traffic across partition blocks is dropped on every
///   channel (vote, certificate, resolver, even undecodable bytes); outside
///   scheduled views the topology is fully connected.
/// - **Process faults**: a fixed byzantine identity (always at index 0),
///   whose outgoing protocol messages are intercepted per a schedule of
///   `(view, receivers, action, message_scope)` entries. `message_scope`
///   optionally narrows a fault to a specific channel + message kind (e.g.
///   only Notarize votes); `Any` does not narrow the channel/kind. `action`
///   either omits targeted delivery or semantically mutates a vote and
///   re-signs it under the byzantine identity. Certificate and resolver
///   process faults are omit-only.
///
/// Round attribution uses each message sender's current protocol round
/// (the maximum view that sender has sent or received) for network faults.
/// Process faults use the decoded view carried by the byzantine message
/// itself. Retransmissions of an old view at a later sender round can be
/// filtered by that later round's network partition, but they do not inherit
/// process faults scheduled for the later round.
///
/// Network faults apply during a bounded fault phase. If all non-byzantine
/// reporters reach `required_containers` during that phase, the run skips GST
/// and proceeds to safety checks. Otherwise, the shared fault gate reaches GST:
/// partitions pass through, but the byzantine sender keeps mutating/omitting
/// its own messages under the same `(view, receivers, action, scope)` schedule
/// extended with a fresh post-GST view budget. Each non-byzantine reporter
/// below `required_containers` at GST must reach `required_containers`; each
/// reporter already at or above it must finalize above its baseline. Failure to
/// reach the post-GST target panics with a liveness violation. See
/// [`byzzfuzz::run`].
pub struct Byzzfuzz;
impl FuzzMode for Byzzfuzz {
    const MODE: Mode = Mode::Byzzfuzz;
}

/// **Mallory** - the dedicated adaptive-adversary runner over its own fault catalog,
/// bounded by a whole-episode CONTAINER (distinct-finalization) budget.
///
/// Each episode selects one adversary environment for the faultable identity
/// (node 0): honest, or one of seven Byzantine profiles (Disrupter, Conflicter,
/// Nuller, Equivocator, Impersonator, Outdated, NullifyOnly). It then drives a reactive loop of
/// observe-orient-decide-act steps. Each step observes the honest happens-before
/// fingerprint (the Q-state) and protocol-state descriptor, then decodes the step's
/// fault from the input's action byte against a legal mask over the stable catalog
/// (`mallory::fault`); the Q-state feeds the update and the recorded trace, never a
/// runtime selection. The fault is a
/// network (isolation, partition), packet (delay/loss/corrupt/duplicate/reorder), or
/// lifecycle (crash-stop, durable restart, amnesia restart) fault. It applies the
/// fault, then reacts: the step ends on the first new honest finalization past its
/// baseline, or a deterministic per-action timeout if the fault suppressed progress.
/// The fault heals and (under the input chooser, which updates the campaign but
/// never selects from it) a temporal-difference update rewards
/// novel state and happens-before fingerprints (the pre-heal fault effect) via the
/// backend-agnostic Q-core in `mallory::policy`. The whole episode stops once it has
/// observed the input's `required_containers` distinct finalization boundaries (each
/// step counts at most one; view jumps and duplicate reports count once), or when it
/// hits the `max(MALLORY_EPISODE_STEPS, required_containers)` truncation cap. A
/// crash-stop is permanent but does NOT end the episode: the loop continues over the
/// surviving quorum. Mallory does not reuse the ByzzFuzz fault machinery: it builds
/// its own setup from the shared harness helpers and never samples ByzzFuzz
/// `(c, d, r)`.
///
/// The episode-end oracle checks liveness (each live correct node must finalize past
/// its pre-heal frontier) and the vote / state-extraction safety invariants. It runs
/// over the episode's honest reporter set, excluding an unmanaged Byzantine node 0, a
/// crash-stopped node from liveness, and an amnesiac node from the honest set. The
/// role and every step's fault are a prefix of `raw_bytes`, so an input replays
/// its episode exactly; the learned campaign only steers the target's custom
/// mutator ([`mallory_mutate`]). The name is kept as `MalloryContainer` to avoid
/// target / API churn. See `mallory::runner::run`.
pub struct MalloryContainer;

/// Announce the raw bytes of the Mallory input about to run, so the episode's
/// trace is recorded under the key [`mallory_mutate`] looks up for those bytes.
/// The Mallory fuzz target calls this before [`fuzz`].
pub fn mallory_observe_input(data: &[u8]) {
    mallory::mutator::set_current_input(data);
}

/// The Mallory custom libFuzzer mutator body (see `mallory::mutator`): rewrites the
/// parent's schedule prefix by the campaign's learned policy, or defers to
/// libFuzzer's default mutator. Wire it with `libfuzzer_sys::fuzz_mutator!`.
pub fn mallory_mutate(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    mallory::mutator::mutate(data, size, max_size, seed)
}
impl FuzzMode for MalloryContainer {
    const MODE: Mode = Mode::MalloryContainer;
}

/// **Chaos** - an all-honest committee under a fuzzer-driven crash/network
/// fault schedule, adapted from the zksync-os-server chaos rig.
///
/// Each episode runs four honest validators (N4F0C4, quorum three) and drives a
/// reactive loop: each step draws one action (kill, durable restart, bounded
/// reload, per-node disconnect, reconnect) from a pure quorum-aware schedule
/// seeded entirely by the fuzzer input. The schedule never takes the healthy
/// set below quorum except through a rare, deliberately sanctioned and bounded
/// outage window, and every fault is scheduled together with its own heal, so
/// it never permanently wedges the cluster. Chaos checks SAFETY throughout: the
/// `invariants` suite runs at EVERY step boundary with an EMPTY Byzantine set
/// (everyone is honest, so any conflicting finalization, equivocation, fault
/// evidence, or invalid report is a finding the moment it appears), plus a
/// step-level finalized-payload-uniqueness check over the reporters'
/// append-only finalize-vote maps. It checks LIVENESS after the last heal:
/// once every heal has restored a fully connected all-honest committee, every
/// node must finalize again, above the highest view any node had finalized by
/// then and at least `required_containers`, within a bounded window. Chaos
/// keeps no cross-input state, so replaying a saved input reproduces the run
/// exactly.
/// See `chaos`.
pub struct Chaos;
impl FuzzMode for Chaos {
    const MODE: Mode = Mode::Chaos;
}

/// **ChaosTwins** - a real N4F1C3 cluster with one Byzantine twin leader and
/// three honest engines, one of which crash-stops and durably replays while the
/// twin equivocates. Checks SAFETY throughout (the twin excluded as the
/// Byzantine signer) and a bounded POST-RECOVERY LIVENESS target once the
/// scripted prefix ends and the node rejoins. Reuses the twins split model,
/// chaos's crash/restart, and byzzfuzz's liveness wait. Seeded solely from the
/// input, so a saved input replays exactly. See `chaos::twins`.
pub struct ChaosTwins;
impl FuzzMode for ChaosTwins {
    const MODE: Mode = Mode::ChaosTwins;
}

/// Install (once per process) a panic-hook chain that drains and prints the
/// ByzzFuzz decision log when the `CONSENSUS_FUZZ_LOG` environment variable is
/// set (any value). Off by default to keep the libfuzzer crash output
/// terse. The log is dumped *before* the previous hook runs: libfuzzer-sys
/// installs a panic hook that prints + `abort()`s the process, so anything
/// queued after it would never reach the terminal. With this ordering the
/// output reads: log -> default panic message -> libfuzzer stack trace /
/// `Failing input` / `Debug`.
fn install_byzzfuzz_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        // Sample the env var once at install time -- the hook itself runs
        // in panic context and shouldn't touch global env state.
        let dump = std::env::var_os(FUZZ_LOG_ENV).is_some();
        let prev = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if dump {
                let log = byzzfuzz::log::take();
                if !log.is_empty() {
                    eprintln!("---- ByzzFuzz decision log ({} entries) ----", log.len());
                    for line in &log {
                        eprintln!("{line}");
                    }
                    eprintln!("---- end of ByzzFuzz decision log ----");
                }
            }
            prev(info);
        }));
    });
}

/// Install (once per process) a panic-hook chain that drains and prints the
/// chaos decision log when `CONSENSUS_FUZZ_LOG` is set (any value). Mirrors
/// [`install_byzzfuzz_panic_hook`] over the separate chaos log; the same
/// ordering (log -> default message -> libfuzzer trace) applies.
fn install_chaos_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let dump = std::env::var_os(FUZZ_LOG_ENV).is_some();
        let prev = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if dump {
                let log = chaos::log::take();
                if !log.is_empty() {
                    eprintln!("---- Chaos decision log ({} entries) ----", log.len());
                    for line in &log {
                        eprintln!("{line}");
                    }
                    eprintln!("---- end of Chaos decision log ----");
                }
            }
            prev(info);
        }));
    });
}

/// Install (once per process) a panic-hook chain that drains and prints the
/// Mallory decision log when `CONSENSUS_FUZZ_LOG` is set (any value). Mirrors
/// [`install_byzzfuzz_panic_hook`] over the separate Mallory log; the same
/// ordering (log -> default message -> libfuzzer trace) applies.
fn install_mallory_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let dump = std::env::var_os(FUZZ_LOG_ENV).is_some();
        let prev = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if dump {
                let log = mallory::log::take();
                if !log.is_empty() {
                    eprintln!("---- Mallory decision log ({} entries) ----", log.len());
                    for line in &log {
                        eprintln!("{line}");
                    }
                    eprintln!("---- end of Mallory decision log ----");
                }
            }
            prev(info);
        }));
    });
}

/// Runs `run` with the fault summary of [`fault_log`] armed. A panic prints the
/// summary on standard error (see [`install_fault_summary_panic_hook`]); a run
/// that ends prints it only when `CONSENSUS_FUZZ_LOG` is set.
pub(crate) fn with_fault_summary<T>(run: impl FnOnce() -> T) -> T {
    install_fault_summary_panic_hook();
    let _armed = fault_log::arm();
    let out = run();
    if std::env::var_os(FUZZ_LOG_ENV).is_some()
        && let Some(summary) = fault_log::take()
    {
        print_fault_summary(&summary);
    }
    out
}

/// Install (once per process) a panic hook that prints the fault summary of the
/// run armed on the panicking thread, on every panic and with or without
/// `CONSENSUS_FUZZ_LOG`, then calls the previous hook. Taking the summary
/// disarms it, so a run prints it at most once.
fn install_fault_summary_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let prev = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if let Some(summary) = fault_log::take() {
                print_fault_summary(&summary);
            }
            prev(info);
        }));
    });
}

/// Prints `summary` on standard error: one line of counts, with the clog counts
/// of a clogged run, then one line per kept event.
fn print_fault_summary(summary: &fault_log::Summary) {
    let (clog_changes, clog_held) = if clog::clogged_run() {
        (clog::log().len(), clog::held_messages())
    } else {
        (0, 0)
    };
    let mut text = format!(
        "fault summary: cuts={} scheduled={} heals={} relay_rejections={{partition={} withheld={}}} clog_changes={clog_changes} clog_held={clog_held} events={} dropped_events={}\n",
        summary.cuts,
        summary.scheduled,
        summary.heals,
        summary.partition_rejections,
        summary.withheld_rejections,
        summary.events.len(),
        summary.dropped_events,
    );
    for event in &summary.events {
        let _ = writeln!(text, "  {event:?}");
    }
    eprint!("{text}");
    #[cfg(test)]
    tests::FAULT_SUMMARIES.with_borrow_mut(|printed| printed.push(text));
}

pub fn fuzz<P: simplex::Simplex, M: FuzzMode, C: Coverage>(mut input: FuzzInput) {
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    if matches!(M::MODE, Mode::Byzzfuzz) {
        install_byzzfuzz_panic_hook();
    } else if matches!(M::MODE, Mode::MalloryContainer) {
        install_mallory_panic_hook();
    } else if matches!(M::MODE, Mode::Chaos | Mode::ChaosTwins) {
        install_chaos_panic_hook();
    } else if !matches!(M::MODE, Mode::TwinsMutator | Mode::TwinsCampaign) {
        // Twins modes print inside `run_twins`, after their input overrides.
        if matches!(M::MODE, Mode::FaultyNet) {
            // We run only fuzzing with network faults, populated later by the
            // chosen strategy.
            input.partition = Partition::Adaptive(Vec::new());
        }
        print_fuzz_input::<P>(M::MODE, &input);
    }

    let raw_bytes = input.raw_bytes.clone();
    let knobs = input.knobs;
    let congestion = input.congestion;
    let hetero = input.hetero;
    let channel_cut = input.channel_cut;
    let storage_io = input.storage_io;
    let fault_profile = input.fault_profile;
    // Test binaries run chaos episodes on parallel threads, and each writes
    // the process-global chaos log until the drain below.
    #[cfg(test)]
    let _episode = matches!(M::MODE, Mode::Chaos | Mode::ChaosTwins).then(chaos::episode_held);
    // A run that draws unclog bursts releases its clogs and drains its
    // receivers unpaced; the Standard, faulty-network and chaos inputs draw
    // them, and so does a Twins mutator input, whose runner holds no clogs.
    let run_result = clog::with_burst_release(congestion.unclog_burst(), || match M::MODE {
        Mode::Standard => panic::catch_unwind(panic::AssertUnwindSafe(|| {
            with_fault_summary(|| run::<P>(input, C::STATE, C::HAPPENS_BEFORE, true, None))
        })),
        Mode::FaultyNet => panic::catch_unwind(panic::AssertUnwindSafe(|| {
            with_fault_summary(|| run::<P>(input, C::STATE, C::HAPPENS_BEFORE, false, None))
        })),
        Mode::TwinsMutator => panic::catch_unwind(panic::AssertUnwindSafe(|| {
            run_with_twins_mutator::<P>(input, C::STATE, C::HAPPENS_BEFORE)
        })),
        Mode::TwinsCampaign => panic::catch_unwind(panic::AssertUnwindSafe(|| {
            run_with_twins_campaign::<P>(input, C::STATE, C::HAPPENS_BEFORE)
        })),
        Mode::Byzzfuzz => {
            panic::catch_unwind(panic::AssertUnwindSafe(|| byzzfuzz::run::<P>(input)))
        }
        Mode::MalloryContainer => panic::catch_unwind(panic::AssertUnwindSafe(|| {
            mallory::runner::run::<P>(input, mallory::runner::Chooser::Input)
        })),
        Mode::Chaos => {
            panic::catch_unwind(panic::AssertUnwindSafe(|| chaos::runner::run::<P>(input)))
        }
        Mode::ChaosTwins => {
            panic::catch_unwind(panic::AssertUnwindSafe(|| chaos::twins::run::<P>(input)))
        }
    });
    match run_result {
        Ok(()) => {
            // Drain the byzzfuzz log on success too so a *next* run (Byzzfuzz
            // or otherwise) starts clean. This is cheap when the log is empty.
            if matches!(M::MODE, Mode::Byzzfuzz) {
                let _ = byzzfuzz::log::take();
            }
            // Same for the separate Mallory log.
            if matches!(M::MODE, Mode::MalloryContainer) {
                let _ = mallory::log::take();
            }
            // And the separate chaos log (shared by chaos and chaos-twins).
            if matches!(M::MODE, Mode::Chaos | Mode::ChaosTwins) {
                let _ = chaos::log::take();
            }
        }
        Err(payload) => {
            eprintln!(
                "Panicked with raw_bytes: {raw_bytes:?} {knobs} {congestion} {hetero} {channel_cut} {storage_io} {fault_profile}"
            );
            // The ByzzFuzz decision log is dumped by the panic hook
            // installed in `install_byzzfuzz_panic_hook` (fires during the
            // panic itself, before unwinding reaches here). No work needed
            // in this arm.
            panic::resume_unwind(payload);
        }
    }
}

/// Fuzz the [`Chaos`] episode with every validator on a simulated machine of
/// its own: Kill and Reload crash the validator's host behind a crash barrier
/// that cuts its traffic in the simulated network, the runtime keeps all, part
/// or none of each write the crash finds unsynced under a torn plan drawn per
/// crash, and Start and Reload restart the host on that storage. The input,
/// the schedule, every fault the input arms and every check are those of
/// [`Chaos`]. See `chaos::hosts`.
pub fn fuzz_chaos_hosts<P: simplex::Simplex>(input: FuzzInput) {
    let _reach = reach::RunLog::start();
    install_chaos_panic_hook();
    let raw_bytes = input.raw_bytes.clone();
    let knobs = input.knobs;
    let congestion = input.congestion;
    let hetero = input.hetero;
    let channel_cut = input.channel_cut;
    let storage_io = input.storage_io;
    let fault_profile = input.fault_profile;
    // Test binaries run chaos episodes on parallel threads, and each writes
    // the process-global chaos log until the drain below.
    #[cfg(test)]
    let _episode = chaos::episode_held();
    let run_result = panic::catch_unwind(panic::AssertUnwindSafe(|| chaos::hosts::run::<P>(input)));
    match run_result {
        Ok(()) => {
            let _ = chaos::log::take();
        }
        Err(payload) => {
            eprintln!(
                "Panicked with raw_bytes: {raw_bytes:?} {knobs} {congestion} {hetero} {channel_cut} {storage_io} {fault_profile}"
            );
            panic::resume_unwind(payload);
        }
    }
}

/// Fuzz the Standard Simplex harness with the append-only recording reporter
/// and recording automaton.
///
/// Unlike [`fuzz`], this is an explicit opt-in used only by dedicated audit
/// targets. It runs the same basic and vote invariants as Standard mode, then
/// dispatches the additional audit invariants through [`invariants::check`].
/// A first raw byte divisible by 4 asks for rejected certification
/// ([`fuzz_audit_with`]).
pub fn fuzz_audit<P: simplex::Simplex>(input: FuzzInput) {
    let reject_cert = input.raw_bytes.first().is_some_and(|byte| byte % 4 == 0);
    fuzz_audit_with::<P>(input, reject_cert);
}

/// [`fuzz_audit`] with the rejected-certification choice given: when
/// `reject_cert` is set, the input certifies with [`CertifyChoice::Always`],
/// and the instantiation names a Byzantine-led view the run reaches
/// ([`simplex::Simplex::audit_rejection_view`]), every correct validator
/// rejects certification of that view.
pub fn fuzz_audit_with<P: simplex::Simplex>(mut input: FuzzInput, reject_cert: bool) {
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    // Rejected certification is sampled only for instantiations that expose a
    // statically known Byzantine-led view. General fuzz targets never receive
    // this override, so they cannot accidentally reject a correct proposer's
    // certifiable-by-construction payload. Under stable terms the view lies
    // inside the Byzantine leader's term, after its first view.
    arm_reject_cert::<P>(&mut input, reject_cert);
    print_fuzz_input::<P>(Mode::Standard, &input);

    let raw_bytes = input.raw_bytes.clone();
    let knobs = input.knobs;
    let congestion = input.congestion;
    let hetero = input.hetero;
    let channel_cut = input.channel_cut;
    let storage_io = input.storage_io;
    let fault_profile = input.fault_profile;
    let run_result = clog::with_burst_release(congestion.unclog_burst(), || {
        panic::catch_unwind(panic::AssertUnwindSafe(|| {
            let (_, rejected) = with_fault_summary(|| run_audited_standard_once::<P>(input));
            #[cfg(test)]
            tests::AUDIT_REJECTED.set(Some(rejected));
            #[cfg(not(test))]
            let _ = rejected;
        }))
    });
    if let Err(payload) = run_result {
        eprintln!(
            "Panicked with raw_bytes: {raw_bytes:?} {knobs} {congestion} {hetero} {channel_cut} {storage_io} {fault_profile}"
        );
        panic::resume_unwind(payload);
    }
}

/// The rejected certification of [`fuzz_audit_with`]: when `reject_cert` is
/// set, `input` certifies with [`CertifyChoice::Always`], and the instantiation
/// names a Byzantine-led view the run reaches
/// ([`simplex::Simplex::audit_rejection_view`]), every correct validator
/// rejects certification of that view.
pub(crate) fn arm_reject_cert<P: simplex::Simplex>(input: &mut FuzzInput, reject_cert: bool) {
    if input.certify == CertifyChoice::Always
        && reject_cert
        && let Some(view) = P::audit_rejection_view(
            input.configuration,
            P::effective_term_length(input.term_length),
        )
        && input.required_containers >= view.get()
    {
        input.certify = CertifyChoice::RejectView { view };
    }
}

/// Fuzz the audited Standard harness with four correct nodes while one selected
/// node omits every notarize vote and finalization certificate received from
/// the network.
///
/// The selected victim is the first raw input byte modulo the node count of
/// the forced four-node configuration ([`fuzz_audit_notarize_omission_with`]).
/// All non-notarize votes remain connected, as do notarization and
/// nullification certificates on both the certificate and resolver channels.
pub fn fuzz_audit_notarize_omission<P: simplex::Simplex>(mut input: FuzzInput) {
    let victim = forced_notarize_omission_victim(&mut input);
    fuzz_audit_notarize_omission_with::<P>(input, victim);
}

/// Forces the fields of the notarize-omission audit into `input`, then picks the
/// victim of [`fuzz_audit_notarize_omission`] from the forced four nodes.
fn forced_notarize_omission_victim(input: &mut FuzzInput) -> usize {
    force_notarize_omission(input);
    notarize_omission_victim(input)
}

/// [`fuzz_audit_notarize_omission`] with the omitting node given: node
/// `victim` modulo the node count of the forced four-node configuration.
pub fn fuzz_audit_notarize_omission_with<P: simplex::Simplex>(mut input: FuzzInput, victim: usize) {
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    force_notarize_omission(&mut input);
    let n = usize::try_from(input.configuration.n).expect("node count exceeds usize");
    let omission = NotarizeOmission::new(victim % n);
    #[cfg(test)]
    tests::OMISSION_VICTIM.set(Some(victim % n));

    print_fuzz_input::<P>(Mode::Standard, &input);
    let raw_bytes = input.raw_bytes.clone();
    let run_result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        with_fault_summary(|| {
            let _ = run_audited_standard_once_with::<P>(input, Some(omission.clone()), None);
            let incomplete = omission.incomplete().is_some();
            #[cfg(test)]
            let incomplete = incomplete || tests::OMISSION_INCOMPLETE.get();
            // A clog can keep the victim from receiving either kind before the
            // run ends, so a clogged run does not have to reach both.
            assert!(
                clog::clogged_run() || !incomplete,
                "omission model did not omit both notarize votes and finalization certificates"
            );
        })
    }));
    if let Err(payload) = run_result {
        eprintln!("Panicked with raw_bytes: {:?}", raw_bytes);
        panic::resume_unwind(payload);
    }
}

/// Fuzz a Twins harness while recording append-only activity and automaton
/// history for correct engines. Compromised twin halves retain the ordinary
/// summary Reporter and participate only in signer-filtered vote checks.
pub fn fuzz_twins_audit<P: simplex::Simplex, M: FuzzMode>(input: FuzzInput) {
    // A Twins mutator input carries `KnobsExt`, which applies the override.
    if M::MODE != Mode::TwinsMutator {
        reject_override("fuzz_twins_audit");
    }
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    let role = match M::MODE {
        Mode::TwinsMutator => TwinsRole::Mutator,
        Mode::TwinsCampaign => TwinsRole::Campaign,
        mode => panic!("fuzz_twins_audit requires a Twins mode, got {mode:?}"),
    };

    let raw_bytes = input.raw_bytes.clone();
    let (knobs, congestion, hetero, channel_cut) = (
        input.knobs,
        input.congestion,
        input.hetero,
        input.channel_cut,
    );
    let run_result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        let _ = run_twins::<P>(input, role, false, false, true, None, None);
    }));
    if let Err(payload) = run_result {
        eprintln!(
            "Panicked with raw_bytes: {raw_bytes:?} {knobs} {congestion} {hetero} {channel_cut}"
        );
        panic::resume_unwind(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbitrary::Unstructured;
    use commonware_consensus_fuzz_core::{
        DEFAULT_MAILBOX_SIZE, FUZZ_RUNTIME_TIMEOUT_FLOOR, HANDOFF_DECISIONS,
        MAX_REQUIRED_CONTAINERS, MAX_TERM_LENGTH, MIN_REQUIRED_CONTAINERS, N5F0C5, N5F1C4, N6F0C6,
        N6F1C5, NAMESPACE, QUIET_PAIR_MIN_CONTAINERS,
        congestion::{CongestionMode, Direction, Scope},
        fuzz_runtime_timeout,
        hetero::HeteroPlan,
        knobs::KnobPlan,
        strategy::StrategyChoice,
        utils::SetPartition,
    };
    use commonware_invariants::minifuzz;
    use commonware_macros::{test_group, test_traced};
    use commonware_utils::{NZU32, channel::ring, non_empty};
    use futures::FutureExt as _;

    const TEST_CONTAINERS: u64 = 1000;

    thread_local! {
        /// The progress target of each GST reached on this thread, in order.
        pub(super) static HEALS: std::cell::RefCell<Vec<u64>> =
            const { std::cell::RefCell::new(Vec::new()) };
        /// Makes the progress target of each later GST, and of each later
        /// connected run's wait, on this thread unreachable, as a run that
        /// cannot progress.
        pub(super) static UNREACHABLE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Keeps the fault budget of each later run on this thread from
        /// hearing that the gray failure of its fault profile healed, as a run
        /// that leaves the gray failure past its heal barrier.
        pub(super) static UNHEALED_GRAY: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Sets the views the lead-in of each later run on this thread waits
        /// for, in place of its draw.
        pub(super) static LEAD_IN: std::cell::Cell<Option<u64>> =
            const { std::cell::Cell::new(None) };
        /// Sets the fault phase of each later run on this thread, in place of
        /// its draw.
        pub(super) static FAULT_DURATION: std::cell::Cell<Option<Duration>> =
            const { std::cell::Cell::new(None) };
        /// Sets the stall timeout of each later Standard run on this thread, in
        /// place of its draw.
        pub(super) static STALL: std::cell::Cell<Option<Duration>> =
            const { std::cell::Cell::new(None) };
        /// Makes the omission target's final check on this thread fail, as a run
        /// whose victim did not omit both kinds.
        pub(super) static OMISSION_INCOMPLETE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Holds the post-prefix progress of the Twins campaign and checked
        /// mutator runs on this thread until this long after each run started,
        /// as a run whose honest quorum finishes late.
        pub(super) static POST_PREFIX_HOLD: std::cell::Cell<Option<Duration>> =
            const { std::cell::Cell::new(None) };
        /// The node that omitted in the last run of
        /// [`fuzz_audit_notarize_omission_with`] on this thread.
        pub(super) static OMISSION_VICTIM: std::cell::Cell<Option<usize>> =
            const { std::cell::Cell::new(None) };
        /// Whether an honest application rejected a certification in the last
        /// run of [`fuzz_audit_with`] on this thread.
        pub(super) static AUDIT_REJECTED: std::cell::Cell<Option<bool>> =
            const { std::cell::Cell::new(None) };
        /// Each fault summary printed on this thread, in order.
        pub(super) static FAULT_SUMMARIES: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
        /// Makes the honest-term tails of the runs on this thread wait for a
        /// view no run reaches, as a run whose nodes stop finalizing after the
        /// sync point without a nullification.
        pub(super) static TAIL_UNREACHABLE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Cuts every link of each later Standard run on this thread for this
        /// long, from the first advance of its first reporter's finalized view
        /// after its heal (see [`plant_outage`]).
        pub(super) static POST_HEAL_OUTAGE: std::cell::Cell<Option<Duration>> =
            const { std::cell::Cell::new(None) };
        /// Makes the next audited run on this thread report an unverifiable
        /// accusation through its first observer, the faulty slot's normal engine.
        pub(super) static FORGED_OBSERVER_ACCUSATION: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Makes the next standard or audited run on this thread deliver no block
        /// of its first honest participant to another participant.
        pub(super) static WITHHOLD_HONEST_BLOCKS: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Makes the next standard run on this thread send one malformed vote from
        /// its second honest participant to its first.
        pub(super) static MALFORMED_HONEST_VOTE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Makes the next [`check_honest_blocks`] on this thread first block the
        /// second honest participant by the first, as their engines' blockers would.
        /// Makes the next Standard run on this thread re-register, once it has
        /// waited, the vote channel of its last participant: the registration
        /// closes the receiver its honest engine reads.
        pub(super) static CLOSE_VOTE_CHANNEL: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Makes the next Standard run on this thread plant, after its vote
        /// checks, a notarize vote of its last participant for a view it never
        /// entered, in that participant's own log.
        pub(super) static PLANT_UNENTERED_VOTE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        pub(super) static PLANT_HONEST_BLOCK: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Makes the next invalid-committee audited run on this thread report,
        /// through its last honest recorder, two notarize votes its own
        /// participant signed for one view (see [`plant_honest_local`]).
        pub(super) static PLANT_HONEST_EQUIVOCATION: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Makes the next invalid-committee audited run on this thread report,
        /// through its last honest recorder, a notarization whose certificate
        /// does not verify for its proposal (see [`plant_honest_local`]).
        pub(super) static PLANT_CORRUPT_CERTIFICATE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// The leader of each term start the last valid audited run on this thread
        /// recorded, as a participant index.
        pub(super) static AUDITED_LEADERS: std::cell::Cell<BTreeMap<u64, usize>> =
            const { std::cell::Cell::new(BTreeMap::new()) };
    }

    /// Reports a conflicting notarize signed under another namespace through
    /// `observer`, once, when [`FORGED_OBSERVER_ACCUSATION`] is set.
    pub(super) fn forge_observer_accusation<P, R>(
        context: &mut deterministic::Context,
        observer: &mut R,
    ) where
        P: simplex::Simplex,
        R: commonware_consensus::Reporter<
                Activity = commonware_consensus::simplex::types::Activity<P::Scheme, Sha256Digest>,
            >,
    {
        if FORGED_OBSERVER_ACCUSATION.take() {
            forge_accusation::<P, R>(context, observer, 1);
        }
    }

    /// Reports through `reporter` a conflicting notarize naming `signer`, signed
    /// under another namespace, so the reporter cannot verify it.
    pub(crate) fn forge_accusation<P, R>(
        context: &mut deterministic::Context,
        reporter: &mut R,
        signer: usize,
    ) where
        P: simplex::Simplex,
        R: commonware_consensus::Reporter<
                Activity = commonware_consensus::simplex::types::Activity<P::Scheme, Sha256Digest>,
            >,
    {
        use commonware_consensus::{
            simplex::types::{Activity, ConflictingNotarize, Notarize, Proposal},
            types::Round,
        };
        let (_, forged) = P::setup(context, b"forged", 4);
        let proposal = |byte| {
            Proposal::new(
                Round::new(Epoch::new(EPOCH), View::new(5)),
                View::new(4),
                Sha256Digest::from([byte; 32]),
            )
        };
        let fault = ConflictingNotarize::new(
            Notarize::sign(&forged[signer], proposal(0xA)).unwrap(),
            Notarize::sign(&forged[signer], proposal(0xB)).unwrap(),
        );
        let _ = reporter.report(Activity::ConflictingNotarize(fault));
    }

    /// Places the filter of [`WITHHOLD_HONEST_BLOCKS`], once.
    pub(super) fn withhold_honest_blocks<K: Array>(
        relay: &block_relay::Relay<K>,
        participants: &[K],
        faults: u32,
    ) {
        if WITHHOLD_HONEST_BLOCKS.take() {
            let leader = participants[faults as usize].clone();
            relay.set_filter(move |sender, _, recipient, _, _, _| {
                sender != &leader || recipient == &leader
            });
        }
    }

    /// Places the fault of [`PLANT_HONEST_EQUIVOCATION`] or
    /// [`PLANT_CORRUPT_CERTIFICATE`], once, in the last of the honest
    /// `recordings`: two notarize votes its own participant signed for view
    /// 1,000,000, or a notarization of that view that every participant signed,
    /// with its payload replaced after assembly.
    pub(super) fn plant_honest_local<P: simplex::Simplex>(
        schemes: &[P::Scheme],
        recordings: &[RecordingReporter<
            deterministic::Context,
            P::Scheme,
            P::Elector,
            Sha256Digest,
        >],
    ) {
        use commonware_consensus::{
            Reporter as _,
            simplex::types::{Activity, Notarize, Proposal},
            types::Round,
        };
        let Some(reporter) = recordings.last() else {
            return;
        };
        let mut reporter = reporter.clone();
        if PLANT_HONEST_EQUIVOCATION.take() {
            let me = usize::from(reporter.me().expect("an honest engine signs"));
            let view = 1_000_000;
            for payload in [0x5e, 0x5f] {
                let proposal = Proposal::new(
                    Round::new(Epoch::new(EPOCH), View::new(view)),
                    View::new(view - 1),
                    Sha256Digest::from([payload; 32]),
                );
                let vote = Notarize::sign(&schemes[me], proposal).expect("an honest engine signs");
                let _ = reporter.report(Activity::Notarize(vote));
            }
        }
        if PLANT_CORRUPT_CERTIFICATE.take() {
            let view = 1_000_000;
            let proposal = Proposal::new(
                Round::new(Epoch::new(EPOCH), View::new(view)),
                View::new(view - 1),
                Sha256Digest::from([0x5e; 32]),
            );
            let votes: Vec<_> = schemes
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal.clone()).expect("a scheme signs"))
                .collect();
            let mut corrupt = commonware_consensus::simplex::types::Notarization::from_notarizes(
                &schemes[0],
                commonware_utils::non_empty![@votes.iter()],
                &Sequential,
            )
            .expect("every participant assembles a notarization");
            corrupt.proposal.payload = Sha256Digest::from([0xc0; 32]);
            let _ = reporter.report(Activity::Notarization(corrupt));
        }
    }

    /// Places the block of [`PLANT_HONEST_BLOCK`], once: the lowest participant
    /// index not in `byzantine` blocks the next such index.
    pub(super) fn plant_block<K: Array>(
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
        byzantine: &HashSet<usize>,
    ) {
        if !PLANT_HONEST_BLOCK.take() {
            return;
        }
        let mut honest = (0..participants.len()).filter(|index| !byzantine.contains(index));
        let (by, of) = (honest.next(), honest.next());
        let (Some(by), Some(of)) = (by, of) else {
            return;
        };
        let mut control = oracle.control(participants[by].clone());
        #[allow(clippy::disallowed_methods, reason = "a planted fault")]
        let _ = commonware_p2p::Blocker::block(&mut control, participants[of].clone());
    }

    /// Closes the vote channel of [`CLOSE_VOTE_CHANNEL`], once, and gives the
    /// engine that read it time to stop.
    pub(super) async fn close_vote_channel<K: Array>(
        context: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
    ) {
        if !CLOSE_VOTE_CHANNEL.take() {
            return;
        }
        let last = participants.last().expect("a run has participants");
        close_vote_channel_of(context, oracle, last).await;
    }

    /// Closes the vote channel of `participant`, so the engine that reads it
    /// returns on its own, and gives that engine time to stop.
    pub(super) async fn close_vote_channel_of<K: Array>(
        context: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        participant: &K,
    ) {
        let quota = commonware_runtime::Quota::per_second(std::num::NonZeroU32::MAX);
        let _ = oracle.control(participant.clone()).register(0, quota).await;
        context.sleep(Duration::from_millis(10)).await;
    }

    /// Places the vote of [`PLANT_UNENTERED_VOTE`], once, signed with the
    /// participant's own key.
    pub(super) fn plant_unentered_vote<P: simplex::Simplex>(
        schemes: &[P::Scheme],
        recordings: &[RecordingReporter<
            deterministic::Context,
            P::Scheme,
            P::Elector,
            Sha256Digest,
        >],
    ) {
        use commonware_consensus::{
            Reporter as _,
            simplex::types::{Activity, Notarize, Proposal},
            types::Round,
        };
        if !PLANT_UNENTERED_VOTE.take() {
            return;
        }
        let mut reporter = recordings.last().expect("a run has honest engines").clone();
        let me = usize::from(reporter.me().expect("an honest engine signs"));
        let view = 1_000_000;
        let proposal = Proposal::new(
            Round::new(Epoch::new(EPOCH), View::new(view)),
            View::new(view - 1),
            Sha256Digest::from([0x5e; 32]),
        );
        let vote = Notarize::sign(&schemes[me], proposal).expect("an honest engine signs");
        let _ = reporter.report(Activity::Notarize(vote));
    }

    /// A live control of the history checks of the standard driver, whose logs
    /// hold activities only: after its vote checks, an honest participant's own
    /// log holds a notarize vote for a view it never entered.
    #[test]
    fn an_unentered_vote_fails_a_standard_run() {
        PLANT_UNENTERED_VOTE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            standard(test_input(SEED, MIN_REQUIRED_CONTAINERS, TermLength::ONE))
        }));
        PLANT_UNENTERED_VOTE.set(false);
        let payload = result.expect_err("a vote without entry must fail the run");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.starts_with("Invariant violation: local notarize without entry evidence"),
            "{message}"
        );
    }

    /// A live control of the engine check of the standard driver: once the run
    /// has waited, the vote channel of an honest participant closes, so its
    /// engine returns while the run still holds it.
    #[test]
    fn an_engine_that_returns_fails_a_standard_run() {
        CLOSE_VOTE_CHANNEL.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            standard(test_input(SEED, MIN_REQUIRED_CONTAINERS, TermLength::ONE))
        }));
        CLOSE_VOTE_CHANNEL.set(false);
        let payload = result.expect_err("an engine that returned must fail the run");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.starts_with(invariants::ENGINE_RETURNED),
            "{message}"
        );
    }

    /// The panic message of `run` with [`PLANT_HONEST_BLOCK`] set.
    fn planted_block_failure(run: impl FnOnce()) -> String {
        PLANT_HONEST_BLOCK.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(run));
        PLANT_HONEST_BLOCK.set(false);
        let payload = result.expect_err("a run with a planted block of an honest peer must panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    }

    /// The tail target of [`wait_honest_terms`], or one no run reaches while
    /// [`TAIL_UNREACHABLE`] is set.
    pub(super) fn tail_unreachable_or(target: u64) -> u64 {
        if TAIL_UNREACHABLE.get() {
            u64::MAX
        } else {
            target
        }
    }

    /// `target`, or one no run reaches while [`UNREACHABLE`] is set.
    pub(super) fn unreachable_or(target: u64) -> u64 {
        if UNREACHABLE.get() { u64::MAX } else { target }
    }

    /// Ends the fault phase `phase` as [`progress::run_three_phase`] does for a
    /// run in `mode`: its pre-heal steps ([`end_fault_phase`]), the heal to
    /// `baseline` ([`progress::heal`]), [`Healing::settle`] over the reporters'
    /// nodes, and [`Healing::read`] with a target of at least
    /// `required_containers`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn heal_phase<K, R>(
        context: &deterministic::Context,
        phase: FaultPhase<K>,
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
        baseline: &BaselineTopology,
        healed: &AtomicBool,
        mode: HealMode,
        required_containers: u64,
        reporters: &mut [(K, R)],
    ) -> Heal
    where
        K: Array,
        R: Monitor<Index = View>,
    {
        let healing = end_fault_phase(context, phase, oracle, participants, healed).await;
        progress::heal(oracle, participants, baseline, mode).await;
        let honest: Vec<K> = reporters.iter().map(|(key, _)| key.clone()).collect();
        healing.settle(context, &honest, mode).await;
        healing.read(context, required_containers, reporters).await
    }

    /// `metrics` with the tracked-rounds gauge of the first engine of
    /// `engines` that restarted since its start, one whose audit log holds
    /// events of an earlier incarnation, read as
    /// [`invariants::TRACKED_BEYOND_RETENTION`] rounds
    /// ([`invariants::Plant::TrackedBeyondRetention`]).
    pub(super) fn tracked_beyond_retention<P, EC>(
        metrics: String,
        engines: &[MeasuredEngine<P, EC>],
    ) -> String
    where
        P: simplex::Simplex,
        EC: ElectorConfig<P::Scheme>,
    {
        let Some((node, _)) = engines.iter().find(|(_, recorder)| {
            let audit = recorder.audit();
            audit.current_incarnation_events().len() < audit.len()
        }) else {
            return metrics;
        };
        let label = node.to_string();
        metrics
            .lines()
            .map(|line| match line.rsplit_once(' ') {
                Some((series, _))
                    if series.contains(state_bounds::TRACKED_VIEWS) && series.contains(&label) =>
                {
                    format!("{series} {}", invariants::TRACKED_BEYOND_RETENTION)
                }
                _ => line.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Plants the outage of [`POST_HEAL_OUTAGE`], when it is set, in a run healed
    /// at `heal`: once the finalized view of the first of `reporters` advances,
    /// every link among `participants` is cut for the outage's length, then the
    /// `baseline` links come back.
    pub(super) async fn plant_outage<K, R>(
        context: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
        baseline: &BaselineTopology,
        heal: Option<&Heal>,
        reporters: &mut [(K, R)],
    ) where
        K: Array,
        R: Monitor<Index = View>,
    {
        let (Some(outage), Some(_)) = (POST_HEAL_OUTAGE.get(), heal) else {
            return;
        };
        let (start, mut monitor) = reporters[0].1.subscribe().await;
        let oracle = oracle.clone();
        let participants = participants.to_vec();
        let baseline = baseline.clone();
        context.child("outage").spawn(move |context| async move {
            while monitor.recv().await.expect("event missing") <= start {}
            let cut = SetPartition::isolated_all(participants.len());
            apply_partition_over_topology(&oracle, &participants, &baseline, Some(&cut)).await;
            context.sleep(outage).await;
            apply_partition_over_topology(&oracle, &participants, &baseline, None).await;
        });
    }

    const PROPERTY_TEST_CONTAINERS: u64 = 30;
    const TERM_LENGTH_BOUNDARIES: [TermLength; 2] = [TermLength::ONE, TermLength::new(NZU32!(5))];
    pub(crate) const SEED: u64 = 0;

    /// The deadline must outlast the costliest workload the sampler can draw.
    /// A twins campaign under stable leaders was measured at ~12s of simulated
    /// time per demanded finalization, so widening any sampled bound without
    /// revisiting the per-unit budgets must fail here rather than in the fuzzer.
    #[test]
    fn fuzz_runtime_timeout_covers_worst_sampled_workload() {
        assert_eq!(
            fuzz_runtime_timeout(MIN_REQUIRED_CONTAINERS, 0),
            FUZZ_RUNTIME_TIMEOUT_FLOOR
        );

        let prefix_views = twins_prefix_views(
            MAX_REQUIRED_CONTAINERS,
            TermLength::new(NZU32!(MAX_TERM_LENGTH)),
        );
        let worst = fuzz_runtime_timeout(MAX_REQUIRED_CONTAINERS, prefix_views);
        assert!(
            worst > FUZZ_RUNTIME_TIMEOUT_FLOOR,
            "per-workload scaling never engages inside the sampled input space"
        );
        assert!(
            worst >= Duration::from_secs(12) * MAX_REQUIRED_CONTAINERS as u32,
            "{worst:?} is below the measured cost of {MAX_REQUIRED_CONTAINERS} finalizations"
        );
    }

    /// A run on seven validators with two Byzantine ones records
    /// [`STORAGE_IO_RESTART`] exactly when its storage plan or the plan of its
    /// second victim ([`StorageIoPlan::draw_second`]) fails restarts, on every
    /// tape of one repeated byte, under a first plan of I/O errors and one of
    /// I/O errors on restart. Under the first, the tapes draw both a second
    /// plan that fails restarts and one that does not.
    ///
    /// [`StorageIoPlan::draw_second`]: commonware_consensus_fuzz_core::storage_io::StorageIoPlan::draw_second
    #[test]
    fn the_restart_label_follows_both_storage_plans() {
        use commonware_consensus_fuzz_core::storage_io::{
            StorageIoExt, StorageIoMode, StorageIoPlan,
        };
        for (raw, outcomes) in [
            ([4 | (6 << 3), 2 | (1 << 3)], [false, true].as_slice()),
            ([7, 2 | (1 << 3)], [true].as_slice()),
        ] {
            let mut input = audit_input();
            input.configuration = commonware_consensus_fuzz_core::N7F2C5;
            input.storage_io = StorageIoExt { raw }.resolve();
            let mut seen = std::collections::BTreeSet::new();
            for seed in 0..=u8::MAX {
                input.tape = vec![seed; 16];
                let restarts = |plan: &StorageIoPlan| plan.mode == StorageIoMode::IoErrorOnRestart;
                let expected = restarts(&input.storage_io)
                    || input
                        .storage_io
                        .draw_second(7, 2, &input.tape)
                        .is_some_and(|(_, plan)| restarts(&plan));
                reach::reset();
                record_run_modes(&input, input.term_length);
                let labels = reach::snapshot();
                reach::reset();
                assert_eq!(
                    labels.contains_key(STORAGE_IO_RESTART),
                    expected,
                    "{} with tape byte {seed}",
                    input.storage_io
                );
                seen.insert(expected);
            }
            assert_eq!(
                seen.into_iter().collect::<Vec<_>>(),
                outcomes,
                "{}",
                input.storage_io
            );
        }
    }

    fn audit_input() -> FuzzInput {
        FuzzInput {
            tape: Vec::new(),
            raw_bytes: 0u64.to_be_bytes().to_vec(),
            required_containers: MIN_REQUIRED_CONTAINERS,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            slow_certifiers: false,
            handoff: Handoff::Wait,
            degraded_network: false,
            degraded_victim: N4F0C4.n as usize - 1,
            configuration: N4F0C4,
            partition: Partition::Connected,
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

    /// A quiet input with term length 5, optimistic views 2 and the slow-pair bit.
    fn quiet_slow_pair_input() -> FuzzInput {
        FuzzInput {
            term_length: TermLength::new(NZU32!(5)),
            optimistic_views: ViewDelta::new(2),
            slow_certifiers: true,
            required_containers: 30,
            raw_bytes: vec![],
            ..audit_input()
        }
    }

    #[test]
    fn quiet_run_needs_every_condition() {
        let quiet = quiet_slow_pair_input();
        assert!(quiet_run(&quiet, false));

        let broken = [
            FuzzInput {
                configuration: N4F1C3,
                ..quiet.clone()
            },
            FuzzInput {
                partition: Partition::Static(SetPartition::n4(5)),
                ..quiet.clone()
            },
            FuzzInput {
                degraded_network: true,
                ..quiet.clone()
            },
            FuzzInput {
                certify: CertifyChoice::SingleCancel { target_idx: 1 },
                ..quiet.clone()
            },
            FuzzInput {
                block_filter: BlockFilterChoice::DropRecipient {
                    view: View::new(1),
                    target_idx: 1,
                },
                ..quiet.clone()
            },
        ];
        for (case, input) in broken.iter().enumerate() {
            assert!(!quiet_run(input, false), "case {case} is not quiet");
            assert!(!slow_pair(input, false), "case {case} has no slow pair");
        }
        assert!(
            !quiet_run(&quiet, true),
            "a trusted continuation is not quiet"
        );
        assert!(!slow_pair(&quiet, true));
    }

    #[test]
    fn slow_pair_follows_the_slow_certifiers_bit() {
        let on = quiet_slow_pair_input();
        assert!(slow_pair(&on, false));
        let off = FuzzInput {
            slow_certifiers: false,
            ..on
        };
        assert!(quiet_run(&off, false));
        assert!(!slow_pair(&off, false));
    }

    #[test]
    fn startup_view_is_the_first_view_of_the_second_term() {
        assert_eq!(startup_view(TermLength::ONE), 2);
        assert_eq!(startup_view(TermLength::new(NZU32!(2))), 3);
        assert_eq!(startup_view(TermLength::new(NZU32!(5))), 6);
    }

    /// The configuration selector of the standard input picks `N4F1C3` for
    /// 12 of its 16 values, `N5F1C4` and `N6F1C5` for one each, the quiet pair
    /// for one and plain `N4F0C4` for the last, whatever the other extensions
    /// hold. The quiet pair is a quiet run with a slow pair; plain `N4F0C4`
    /// keeps its slow-certifier bit.
    #[test]
    fn configuration_draw_selects_the_quiet_pair_band() {
        use commonware_consensus_fuzz_core::framing::{FramedInput, catalog::Standard};
        use rand::Rng as _;

        fn decode(bytes: &[u8]) -> FuzzInput {
            <FuzzInput as arbitrary::Arbitrary>::arbitrary(&mut Unstructured::new(bytes)).unwrap()
        }
        assert_eq!(decode(&[]).configuration, N4F1C3);
        let mut rng = commonware_utils::test_rng();
        for _ in 0..256 {
            let mut bytes = vec![0u8; 32];
            rng.fill_bytes(&mut bytes);
            let drawn = FramedInput::<Standard>::decode(&bytes);
            for selector in 0..=15u8 {
                let mut framed = drawn.clone();
                framed.extensions.2.configuration = selector;
                let input = decode(&framed.encode());
                match selector {
                    14 => {
                        assert_eq!(input.configuration, N4F0C4, "{framed:?}");
                        assert_eq!(input.partition, Partition::Connected, "{framed:?}");
                        assert_eq!(input.certify, CertifyChoice::Always, "{framed:?}");
                        assert_eq!(input.block_filter, BlockFilterChoice::None, "{framed:?}");
                        assert!(input.slow_certifiers, "{framed:?}");
                        assert!(input.optimistic_views.get() >= 1, "{framed:?}");
                        assert!(
                            input.required_containers >= QUIET_PAIR_MIN_CONTAINERS,
                            "{framed:?}"
                        );
                        if input.term_length.get() == 1 {
                            assert_eq!(input.handoff, Handoff::Vote(()), "{framed:?}");
                        }
                        assert!(quiet_run(&input, false) && slow_pair(&input, false));
                    }
                    15 => {
                        assert_eq!(input.configuration, N4F0C4, "{framed:?}");
                        assert_eq!(
                            input.slow_certifiers, framed.extensions.2.slow_certifiers,
                            "{framed:?}"
                        );
                    }
                    12 => assert_eq!(input.configuration, N5F1C4, "{framed:?}"),
                    13 => assert_eq!(input.configuration, N6F1C5, "{framed:?}"),
                    _ => assert_eq!(input.configuration, N4F1C3, "{framed:?}"),
                }
            }
        }
    }

    #[test]
    fn warn_trace_collection_does_not_perturb_standard_run() {
        let input = audit_input();

        let unwrapped = run_standard_once::<simplex::SimplexCertificateMock>(
            input.clone(),
            false,
            true,
            false,
            None,
            None,
        )
        .expect("valid connected run should produce audit data");
        let wrapped = run_with_warn_trace_collection(|_| {
            run_standard_once::<simplex::SimplexCertificateMock>(
                input, false, true, false, None, None,
            )
        })
        .expect("valid connected run should produce audit data");

        assert_eq!(unwrapped.auditor_state, wrapped.auditor_state);
        assert_eq!(unwrapped.reporter_states, wrapped.reporter_states);
    }

    #[cfg(feature = "mocks")]
    #[test]
    fn audited_standard_checks_certificate_mock() {
        assert!(run_audited_standard_once::<simplex::SimplexCertificateMock>(audit_input()).0);
    }

    #[test]
    fn audited_standard_progress_wait_accepts_normal_input() {
        assert!(run_audited_standard_once::<simplex::SimplexCertificateMock>(audit_input()).0);
    }

    /// Finalizations the threshold VRF runs wait for. Real BLS signing makes each
    /// one cost far more than with the certificate mock.
    const VRF_CONTAINERS: u64 = 3;

    /// A connected run with a Disrupter that waits for eight finalizations under
    /// threshold VRF leader election. Inside the run, every retained certificate
    /// must derive the leader the engines named.
    #[test]
    fn threshold_vrf_runs_eight_finalizations() {
        fuzz_audit::<SimplexBls12381ThresholdVrf>(test_input(SEED, 8, TermLength::ONE));
    }

    /// The threshold VRF variant runs one-view terms with no lookahead whatever the
    /// input draws, and its certificate-driven elector never pipelines a
    /// `Handoff::Vote` handoff.
    #[test]
    fn threshold_vrf_runs_drawn_terms_lookahead_and_vote_handoffs() {
        fuzz_audit::<SimplexBls12381ThresholdVrf>(FuzzInput {
            configuration: N4F0C4,
            optimistic_views: ViewDelta::new(2),
            handoff: Handoff::Vote(()),
            ..test_input(SEED, VRF_CONTAINERS, TermLength::new(NZU32!(5)))
        });
    }

    /// A static cut, healed at GST, under threshold VRF leader election.
    #[test]
    fn threshold_vrf_runs_a_static_cut() {
        fuzz_audit::<SimplexBls12381ThresholdVrf>(FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, VRF_CONTAINERS, TermLength::ONE)
        });
    }

    /// Both Twins roles and a Chaos episode run under threshold VRF leader
    /// election, over stable terms with lookahead and a `Vote` handoff too (a
    /// no-panic smoke of the VRF targets' runners).
    #[test_group("slow")]
    #[test]
    fn threshold_vrf_runs_twins_and_chaos() {
        let stable = FuzzInput {
            optimistic_views: ViewDelta::new(2),
            handoff: Handoff::Vote(()),
            ..test_input(SEED, VRF_CONTAINERS, TermLength::new(NZU32!(3)))
        };
        for input in [test_input(SEED, VRF_CONTAINERS, TermLength::ONE), stable] {
            for role in [TwinsRole::Mutator, TwinsRole::Campaign] {
                let _ = run_twins::<SimplexBls12381ThresholdVrf>(
                    input.clone(),
                    role,
                    false,
                    false,
                    false,
                    None,
                    None,
                );
            }
            chaos::runner::run::<SimplexBls12381ThresholdVrf>(input);
        }
    }

    /// A connected and a cut audited threshold VRF run each end in the same state,
    /// with the same leaders, when they run again.
    #[test]
    fn threshold_vrf_audited_runs_are_reproducible() {
        let connected = test_input(SEED, VRF_CONTAINERS, TermLength::ONE);
        let cut = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..connected.clone()
        };
        let run = |input: FuzzInput| {
            let run =
                run_audited_standard_once_with::<SimplexBls12381ThresholdVrf>(input, None, None);
            (run.valid, run.auditor, run.end, AUDITED_LEADERS.take())
        };
        for input in [connected, cut] {
            assert_eq!(run(input.clone()), run(input));
        }
    }

    #[test]
    fn gst_draw_covers_every_second_of_both_bands() {
        let drawn: std::collections::BTreeSet<u64> = (0u64..2_000)
            .map(|seed| gst_after(&seed.to_be_bytes()).as_secs())
            .collect();
        let bands = (1..=SHORT_GST_MAX.as_secs())
            .chain(LONG_GST_MIN.as_secs()..=SIMPLEX_GST_MAX.as_secs())
            .collect();
        assert_eq!(drawn, bands);
        assert_eq!(gst_after(b"same input"), gst_after(b"same input"));
    }

    /// The default engine timers keep their margins, and the long band of the
    /// fault phase outlasts each of them: the nullify retry (the certification
    /// timeout and `timeout_retry`), the skip timeout and the longest stall
    /// timeout.
    #[test]
    fn long_fault_phases_outlast_the_default_timers() {
        let engine = EngineSettings::default();
        let SkipPolicy::Enabled { timeout: skip, .. } = engine.skip else {
            panic!("default engines skip the views of inactive leaders");
        };
        assert!(STANDARD_CERTIFICATION_TIMEOUT > STANDARD_LEADER_TIMEOUT);
        assert!(skip > STANDARD_CERTIFICATION_TIMEOUT.max(engine.timeout_retry));
        assert!(simplex::DEFAULT_STALL_TIMEOUT > STANDARD_CERTIFICATION_TIMEOUT);
        for timer in [
            STANDARD_CERTIFICATION_TIMEOUT + engine.timeout_retry,
            skip,
            simplex::DEFAULT_STALL_TIMEOUT,
        ] {
            assert!(LONG_GST_MIN > timer, "{LONG_GST_MIN:?} <= {timer:?}");
        }
        assert!(SHORT_GST_MAX < LONG_GST_MIN && LONG_GST_MIN <= SIMPLEX_GST_MAX);
    }

    /// Runs `run` with `key` set to `value`; the earlier setting comes back when
    /// `run` returns or unwinds.
    fn with_set<T: Copy + 'static, R>(
        key: &'static std::thread::LocalKey<std::cell::Cell<T>>,
        value: T,
        run: impl FnOnce() -> R,
    ) -> R {
        struct Restore<T: Copy + 'static>(&'static std::thread::LocalKey<std::cell::Cell<T>>, T);
        impl<T: Copy + 'static> Drop for Restore<T> {
            fn drop(&mut self) {
                self.0.set(self.1);
            }
        }
        let _restore = Restore(key, key.replace(value));
        run()
    }

    /// A Standard run of four honest nodes on default knobs under the static
    /// cut `blocks`, single-node blocks of it isolated until GST.
    fn timer_input(blocks: &[u8], term_length: TermLength) -> FuzzInput {
        FuzzInput {
            configuration: N4F0C4,
            partition: Partition::Static(SetPartition::from_blocks(blocks)),
            optimistic_views: ViewDelta::zero(),
            sizes_enable: false,
            ..test_input(SEED, 3, term_length)
        }
    }

    /// The timers the engines of a Standard run of `input` took by its GST, as
    /// the run records them ([`timers::record_before_gst`]): its lead-in ends at
    /// once, its fault phase lasts [`LONG_GST_MIN`] and, with `stall`, its
    /// engines take that stall timeout.
    fn timers_before_gst(input: FuzzInput, stall: Option<Duration>) -> timers::Timers {
        reach::reset();
        with_lead_in(0, || {
            with_set(&FAULT_DURATION, Some(LONG_GST_MIN), || {
                with_set(&STALL, stall, || {
                    run_standard_once::<SimplexCertificateMock>(
                        input, false, false, false, None, None,
                    )
                })
            })
        });
        let timers = timers::Timers {
            retries: reach::count(timers::RETRY_BEFORE_GST),
            skips: reach::count(timers::SKIP_BEFORE_GST),
            stalls: reach::count(timers::STALL_BEFORE_GST),
        };
        reach::reset();
        timers
    }

    /// A cut into two halves leaves no quorum: every node nullifies its view
    /// and retries the nullify `timeout_retry` later, before a long fault
    /// phase ends.
    #[test]
    fn a_long_fault_phase_reaches_the_nullify_retry() {
        let timers = timers_before_gst(timer_input(&[0, 0, 1, 1], TermLength::ONE), None);
        assert!(timers.retries > 0, "{timers:?}");
    }

    /// A cut that isolates one node leaves the others a quorum: once that
    /// node's leader has been silent for the skip timeout, the others skip its
    /// views on entry, before a long fault phase ends.
    #[test]
    fn a_long_fault_phase_reaches_the_skip_timeout() {
        let timers = timers_before_gst(timer_input(&[0, 0, 0, 1], TermLength::ONE), None);
        assert!(timers.skips > 0, "{timers:?}");
    }

    /// A stable term whose views certify without a finalization. The leader of
    /// the first term, the node after it that never answers a certification
    /// and one more node are cut from the fourth, so the leader and that one
    /// more node certify view 1 and enter view 2, whose proposal only they vote
    /// for, and no view gathers a quorum of finalize votes. The stall timeout,
    /// counted from view 1, the oldest unfinalized view of the term, fires
    /// before view 2's certification timeout and before a long fault phase
    /// ends. The test uses the lower bound of the stall timeouts the runners
    /// draw under the default engine knobs (`STALL_TIMEOUT_MS`), not the 12 s
    /// `DEFAULT_STALL_TIMEOUT`: in a static partition the certification timeout
    /// nullifies the term's view long before a 12 s stall is due, so this test
    /// does not exercise a 12 s stall.
    #[test]
    fn a_long_fault_phase_reaches_the_stall_timeout() {
        use commonware_cryptography::{Signer as _, ed25519};
        let term_length = TermLength::new(NZU32!(2));
        let participants = commonware_utils::ordered::Set::try_from(
            (0..4u64)
                .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                .collect::<Vec<_>>(),
        )
        .expect("distinct keys");
        let elector = <<SimplexCertificateMock as simplex::Simplex>::Elector as ElectorConfig<
            <SimplexCertificateMock as simplex::Simplex>::Scheme,
        >>::build(
            <SimplexCertificateMock as simplex::Simplex>::elector(term_length, ViewDelta::zero()),
            &participants,
        );
        let leader = usize::from(elector.elect(Round::new(Epoch::new(EPOCH), View::new(1)), ()));
        let pending = (leader + 1) % 4;
        let mut blocks = [0; 4];
        blocks[(leader + 2) % 4] = 1;
        let input = FuzzInput {
            certify: CertifyChoice::SinglePending {
                target_idx: u8::try_from(pending).expect("four nodes"),
            },
            ..timer_input(&blocks, term_length)
        };
        let shortest = Duration::from_millis(*simplex::STALL_TIMEOUT_MS.start());
        let timers = timers_before_gst(input, Some(shortest));
        assert!(timers.stalls > 0, "{timers:?}");
    }

    /// When the GST of a run of `input` falls, counted from the start of its
    /// runtime: no earlier than its fault phase (a lead-in that ends at once)
    /// and no later than its latest GST.
    fn gst_range(input: &FuzzInput) -> (Duration, Duration) {
        let schedule = fault_schedule(input, false).expect("a run with a network fault");
        (schedule.fault_duration, schedule.latest_gst())
    }

    /// The lead-in draw covers 0 to its most views, reads the tape through its
    /// own tag, and gives the empty tape none.
    #[test]
    fn lead_in_draw_covers_every_count() {
        let drawn: std::collections::BTreeSet<u64> = (0u64..2_000)
            .map(|seed| lead_in_blocks(&seed.to_be_bytes()))
            .collect();
        assert_eq!(drawn, (0..=MAX_LEAD_IN_BLOCKS).collect());
        assert_eq!(lead_in_blocks(&[]), 0);
        assert_eq!(lead_in_blocks(b"same input"), lead_in_blocks(b"same input"));
    }

    /// The lead-in's tag differs from every other tag mixed into a stream of
    /// the input's bytes: each wrapper's and target's own, each fault-envelope
    /// axis as its plan's decoder reads it (the axis tag XOR the plan's tag), and
    /// no tag (the inner decoder and the runtime tape).
    #[test]
    fn lead_in_tag_differs_from_every_other_tag() {
        use commonware_consensus_fuzz_core::fault_envelope::{
            AXES_TAG, CLOG_TAG, CRASH_TAG, CUT_TAG, SLOW_TAG,
        };
        // The tag of the marshal crash plan, which this crate cannot name.
        const CRASH_PLAN_TAG: u8 = 0xc5;
        let tags = [
            0x00,
            GST_TAG,
            CLOG_TAG,
            SLOW_TAG,
            CUT_TAG,
            CRASH_TAG,
            AXES_TAG,
            clog::PLAN_TAG,
            slow::PLAN_TAG,
            CRASH_PLAN_TAG,
            CLOG_TAG ^ clog::PLAN_TAG,
            SLOW_TAG ^ slow::PLAN_TAG,
            CRASH_TAG ^ CRASH_PLAN_TAG,
            gray_failure::GRAY_TAG,
            commonware_consensus_fuzz_core::rollback::ROLLBACK_TAG,
            commonware_consensus_fuzz_core::single_node_tear::TEAR_TAG,
            commonware_consensus_fuzz_core::storage_latency::STORAGE_LATENCY_TAG,
            commonware_consensus_fuzz_core::late_timers::LATE_TIMER_TAG,
            SCHEME_TAG,
            blackout::SHAPE_TAG,
            block_relay::PER_REQUEST_TAG,
            simplex::STALL_TAG,
            sizes::SIZES_TAG,
            disrupter::PLAN_TAG,
            PLANS_TAG,
        ];
        assert!(!tags.contains(&LEAD_IN_TAG), "{tags:?}");
    }

    /// Every tag mixed into a stream of the input's bytes is pairwise distinct:
    /// the lead-in, GST and GST band tags, each wrapper's and target's own tag, each
    /// fault-envelope axis as its plan's decoder reads it (the axis tag XOR the
    /// plan's tag), the storage controllers' streams (a second victim's plan and
    /// its controller's draws), and no tag (the inner decoder and the runtime
    /// tape).
    #[test]
    fn stream_tags_are_pairwise_distinct() {
        use commonware_consensus_fuzz_core::{
            fault_envelope::{AXES_TAG, CLOG_TAG, CRASH_TAG, CUT_TAG, SLOW_TAG},
            fault_profile::{FP_CLOG_TAG, FP_CUT_TAG, FP_GRAY_TAG, FP_ROLLBACK_TAG, FP_SLOW_TAG},
            storage_io::{STORAGE_IO_SECOND_TAG, STORAGE_IO_TAG},
        };
        // The tag of the marshal crash plan, which this crate cannot name.
        const CRASH_PLAN_TAG: u8 = 0xc5;
        let tags = [
            0x00,
            LEAD_IN_TAG,
            GST_TAG,
            LONG_GST_TAG,
            CLOG_TAG,
            SLOW_TAG,
            CUT_TAG,
            CRASH_TAG,
            AXES_TAG,
            clog::PLAN_TAG,
            slow::PLAN_TAG,
            CRASH_PLAN_TAG,
            CLOG_TAG ^ clog::PLAN_TAG,
            SLOW_TAG ^ slow::PLAN_TAG,
            CRASH_TAG ^ CRASH_PLAN_TAG,
            gray_failure::GRAY_TAG,
            commonware_consensus_fuzz_core::rollback::ROLLBACK_TAG,
            commonware_consensus_fuzz_core::single_node_tear::TEAR_TAG,
            commonware_consensus_fuzz_core::storage_latency::STORAGE_LATENCY_TAG,
            commonware_consensus_fuzz_core::late_timers::LATE_TIMER_TAG,
            SCHEME_TAG,
            blackout::SHAPE_TAG,
            block_relay::PER_REQUEST_TAG,
            simplex::STALL_TAG,
            sizes::SIZES_TAG,
            disrupter::PLAN_TAG,
            PLANS_TAG,
            FP_CLOG_TAG,
            FP_SLOW_TAG,
            FP_GRAY_TAG,
            FP_ROLLBACK_TAG,
            FP_CUT_TAG,
            FP_CLOG_TAG ^ clog::PLAN_TAG,
            FP_SLOW_TAG ^ slow::PLAN_TAG,
            STORAGE_IO_TAG,
            STORAGE_IO_SECOND_TAG,
            STORAGE_IO_SECOND_TAG ^ STORAGE_IO_TAG,
        ];
        let unique: std::collections::BTreeSet<u8> = tags.into_iter().collect();
        assert_eq!(
            unique.len(),
            tags.len(),
            "duplicate stream tag in {tags:#04x?}"
        );
    }

    /// The scheme draw is a fixed function of the runtime tape and picks the
    /// attributable mock for about one tape in four.
    #[test]
    fn the_scheme_draw_is_pure_and_picks_attributable_for_a_quarter() {
        let mut rng = commonware_utils::test_rng();
        let mut attributable = 0;
        for _ in 0..4_000 {
            let mut tape = vec![0u8; rng.random_range(0..=64)];
            rand::Rng::fill_bytes(&mut rng, &mut tape);
            let drawn = draws_attributable(&tape);
            assert_eq!(draws_attributable(&tape), drawn);
            attributable += usize::from(drawn);
        }
        assert!(
            (850..1_150).contains(&attributable),
            "{attributable} attributable"
        );
    }

    /// Both certificate mocks reach the targets that call [`fuzz_cert_mock`]:
    /// over inputs decoded as those targets decode them, the draw picks the
    /// attributable mock for some and the plain one for the others.
    #[test]
    fn both_certificate_mocks_reach_a_scheme_drawing_target() {
        let drawn: std::collections::BTreeSet<bool> = (0..64)
            .map(|seed| {
                let mut data = vec![0u8; 96];
                rand::Rng::fill_bytes(&mut commonware_utils::TestRng::new(seed), &mut data);
                let input = <FuzzInput as arbitrary::Arbitrary>::arbitrary_take_rest(
                    Unstructured::new(&data),
                )
                .expect("decodes");
                draws_attributable(input.runtime_tape())
            })
            .collect();
        assert_eq!(drawn, std::collections::BTreeSet::from([false, true]));
    }

    /// A run has a fault schedule exactly when it is not a trusted continuation
    /// and has a network fault: a cut, degraded links, a clog plan or a slow
    /// plan. Its fault phase is the GST draw, and its latest GST adds the
    /// lead-in's timeout only when the lead-in waits.
    #[test]
    fn a_run_has_a_fault_schedule_exactly_with_a_network_fault() {
        let connected = test_input(SEED, 5, TermLength::ONE);
        assert_eq!(fault_schedule(&connected, false), None);
        let degraded = FuzzInput {
            degraded_network: true,
            ..connected.clone()
        };
        let cut = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..connected.clone()
        };
        for input in [&degraded, &cut] {
            let schedule = fault_schedule(input, false).expect("a network fault");
            assert_eq!(fault_schedule(input, true), None, "a trusted continuation");
            assert_eq!(schedule.fault_duration, gst_after(input.runtime_tape()));
            assert_eq!(
                schedule.lead_in_blocks,
                lead_in_blocks(input.runtime_tape())
            );
            let lead_in = if schedule.lead_in_blocks > 0 {
                LEAD_IN_TIMEOUT
            } else {
                Duration::ZERO
            };
            assert_eq!(schedule.latest_gst(), lead_in + schedule.fault_duration);
        }
        let clog = clog::ClogPlan::new(vec![clog::Clog {
            node: 1,
            dir: clog::Dir::Both,
            start: Duration::ZERO,
            length: Duration::from_secs(1),
        }]);
        clog::Clogged {
            inner: connected.clone(),
            plan: clog,
        }
        .run(|input| assert!(fault_schedule(&input, false).is_some()));
        slow::Slowed {
            inner: connected.clone(),
            plan: every_class(),
        }
        .run(|input| assert!(fault_schedule(&input, false).is_some()));
        slow::Slowed {
            inner: connected,
            plan: slow::SlowPlan::default(),
        }
        .run(|input| assert_eq!(fault_schedule(&input, false), None));
    }

    /// Runs `run` with every lead-in waiting for `blocks` finalized views; the
    /// earlier setting comes back when `run` returns or unwinds.
    pub(super) fn with_lead_in<R>(blocks: u64, run: impl FnOnce() -> R) -> R {
        struct Restore(Option<u64>);
        impl Drop for Restore {
            fn drop(&mut self) {
                LEAD_IN.set(self.0);
            }
        }
        let _restore = Restore(LEAD_IN.replace(Some(blocks)));
        run()
    }

    /// Runs `run` with the post-prefix progress of its Twins campaign runs held
    /// until `hold` after each run's start (see [`POST_PREFIX_HOLD`]).
    pub(crate) fn with_post_prefix_hold<R>(hold: Duration, run: impl FnOnce() -> R) -> R {
        struct Restore(Option<Duration>);
        impl Drop for Restore {
            fn drop(&mut self) {
                POST_PREFIX_HOLD.set(self.0);
            }
        }
        let _restore = Restore(POST_PREFIX_HOLD.replace(Some(hold)));
        run()
    }

    /// The panic message of `run` with the planted fault `flag` set during it.
    pub(super) fn failure(
        flag: &'static std::thread::LocalKey<std::cell::Cell<bool>>,
        run: impl FnOnce(),
    ) -> String {
        flag.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(run));
        flag.set(false);
        let payload = result.expect_err("a planted run must panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default()
    }

    /// A reporter standing in for an engine's: the finalized view of its node,
    /// sent to each subscription whenever it rises.
    #[derive(Clone, Default)]
    struct FakeReporter {
        latest: Arc<commonware_utils::sync::Mutex<u64>>,
        subscribers: Arc<commonware_utils::sync::Mutex<Vec<ring::Sender<View>>>>,
    }

    impl FakeReporter {
        fn finalize(&self, view: u64) {
            let mut latest = self.latest.lock();
            if view > *latest {
                *latest = view;
                self.subscribers
                    .lock()
                    .retain(|subscriber| subscriber.send_lossy(View::new(view)));
            }
        }
    }

    impl Monitor for FakeReporter {
        type Index = View;

        async fn subscribe(&mut self) -> (View, IndexSubscription<View>) {
            let (sender, receiver) = ring::channel(NZUsize!(1));
            self.subscribers.lock().push(sender);
            (View::new(*self.latest.lock()), receiver)
        }
    }

    /// The lead-in ends once any reporter has finalized its views, before its
    /// timeout; at its timeout when no reporter does; and at once when it
    /// waits for no view.
    #[test]
    fn a_lead_in_ends_at_its_views_or_at_its_timeout() {
        const TIMEOUT: Duration = Duration::from_secs(10);
        deterministic::Runner::seeded(0).start(|context| async move {
            let (slow, fast) = (FakeReporter::default(), FakeReporter::default());
            let mut reporters = vec![(0u8, slow.clone()), (1u8, fast.clone())];
            let started = context.current();
            assert!(
                wait_lead_in(&context, &mut reporters, 0, TIMEOUT)
                    .now_or_never()
                    .is_some()
            );

            let steps = context.child("steps").spawn(move |context| async move {
                for view in 1..=3 {
                    context.sleep(Duration::from_secs(1)).await;
                    fast.finalize(view);
                    slow.finalize(view - 1);
                }
            });
            wait_lead_in(&context, &mut reporters, 3, TIMEOUT).await;
            assert_eq!(*reporters[1].1.latest.lock(), 3);
            assert!(context.current() < started + TIMEOUT);
            steps.await.unwrap();

            let waited = context.current();
            wait_lead_in(&context, &mut reporters, 4, TIMEOUT).await;
            assert!(context.current() >= waited + TIMEOUT);
        });
    }

    /// The in-flight bound is the longest latency of the plain link without a
    /// slow plan, and of the slowest class with the largest spell with one,
    /// on the degraded link when the run degrades links.
    #[test]
    fn the_in_flight_bound_covers_the_slowest_link_of_the_plan() {
        let ms = Duration::from_millis;
        let bound = |latency, jitter| {
            longest_latency(&commonware_p2p::simulated::Link {
                latency: ms(latency),
                jitter: ms(jitter),
                success_rate: default_link().success_rate,
            })
        };
        let baseline = BaselineTopology::full_mesh(4, &default_link());
        assert_eq!(longest_in_flight(&baseline, false), bound(10, 1));
        let mut classes = [[0u8; slow::NODES]; slow::NODES];
        classes[0][1] = 3;
        let plan = slow::SlowPlan::new(classes).with_spells(vec![slow::Spell {
            sender: 1,
            receiver: 2,
            start: Duration::ZERO,
            length: ms(20),
            extra: ms(2_000),
        }]);
        slow::Slowed { inner: (), plan }.run(|()| {
            slow::prepare(&slow::SIMPLEX_CLASSES);
            assert_eq!(
                longest_in_flight(&baseline, false),
                bound(10 + 390 + 2_000, 1 + 79)
            );
            assert_eq!(
                longest_in_flight(&baseline, true),
                bound(50 + 390 + 2_000, 50 + 79)
            );
        });
    }

    /// Planted fault: each of three honest nodes is clogged on its receives
    /// through the whole fault phase while it is sent views 2 to 41, which it
    /// finalizes only once the heal releases the clogs, and after GST no view
    /// is sent. The heal reads its baselines once the nodes have read what the
    /// clogs held and acted on it, so those finalizations are not progress
    /// after GST and the run fails with the named post-GST failure. The
    /// healthy side sends one more view after GST and passes.
    #[test]
    fn finalizations_held_before_gst_are_not_progress_after_it() {
        fresh_run(BeforeGst::Held, true);
        let message = catch_panic(|| fresh_run(BeforeGst::Held, false));
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
    }

    /// Planted fault: views 2 to 41 are sent before GST on links slow enough
    /// that they arrive after it, and after GST no view is sent. The heal
    /// reads its baselines once every message sent before it has crossed its
    /// link, so those finalizations are not progress after GST and the run
    /// fails with the named post-GST failure. The healthy side sends one more
    /// view after GST and passes.
    #[test]
    fn finalizations_in_flight_at_gst_are_not_progress_after_it() {
        fresh_run(BeforeGst::InFlight, true);
        let message = catch_panic(|| fresh_run(BeforeGst::InFlight, false));
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
    }

    /// Planted fault: the honest nodes' ingress is limited to zero through the
    /// fault phase while they are sent views 2 to 41, and after GST no view is
    /// sent, with and without bursts. The heal lifts the limit, so the views
    /// arrive together and each node reads them one at a time, paced or, with
    /// bursts, as fast as it asks; the heal reads its baselines only once the
    /// nodes have read every message the network delivered to them by then,
    /// from a receiver's queue or the network's receiver, and acted on it, so
    /// those finalizations are not progress after GST and the run fails with
    /// the named post-GST failure. The healthy side sends one more view after
    /// GST and passes.
    #[test]
    fn finalizations_a_lifted_limit_releases_are_not_progress_after_gst() {
        for burst in [false, true] {
            clog::with_burst_release(burst, || {
                fresh_run(BeforeGst::Congested, true);
                let message = catch_panic(|| fresh_run(BeforeGst::Congested, false));
                assert!(
                    message.starts_with(NO_PROGRESS_AFTER_GST),
                    "burst {burst}: {message}"
                );
            });
        }
    }

    /// Planted fault: as in
    /// [`finalizations_held_before_gst_are_not_progress_after_it`], but one
    /// honest node stops reading at GST, so what the clogs held stays unread
    /// and fresh baselines cannot be read: the run fails as blind rather than
    /// reading them. The healthy side is that test's.
    #[test]
    fn an_unread_backlog_at_gst_is_blind() {
        let message = catch_panic(|| fresh_run(BeforeGst::Unread, true));
        assert!(message.starts_with(BLIND_AFTER_GST), "{message}");
    }

    /// The faults that the fault phase sets up after its onset keep the
    /// onset's schedule. With a static cut, and in a connected run with
    /// degraded links, the setup awaits the network, so it takes time; the
    /// clogger and the spells still count from the onset, so a clog over the
    /// whole window and a spell that ends with it have ended within a few
    /// runtime cycles of GST. Fake nodes stand in for the engines; messages
    /// are held and the spell's link swaps before GST.
    #[test]
    fn faults_set_up_after_the_onset_end_by_gst() {
        onset_run(Partition::Static(SetPartition::n4(2)), false);
        onset_run(Partition::Connected, true);
    }

    /// One run of [`faults_set_up_after_the_onset_end_by_gst`].
    fn onset_run(partition: Partition, degraded_network: bool) {
        use commonware_cryptography::{Signer as _, ed25519};
        use commonware_p2p::{
            Receiver as _, Recipients, Sender as _,
            simulated::{Config as NetworkConfig, Network},
        };
        const PHASE: Duration = Duration::from_secs(2);
        // The clogger and the spell task apply a change a few runtime cycles
        // (1 ms each) after its time; the setup takes longer (12 to 24 ms).
        const SLACK: Duration = Duration::from_millis(5);
        let mut input = FuzzInput {
            partition,
            degraded_network,
            ..test_input(SEED, 1, TermLength::ONE)
        };
        assert_eq!(input.degraded_links_active(), degraded_network);
        let schedule = FaultSchedule {
            lead_in_blocks: 0,
            lead_in_timeout: LEAD_IN_TIMEOUT,
            fault_duration: PHASE,
        };
        let clogs = clog::ClogPlan::new(vec![clog::Clog {
            node: 0,
            dir: clog::Dir::Receive,
            start: Duration::ZERO,
            length: clog::CLOG_WINDOW,
        }]);
        let spells =
            slow::SlowPlan::new([[0; slow::NODES]; slow::NODES]).with_spells(vec![slow::Spell {
                sender: 1,
                receiver: 0,
                start: clog::CLOG_WINDOW - Duration::from_secs(3),
                length: Duration::from_secs(3),
                extra: Duration::from_millis(300),
            }]);
        clog::Clogged {
            inner: (),
            plan: clogs,
        }
        .run(|()| {
            slow::Slowed {
                inner: (),
                plan: spells,
            }
            .run(|()| {
                deterministic::Runner::seeded(0).start(|context| async move {
                    let participants: Vec<_> = (0..4u64)
                        .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                        .collect();
                    let (network, oracle) = Network::new_with_peers(
                        context.child("network"),
                        NetworkConfig {
                            max_size: 1024,
                            max_peers_per_set: NZUsize!(participants.len()),
                            disconnect_on_block: false,
                            tracked_peer_sets: NZUsize!(1),
                        },
                        participants.clone(),
                    )
                    .await;
                    network.start();
                    slow::prepare(&slow::SIMPLEX_CLASSES);
                    clog::prepare(&participants);
                    let mut senders = Vec::new();
                    for key in &participants {
                        let (sender, receiver) = oracle
                            .control(key.clone())
                            .register(0, commonware_runtime::Quota::per_second(NZU32!(1_024)))
                            .await
                            .unwrap();
                        let mut receiver = clog::wrap(&context, key, receiver);
                        context
                            .child("node")
                            .spawn(move |_| async move { while receiver.recv().await.is_ok() {} });
                        senders.push(sender);
                    }
                    let baseline = BaselineTopology::full_mesh(participants.len(), &default_link());
                    apply_partition_over_topology(&oracle, &participants, &baseline, None).await;
                    let mut sender = senders.swap_remove(1);
                    let target = participants[0].clone();
                    context.child("sender").spawn(move |context| async move {
                        loop {
                            sender.send(Recipients::One(target.clone()), vec![1], false);
                            context.sleep(Duration::from_millis(50)).await;
                        }
                    });

                    let mut reporters: Vec<(_, FakeReporter)> = Vec::new();
                    let onset = context.current();
                    let _phase = start_fault_phase::<simplex::SimplexCertificateMock, _>(
                        &context,
                        &schedule,
                        &mut input,
                        &oracle,
                        &participants,
                        &baseline,
                        None,
                        &Arc::new(ChannelCutGate::new(&ChannelCutPlan::OFF, &participants, 0)),
                        &mut reporters,
                    )
                    .await;
                    assert!(context.current() > onset, "the setup takes time");
                    context.sleep_until(onset + PHASE + SLACK).await;

                    assert_eq!(clog::log_origin(), Some(onset));
                    let holds = clog::log();
                    assert_eq!(holds.len(), 2, "{holds:?}");
                    assert!(
                        holds.iter().all(|(at, ..)| *at <= PHASE + SLACK),
                        "{holds:?}"
                    );
                    assert!(clog::held_messages() > 0);
                    assert_eq!(slow::spells_origin(), Some(onset));
                    let swaps: Vec<Duration> =
                        slow::log().iter().filter_map(|call| call.spell).collect();
                    assert_eq!(swaps.len(), 2, "{swaps:?}");
                    assert!(swaps.iter().all(|at| *at <= PHASE + SLACK), "{swaps:?}");
                });
            })
        });
    }

    /// The message of the panic of `run`, which must panic.
    pub(super) fn catch_panic(run: impl FnOnce()) -> String {
        let payload =
            panic::catch_unwind(panic::AssertUnwindSafe(run)).expect_err("the run must panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default()
    }

    /// What a [`fresh_run`] does to views 2 to 41, sent before GST.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BeforeGst {
        /// The honest nodes' receives are clogged through the fault phase.
        Held,
        /// The leader's links to the honest nodes are slow enough that the
        /// views arrive after GST.
        InFlight,
        /// As `Held`, and the first honest node stops reading at GST.
        Unread,
        /// The honest nodes' ingress is limited to zero through the fault
        /// phase, so the views arrive together when the heal lifts the limit
        /// and wait in the nodes' receivers until each node reads them.
        Congested,
    }

    /// A run of fake nodes through [`heal_phase`] and the post-GST wait:
    /// a leader sends views, and each of three honest nodes finalizes the view
    /// a message names a few runtime cycles after it reads it, as an engine's
    /// actors would. Views 2 to 41 are sent late in the fault phase, as
    /// `before` says; with `after_gst`, the leader sends the heal's target
    /// after GST.
    fn fresh_run(before: BeforeGst, after_gst: bool) {
        use commonware_cryptography::{Signer as _, ed25519};
        use commonware_p2p::{
            Receiver as _, Recipients, Sender as _,
            simulated::{Config as NetworkConfig, Link, Network},
        };
        const HONEST: usize = 3;
        const FIRST: u64 = 2;
        const LAST: u64 = 41;
        const FAULT_PHASE: Duration = Duration::from_secs(2);
        const SENT_FROM: Duration = Duration::from_millis(1_500);
        const PROCESSING: Duration = Duration::from_millis(5);
        let slow_link = Link {
            latency: Duration::from_millis(1_500),
            jitter: Duration::ZERO,
            success_rate: commonware_utils::probability!(1.0),
        };
        let clogs = if matches!(before, BeforeGst::InFlight | BeforeGst::Congested) {
            Vec::new()
        } else {
            (0..HONEST as u8)
                .map(|node| clog::Clog {
                    node,
                    dir: clog::Dir::Receive,
                    start: Duration::ZERO,
                    length: clog::CLOG_WINDOW,
                })
                .collect()
        };
        let in_flight = longest_latency(&if before == BeforeGst::InFlight {
            slow_link.clone()
        } else {
            default_link()
        });
        let plan = clog::ClogPlan::new(clogs);
        clog::Clogged { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(0).start(|context| async move {
                let participants: Vec<_> = (0..=HONEST as u64)
                    .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                    .collect();
                let (network, oracle) = Network::new_with_peers(
                    context.child("network"),
                    NetworkConfig {
                        max_size: 1024,
                        max_peers_per_set: NZUsize!(participants.len()),
                        disconnect_on_block: false,
                        tracked_peer_sets: NZUsize!(1),
                    },
                    participants.clone(),
                )
                .await;
                network.start();
                clog::prepare(&participants);
                let deafen = Arc::new(AtomicBool::new(false));
                let mut reporters = Vec::new();
                let mut leader = None;
                for (index, key) in participants.iter().enumerate() {
                    let (sender, receiver) = oracle
                        .control(key.clone())
                        .register(0, commonware_runtime::Quota::per_second(NZU32!(1_024)))
                        .await
                        .unwrap();
                    if index == HONEST {
                        leader = Some(sender);
                        continue;
                    }
                    let reporter = FakeReporter::default();
                    let node = reporter.clone();
                    let mut receiver = clog::wrap(&context, key, receiver);
                    let deaf = (before == BeforeGst::Unread && index == 0).then(|| deafen.clone());
                    context.child("node").spawn(move |context| async move {
                        while let Ok((_, message)) = receiver.recv().await {
                            if deaf
                                .as_ref()
                                .is_some_and(|deaf| deaf.load(Ordering::Relaxed))
                            {
                                std::future::pending::<()>().await;
                            }
                            let view = message.as_ref().try_into().expect("a view");
                            context.sleep(PROCESSING).await;
                            node.finalize(u64::from_be_bytes(view));
                        }
                    });
                    reporters.push((key.clone(), reporter));
                }
                let mut leader = leader.expect("the leader registered");
                let mut send = |view: u64| {
                    leader.send(Recipients::All, view.to_be_bytes().to_vec(), false);
                };
                let baseline = BaselineTopology::full_mesh(participants.len(), &default_link());
                apply_partition_over_topology(&oracle, &participants, &baseline, None).await;
                send(1);
                context.sleep(Duration::from_secs(1)).await;

                let onset = context.current();
                clog::start(&context, &participants, onset, FAULT_PHASE);
                let congestion = if before == BeforeGst::Congested {
                    CongestionPlan {
                        mode: CongestionMode::Temporary,
                        scope: Scope::All,
                        direction: Direction::IngressOnly,
                        bandwidth: 0,
                        ..CongestionPlan::OFF
                    }
                } else {
                    CongestionPlan::OFF
                };
                congestion::apply(&oracle, &participants, &congestion, N4F0C4).await;
                if before == BeforeGst::InFlight {
                    for peer in &participants[..HONEST] {
                        oracle
                            .update_link(
                                participants[HONEST].clone(),
                                peer.clone(),
                                slow_link.clone(),
                            )
                            .await
                            .unwrap();
                    }
                }
                context.sleep_until(onset + SENT_FROM).await;
                for view in FIRST..=LAST {
                    send(view);
                    context.sleep(Duration::from_millis(10)).await;
                }
                let phase = FaultPhase {
                    gst: onset + FAULT_PHASE,
                    scheduler: None,
                    early_heal: false,
                    in_flight,
                    congestion,
                    channel_cut: None,
                    gray: None,
                };
                deafen.store(true, Ordering::Relaxed);
                let healed = AtomicBool::new(false);
                let heal = heal_phase(
                    &context,
                    phase,
                    &oracle,
                    &participants,
                    &baseline,
                    &healed,
                    HealMode::Progress,
                    1,
                    &mut reporters,
                )
                .await;
                if after_gst {
                    send(heal.target);
                }
                let (finalizers, watches) = spawn_finalizers(
                    &context,
                    &participants,
                    &mut reporters,
                    heal.target,
                    None,
                    Some(&heal.views),
                )
                .await;
                join_finalizers(
                    &context,
                    &standard_phase(onset, Some(&heal), 1, WindowScale::DEFAULT),
                    finalizers,
                    &watches,
                    &participants,
                    &mut reporters,
                )
                .await;
            });
        });
    }

    /// What a clog releases at GST passes a temporary channel cut, the
    /// healthy side of
    /// [`a_cut_without_its_gst_end_drops_what_a_clog_releases_at_gst`]: paced
    /// or unpaced, with and without a heal that waits for a scheduler still
    /// running at GST, every run passes [`check_gst_release`].
    #[test]
    fn what_a_clog_releases_at_gst_passes_a_temporary_channel_cut() {
        for burst in [false, true] {
            for late_heal in [false, true] {
                clog::with_burst_release(burst, || gst_release_run(late_heal, false));
            }
        }
    }

    /// Planted: the receivers' cut is activated with
    /// [`ChannelCutGate::activate`] instead of
    /// [`ChannelCutGate::activate_until`], so it has no GST end and heals only
    /// when `end_fault_phase` runs, after waiting for a scheduler still running
    /// at GST; the unpaced release hands node 0 what the clog held while the
    /// cut still holds.
    #[test]
    #[should_panic(expected = "CUT violated")]
    fn a_cut_without_its_gst_end_drops_what_a_clog_releases_at_gst() {
        clog::with_burst_release(true, || gst_release_run(true, true));
    }

    /// The shared check of [`gst_release_run`]. Panics `CUT blind` when the
    /// run did not test the release: the clog held fewer than `min_held`, or
    /// the probe before GST was not dropped. Otherwise panics `CUT violated`
    /// when node 0 did not read every message sent to it.
    fn check_gst_release(
        held: usize,
        min_held: usize,
        sent: usize,
        read: usize,
        dropped: usize,
        probe_read: usize,
    ) {
        assert!(
            held >= min_held && dropped >= 1 && probe_read == 0,
            "CUT blind: the clog held {held} (at least {min_held} needed), the cut dropped {dropped}, the probe was read {probe_read} times"
        );
        assert!(
            read == sent,
            "CUT violated: node 0 read {read} of {sent} messages sent to it"
        );
    }

    /// One run of the GST release check: node 0's receives are clogged over
    /// the whole fault phase, so the clogger releases them at GST, and a
    /// temporary cut drops what every node receives on the pending channel
    /// until GST. Node 1 sends one probe before GST to node 2, which no clog
    /// holds, so the cut drops it, then sends to node 0 through the phase and
    /// on across GST. With `late_heal`, the heal waits for a scheduler that
    /// still runs at GST, as an adaptive cut's may, so the release comes
    /// before the heal call; under an unpaced release a receiver polled in
    /// the same instant gets everything at once. With `planted`, the
    /// receivers read through a gate activated without a GST end and healed by
    /// `end_fault_phase`. Ends with [`check_gst_release`].
    fn gst_release_run(late_heal: bool, planted: bool) {
        use commonware_cryptography::{Signer as _, ed25519};
        use commonware_p2p::{
            Receiver as _, Recipients, Sender as _,
            simulated::{Config as NetworkConfig, Network},
        };
        const PHASE: Duration = Duration::from_secs(2);
        const HELD: usize = 8;
        const AROUND_GST: Duration = Duration::from_millis(30);
        let mut input = FuzzInput {
            channel_cut: channel_cut_of(
                channel_cut::ChannelCutMode::Temporary,
                channel_cut::ChannelMask::PENDING,
                channel_cut::Direction::Inbound,
                channel_cut::Scope::All,
            ),
            ..test_input(SEED, 1, TermLength::ONE)
        };
        let schedule = FaultSchedule {
            lead_in_blocks: 0,
            lead_in_timeout: LEAD_IN_TIMEOUT,
            fault_duration: PHASE,
        };
        let plan = clog::ClogPlan::new(vec![clog::Clog {
            node: 0,
            dir: clog::Dir::Receive,
            start: Duration::ZERO,
            length: clog::CLOG_WINDOW,
        }]);
        clog::Clogged { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(0).start(|context| async move {
                let participants: Vec<_> = (0..4u64)
                    .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                    .collect();
                let (network, oracle) = Network::new_with_peers(
                    context.child("network"),
                    NetworkConfig {
                        max_size: 1024,
                        max_peers_per_set: NZUsize!(participants.len()),
                        disconnect_on_block: false,
                        tracked_peer_sets: NZUsize!(1),
                    },
                    participants.clone(),
                )
                .await;
                network.start();
                clog::prepare(&participants);
                let new_gate = || {
                    Arc::new(ChannelCutGate::new(
                        &input.channel_cut,
                        &participants,
                        input.configuration.faults as usize,
                    ))
                };
                let gate = new_gate();
                let read_gate = if planted { new_gate() } else { gate.clone() };
                let reads: Vec<_> = participants
                    .iter()
                    .map(|_| Arc::new(AtomicUsize::new(0)))
                    .collect();
                let mut senders = Vec::new();
                for (key, read) in participants.iter().zip(&reads) {
                    let (sender, receiver) = oracle
                        .control(key.clone())
                        .register(0, commonware_runtime::Quota::per_second(NZU32!(1_024)))
                        .await
                        .unwrap();
                    let mut receiver = channel_cut::ChannelCutReceiver::new(
                        clog::wrap(&context, key, receiver),
                        read_gate.clone(),
                        key.clone(),
                        Channel::Pending,
                    );
                    let read = read.clone();
                    context.child("node").spawn(move |_| async move {
                        while receiver.recv().await.is_ok() {
                            read.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                    senders.push(sender);
                }
                let baseline = BaselineTopology::full_mesh(participants.len(), &default_link());
                apply_partition_over_topology(&oracle, &participants, &baseline, None).await;

                let mut reporters: Vec<(_, FakeReporter)> = Vec::new();
                let onset = context.current();
                let mut phase = start_fault_phase::<simplex::SimplexCertificateMock, _>(
                    &context,
                    &schedule,
                    &mut input,
                    &oracle,
                    &participants,
                    &baseline,
                    None,
                    &gate,
                    &mut reporters,
                )
                .await;
                if planted {
                    read_gate.activate();
                    phase.channel_cut = Some(read_gate.clone());
                }
                let sent = Arc::new(AtomicUsize::new(0));
                let mut sender = senders.swap_remove(1);
                let target = participants[0].clone();
                let probed = participants[2].clone();
                let sending = sent.clone();
                context.child("sender").spawn(move |context| async move {
                    context.sleep_until(onset + PHASE / 4).await;
                    sender.send(Recipients::One(probed), vec![0], false);
                    let mut send = || {
                        sender.send(Recipients::One(target.clone()), vec![1], false);
                        sending.fetch_add(1, Ordering::Relaxed);
                    };
                    for _ in 0..HELD {
                        send();
                        context.sleep(Duration::from_millis(10)).await;
                    }
                    context.sleep_until(onset + PHASE - AROUND_GST).await;
                    while context.current() < onset + PHASE + AROUND_GST {
                        send();
                        context.sleep(Duration::from_millis(1)).await;
                    }
                });
                if late_heal {
                    phase.scheduler = Some(
                        context
                            .child("scheduler")
                            .spawn(|_| std::future::pending::<()>()),
                    );
                }
                let healed = AtomicBool::new(false);
                heal_phase(
                    &context,
                    phase,
                    &oracle,
                    &participants,
                    &baseline,
                    &healed,
                    HealMode::SafetyOnly,
                    1,
                    &mut reporters,
                )
                .await;
                context.sleep(Duration::from_secs(1)).await;
                check_gst_release(
                    clog::held_this_run(),
                    HELD,
                    sent.load(Ordering::Relaxed),
                    reads[0].load(Ordering::Relaxed),
                    read_gate.dropped_on(Channel::Pending),
                    reads[2].load(Ordering::Relaxed),
                );
            });
        });
    }

    /// Planted post-GST stalls of connected runs with a network fault: a run
    /// with a clog, a run with slow links and a degraded run of four correct
    /// validators each heal at GST and then fail with the named post-GST
    /// failure.
    #[test_group("slow")]
    #[test]
    fn connected_clog_slow_and_degraded_runs_stall_after_gst() {
        let connected = test_input(SEED, 5, TermLength::ONE);
        let clog = clog::ClogPlan::new(vec![clog::Clog {
            node: 2,
            dir: clog::Dir::Both,
            start: Duration::ZERO,
            length: clog::CLOG_WINDOW,
        }]);
        let clogged = panic_without_progress_after_gst(|| {
            clog::Clogged {
                inner: connected.clone(),
                plan: clog,
            }
            .run(standard)
        });
        let slowed = panic_without_progress_after_gst(|| {
            slow::Slowed {
                inner: connected.clone(),
                plan: every_class(),
            }
            .run(standard)
        });
        let degraded = panic_without_progress_after_gst(|| {
            let (valid, _) =
                run_audited_standard_once::<simplex::SimplexCertificateMock>(FuzzInput {
                    degraded_network: true,
                    ..audit_input()
                });
            assert!(valid);
        });
        for (label, message) in [("clog", clogged), ("slow", slowed), ("degraded", degraded)] {
            assert!(
                message.starts_with(NO_PROGRESS_AFTER_GST),
                "{label}: {message}"
            );
        }
    }

    /// The empty input of the clog, slow and compound targets runs exactly as
    /// the plain target's empty input: it has no network fault, so no fault
    /// schedule and no lead-in.
    #[test]
    fn empty_wrapped_inputs_run_as_the_plain_empty_input() {
        use arbitrary::Arbitrary as _;
        use commonware_consensus_fuzz_core::fault_envelope::FaultEnvelope;
        type P = simplex::SimplexCertificateMock;
        let state = |input: FuzzInput| {
            run_standard_once::<P>(input, false, true, false, None, None)
                .expect("a valid run is audited")
                .auditor_state
        };
        let empty = || Unstructured::new(&[]);
        let plain = FuzzInput::arbitrary_take_rest(empty()).expect("decodes");
        assert_eq!(fault_schedule(&plain, false), None);
        let plain = state(plain);
        let clogged = clog::Clogged::<FuzzInput>::arbitrary_take_rest(empty()).expect("decodes");
        assert!(clogged.plan.is_empty());
        assert_eq!(clogged.run(state), plain);
        let slowed = slow::Slowed::<FuzzInput>::arbitrary_take_rest(empty()).expect("decodes");
        assert!(slowed.plan.is_empty());
        assert_eq!(slowed.run(state), plain);
        let envelope = FaultEnvelope::<FuzzInput>::arbitrary_take_rest(empty()).expect("decodes");
        let mut compound = None;
        compound::run(envelope, |input| compound = Some(state(input)));
        assert_eq!(compound, Some(plain));
    }

    /// Two runs of each schedule kind end in the same auditor state: a lead-in
    /// that ends at once and one that waits, a degraded run of four correct
    /// validators and an adaptive cut with slow spells.
    #[test]
    fn phased_runs_are_reproducible() {
        type P = simplex::SimplexCertificateMock;
        let state = |input: FuzzInput| {
            run_standard_once::<P>(input, false, true, false, None, None)
                .expect("a valid run is audited")
                .auditor_state
        };
        let cut = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, 5, TermLength::ONE)
        };
        let degraded = FuzzInput {
            degraded_network: true,
            ..audit_input()
        };
        let spells = every_class().with_spells(vec![slow::Spell {
            sender: 1,
            receiver: 2,
            start: Duration::from_millis(100),
            length: Duration::from_secs(5),
            extra: Duration::from_millis(400),
        }]);
        let states = || {
            [
                with_lead_in(0, || state(cut.clone())),
                with_lead_in(3, || state(cut.clone())),
                state(degraded.clone()),
                slow::Slowed {
                    inner: adaptive_input(3),
                    plan: spells.clone(),
                }
                .run(state),
            ]
        };
        assert_eq!(states(), states());
    }

    #[test]
    fn static_split_finalizes_after_gst() {
        // A 2-2 cut, {0,1} | {2,3}, leaves no side with a quorum until GST.
        let input = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, 5, TermLength::ONE)
        };
        let (earliest, latest) = gst_range(&input);
        HEALS.take();
        let _ = run_standard_once::<simplex::SimplexCertificateMock>(
            input.clone(),
            false,
            false,
            false,
            None,
            None,
        );
        // The run heals once, with a target of at least the required view.
        let heals = HEALS.take();
        assert!(matches!(heals[..], [target] if target >= 5), "{heals:?}");
        // The audited runner shows the end: the progress check, well before the
        // sleep a run without the check takes after GST.
        let run =
            run_audited_standard_once_with::<simplex::SimplexCertificateMock>(input, None, None);
        let heals = HEALS.take();
        assert!(matches!(heals[..], [target] if target >= 5), "{heals:?}");
        assert!(
            run.end > earliest && run.end < latest + MAX_SLEEP_DURATION,
            "GST in {earliest:?}..={latest:?}, the run ends at {:?}",
            run.end
        );
    }

    #[test]
    fn post_gst_window_scales_with_the_required_containers() {
        assert_eq!(
            post_gst_window(MIN_REQUIRED_CONTAINERS),
            Duration::from_secs(300)
        );
        assert_eq!(post_gst_window(21), Duration::from_secs(300));
        assert_eq!(post_gst_window(22), Duration::from_secs(308));
        assert_eq!(
            post_gst_window(MAX_REQUIRED_CONTAINERS),
            Duration::from_secs(420)
        );
    }

    /// Runs `run` with every GST's progress target unreachable and returns its
    /// panic message.
    pub(crate) fn panic_without_progress_after_gst(run: impl FnOnce()) -> String {
        UNREACHABLE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(run));
        UNREACHABLE.set(false);
        let payload = result.expect_err("a run without progress after GST must panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default()
    }

    #[test_group("slow")]
    #[test]
    fn cut_run_without_progress_after_gst_names_its_failure() {
        // A 2-2 cut with the most containers: its window (420 s) is as long as the
        // deadline of a connected run, so the named failure comes first only
        // because a cut run's deadline is GST + window + margin.
        // An empty lead-in starts the cut at once, so nothing is finalized
        // before GST.
        let input = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE)
        };
        let (standard, audited) = with_lead_in(0, || {
            let standard = panic_without_progress_after_gst(|| {
                let _ = run_standard_once::<simplex::SimplexCertificateMock>(
                    input.clone(),
                    false,
                    false,
                    false,
                    None,
                    None,
                );
            });
            let audited = panic_without_progress_after_gst(|| {
                let _ = run_audited_standard_once_with::<simplex::SimplexCertificateMock>(
                    input, None, None,
                );
            });
            (standard, audited)
        });
        for message in [standard, audited] {
            assert!(
                message.starts_with("simplex: no progress after GST within 420s: phase=post-gst;"),
                "{message}"
            );
            // Nothing was finalized at GST, and every honest node finalized after it.
            for node in 1..=3 {
                assert!(
                    message.contains(&format!(
                        " node{node}={{baseline=0 target=18446744073709551615 current="
                    )),
                    "{message}"
                );
                assert!(
                    message.contains(&format!("node{node}={{current_view=")),
                    "{message}"
                );
            }
            assert!(!message.contains("current=0}"), "{message}");
            assert!(
                message.contains(" voter={node1={current_view="),
                "{message}"
            );
            assert!(message.contains(" tracked_views="), "{message}");
            assert!(!message.contains("=?"), "{message}");
            assert!(message.ends_with(" held=0"), "{message}");
        }
    }

    /// Hand-built inputs of five and six nodes with one and with no Byzantine
    /// participant, each connected, under the cut that leaves no side a quorum
    /// (3+2 of five nodes, 4+2 of six) and under an adaptive cut.
    fn n5_and_n6_inputs() -> Vec<FuzzInput> {
        let mut inputs = Vec::new();
        for configuration in [N5F1C4, N5F0C5, N6F1C5, N6F0C6] {
            let cut = if configuration.n == 5 {
                SetPartition::from_blocks(&[0, 0, 0, 1, 1])
            } else {
                SetPartition::from_blocks(&[0, 0, 0, 0, 1, 1])
            };
            for partition in [
                Partition::Connected,
                Partition::Static(cut),
                Partition::Adaptive(Vec::new()),
            ] {
                inputs.push(FuzzInput {
                    configuration,
                    partition,
                    degraded_victim: configuration.n as usize - 1,
                    ..test_input(SEED, 3, TermLength::ONE)
                });
            }
        }
        inputs
    }

    /// Smoke: Standard runs of five and six nodes, connected, cut and
    /// adaptive, run without a violation.
    #[test]
    fn n5_and_n6_standard_runs_pass() {
        for input in n5_and_n6_inputs() {
            with_lead_in(0, || {
                fuzz::<simplex::SimplexCertificateMock, Standard, CodeCoverage>(input)
            });
        }
    }

    /// Smoke: audited Standard runs of five and six nodes, connected, cut and
    /// adaptive, with rejected certification of the Byzantine-led view when
    /// the configuration has a faulty participant, run without a violation.
    #[test]
    fn n5_and_n6_audited_runs_pass() {
        for input in n5_and_n6_inputs() {
            with_lead_in(0, || {
                fuzz_audit_with::<simplex::SimplexCertificateMockAttributable>(input, true)
            });
        }
    }

    /// Planted fault: an unreachable progress target fails a Standard run of
    /// five or six nodes, under the cut that leaves no side a quorum, with the
    /// named post-GST failure. The healthy side is the same input in
    /// [`n5_and_n6_standard_runs_pass`].
    #[test_group("slow")]
    #[test]
    fn an_unreachable_target_fails_a_cut_n5_or_n6_run() {
        let cut = n5_and_n6_inputs().into_iter().filter(|input| {
            input.configuration.faults == 1 && matches!(input.partition, Partition::Static(_))
        });
        for input in cut {
            let configuration = input.configuration;
            let message = with_lead_in(0, || {
                panic_without_progress_after_gst(|| {
                    fuzz::<simplex::SimplexCertificateMock, Standard, CodeCoverage>(input)
                })
            });
            assert!(
                message.starts_with(NO_PROGRESS_AFTER_GST),
                "{configuration:?}: {message}"
            );
        }
    }

    /// The checked-liveness label follows the progress verdict: a degraded
    /// run records it once its progress check passes, and a run whose check
    /// fails after its GST records none.
    #[test_group("slow")]
    #[test]
    fn the_checked_liveness_label_follows_the_verdict() {
        let input = FuzzInput {
            degraded_network: true,
            ..test_input(SEED, 4, TermLength::ONE)
        };
        reach::reset();
        standard(input.clone());
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 1);
        reach::reset();
        let message = panic_without_progress_after_gst(|| standard(input));
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 0);
    }

    /// A connected degraded run that checks progress and makes none after its
    /// GST fails with the named failure of a cut run, before its runtime
    /// deadline.
    #[test_group("slow")]
    #[test]
    fn degraded_run_without_progress_after_gst_names_its_failure() {
        // The most containers: its window (420 s) is as long as the deadline of
        // a connected run without a GST, so the named failure comes first only
        // because a run with a GST has the deadline GST + window + margin.
        let input = FuzzInput {
            degraded_network: true,
            ..test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE)
        };
        let message = panic_without_progress_after_gst(|| standard(input));
        assert!(
            message.starts_with("simplex: no progress after GST within 420s: phase=post-gst;"),
            "{message}"
        );
        for node in 1..=3 {
            assert!(
                message.contains(&format!(" node{node}={{baseline=")),
                "{message}"
            );
            assert!(
                message.contains(" target=18446744073709551615 current="),
                "{message}"
            );
        }
    }

    /// A connected run without a GST that does not reach its target fails with
    /// the named failure at the end of its window, before its runtime
    /// deadline, and gives each honest node's state, the voter gauges, the
    /// fault counts and the held messages.
    #[test_group("slow")]
    #[test]
    fn connected_run_without_progress_names_its_failure() {
        // The most containers: the window is 420 s from the start.
        let input = test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE);
        let message = panic_without_progress_after_gst(|| {
            with_fault_summary(|| standard(input));
        });
        assert!(
            message.starts_with("simplex: no progress within 420s: phase=connected;"),
            "{message}"
        );
        for node in 1..=3 {
            assert!(
                message.contains(&format!(
                    " node{node}={{baseline=0 target=18446744073709551615 current="
                )),
                "{message}"
            );
            assert!(
                message.contains(&format!("node{node}={{current_view=")),
                "{message}"
            );
        }
        // Node 0 is the Disrupter: not watched.
        assert!(!message.contains(" node0={baseline="), "{message}");
        assert!(!message.contains("current=0}"), "{message}");
        assert!(
            message.contains(" faults={cuts=0 scheduled=0 heals=0 "),
            "{message}"
        );
        assert!(message.contains(" tracked_views="), "{message}");
        assert!(!message.contains("=?"), "{message}");
        assert!(message.ends_with(" held=0"), "{message}");
    }

    /// A stall after a clogged run on the same thread (as libFuzzer runs inputs)
    /// reports only its own held messages: none, since it holds nothing,
    /// whatever the clogged run held.
    #[test_group("slow")]
    #[test]
    fn a_stall_after_a_clogged_run_reports_no_held_messages() {
        clog::Clogged {
            inner: test_input(SEED, 3, TermLength::ONE),
            plan: clog::ClogPlan::new(vec![clog::Clog {
                node: 1,
                dir: clog::Dir::Both,
                start: Duration::from_secs(1),
                length: Duration::from_secs(5),
            }]),
        }
        .run(standard);
        assert!(clog::held_messages() > 0);
        let message = panic_without_progress_after_gst(|| {
            standard(test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE));
        });
        assert!(
            message.starts_with("simplex: no progress within 420s: phase=connected;"),
            "{message}"
        );
        assert!(message.ends_with(" held=0"), "{message}");
    }

    /// The same control as a plain `should_panic`: the panic is the named
    /// failure, not the runtime timeout.
    #[test_group("slow")]
    #[test]
    #[should_panic(
        expected = "simplex: no progress within 420s: phase=connected; node1={baseline=0"
    )]
    fn connected_stall_panics_before_the_runtime_timeout() {
        UNREACHABLE.set(true);
        standard(test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE));
    }

    /// The input of a knob test: four required containers, one Byzantine
    /// participant, a connected network and the knobs `plan`.
    fn knob_input(plan: KnobPlan) -> FuzzInput {
        FuzzInput {
            knobs: plan,
            ..test_input(SEED, 4, TermLength::ONE)
        }
    }

    /// The knob pairs most likely to break a run: five with an aggressive
    /// value, which the run checks for safety only, and two liveness-safe
    /// ones that slow it, which the run checks for progress in its stretched
    /// windows. Each run passes its checks.
    #[test]
    fn high_risk_knob_pairs_pass_in_their_check_class() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let aggressive = |knob, index| (knob, Pick::Aggressive(index));
        let safe = |knob, index| (knob, Pick::Safe(index));
        let pairs = [
            (
                vec![
                    aggressive(Knob::LeaderTimeout, 0),
                    aggressive(Knob::CertificationGap, 0),
                ],
                false,
            ),
            (
                vec![
                    aggressive(Knob::LeaderTimeout, 0),
                    safe(Knob::SkipPolicy, 0),
                ],
                false,
            ),
            (
                vec![
                    aggressive(Knob::TimeoutRetry, 0),
                    aggressive(Knob::ViewRetention, 0),
                ],
                false,
            ),
            (
                vec![
                    aggressive(Knob::FetchTimeout, 0),
                    aggressive(Knob::FetchRetryDelay, 0),
                ],
                false,
            ),
            (
                vec![
                    aggressive(Knob::ViewRetention, 0),
                    safe(Knob::TrackHistoricalVotes, 0),
                ],
                false,
            ),
            (
                vec![safe(Knob::LeaderTimeout, 1), safe(Knob::SkipPolicy, 0)],
                true,
            ),
            (
                vec![
                    safe(Knob::ViewRetention, 0),
                    safe(Knob::TrackHistoricalVotes, 0),
                    safe(Knob::FetchRetryDelay, 2),
                ],
                true,
            ),
        ];
        for (picks, liveness) in pairs {
            let plan = picks
                .into_iter()
                .fold(KnobPlan::DEFAULT, |plan, (knob, pick)| {
                    plan.with(knob, pick)
                });
            let input = knob_input(plan);
            assert_eq!(should_bound_standard_liveness(&input), liveness, "{plan}");
            standard(input);
        }
    }

    /// On every liveness-safe leader and certification plan, the honest-term
    /// window gives each view of its tail at least the plan's leader plus
    /// certification timeout, and the runtime timeout leaves room for it.
    #[test]
    fn the_honest_term_window_covers_the_plan_timeouts() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let (safe, _) = Knob::LeaderTimeout.counts();
        let (gaps, _) = Knob::CertificationGap.counts();
        let picks = |count: u8| std::iter::once(Pick::Default).chain((0..count).map(Pick::Safe));
        let term_length = TermLength::ONE;
        let views = u32::try_from((HONEST_TERM_TAIL_TERMS + 2) * term_length.get()).unwrap();
        for leader in picks(safe) {
            for gap in picks(gaps) {
                let plan = KnobPlan::DEFAULT
                    .with(Knob::LeaderTimeout, leader)
                    .with(Knob::CertificationGap, gap);
                assert!(plan.is_liveness_safe(), "{plan}");
                let per_view = plan.leader_timeout() + plan.certification_timeout();
                let window = honest_term_window(term_length, WindowScale::of(&plan));
                assert!(window >= per_view * views, "{plan}: {window:?}");
                assert!(
                    honest_term_tail_max(WindowScale::of(&plan)) >= HONEST_TERM_SYNC_CAP + window
                );
            }
        }
    }

    /// A liveness-safe knob run is still checked for progress: with no
    /// progress it fails with the named failure, after the connected window
    /// stretched by its knobs (150% with skips disabled).
    #[test_group("slow")]
    #[test]
    fn a_liveness_safe_knob_run_without_progress_names_its_failure() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let plan = KnobPlan::DEFAULT.with(Knob::SkipPolicy, Pick::Safe(0));
        let input = knob_input(plan);
        let window = plan.scale_window(connected_window(input.required_containers));
        assert!(window > connected_window(input.required_containers));
        UNREACHABLE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| standard(input)));
        UNREACHABLE.set(false);
        let payload = result.expect_err("a liveness-safe run without progress must panic");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        let expected = format!("{NO_PROGRESS} within {window:?}: phase=connected;");
        assert!(message.starts_with(&expected), "{message}");
    }

    /// An aggressive knob run checks safety only: the same run without
    /// progress passes.
    #[test]
    fn an_aggressive_knob_run_checks_safety_only() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let plan = KnobPlan::DEFAULT
            .with(Knob::LeaderTimeout, Pick::Aggressive(0))
            .with(Knob::CertificationGap, Pick::Aggressive(0));
        UNREACHABLE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| standard(knob_input(plan))));
        UNREACHABLE.set(false);
        assert!(result.is_ok(), "an aggressive run checks safety only");
    }

    /// Every leader timeout of a liveness-safe plan, the default and the
    /// liveness-safe values, outlasts the time the slow pair of a quiet run
    /// needs to certify a whole term at the longest term length, each
    /// certification within three deviations of its mean: a waiting or staged
    /// handoff holds the term-start vote of a slow incoming leader until then,
    /// and a shorter leader timeout can nullify that view.
    #[test]
    fn every_liveness_safe_leader_timeout_outlasts_a_slow_pair_term() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let (mean, deviation) = SLOW_CERTIFY_LATENCY;
        let term =
            Duration::from_secs_f64((mean + 3.0 * deviation) * f64::from(MAX_TERM_LENGTH) / 1e3);
        let (safe, _) = Knob::LeaderTimeout.counts();
        for pick in std::iter::once(Pick::Default).chain((0..safe).map(Pick::Safe)) {
            let plan = KnobPlan::DEFAULT.with(Knob::LeaderTimeout, pick);
            assert!(plan.leader_timeout() > term, "{plan}: {term:?}");
        }
    }

    /// Quiet runs with the slow certifiers at the shortest liveness-safe
    /// leader timeout: a staged handoff at term length 4 under the
    /// Byzantine-first-leader target, and a waiting handoff at term length 5
    /// under the Standard target (no-panic smoke).
    #[test]
    fn quiet_slow_pair_runs_at_the_shortest_safe_leader_timeout_smoke() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let (safe, _) = Knob::LeaderTimeout.counts();
        let shortest = (0..safe)
            .map(|index| KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Safe(index)))
            .min_by_key(KnobPlan::leader_timeout)
            .expect("a liveness-safe leader timeout");
        let staged = FuzzInput {
            tape: vec![0x89, 0x94, 0x60, 0x22, 0x2c, 0x54, 0xb8, 0x96],
            required_containers: 26,
            term_length: TermLength::new(NZU32!(4)),
            optimistic_views: ViewDelta::new(6),
            handoff: Handoff::Stage(()),
            mailbox_size: NZUsize!(512),
            forwarding: ForwardPolicy::SilentVoters,
            reporting: ReporterWiring::SecondSlot,
            sizes_enable: false,
            knobs: shortest
                .with(Knob::CertificationGap, Pick::Safe(1))
                .with(Knob::FetchRetryDelay, Pick::Safe(0)),
            ..quiet_slow_pair_input()
        };
        let waiting = FuzzInput {
            tape: vec![0x86, 0xa5, 0x00, 0x0c, 0xf9, 0x0f, 0xe3, 0x8f],
            required_containers: 28,
            optimistic_views: ViewDelta::new(7),
            handoff: Handoff::Wait,
            mailbox_size: NZUsize!(1024),
            sizes_enable: false,
            knobs: shortest,
            ..quiet_slow_pair_input()
        };
        for input in [&staged, &waiting] {
            assert!(checked_as_quiet(input, false, input.term_length) && slow_pair(input, false));
        }
        fuzz::<SimplexCertificateMockByzantineFirstLeader, Standard, CodeCoverage>(staged);
        fuzz_cert_mock::<Standard, CodeCoverage>(waiting);
    }

    /// The input of a heterogeneous-settings test: four required containers,
    /// one Byzantine participant, a connected network, term length three, a
    /// run-wide `Wait` handoff decision and the plan `plan`.
    fn hetero_input(plan: HeteroPlan) -> FuzzInput {
        FuzzInput {
            hetero: plan,
            ..test_input(SEED, 4, TermLength::new(NZU32!(3)))
        }
    }

    /// Whether some engine of `input` runs with settings other than the
    /// run's own.
    fn varies(input: &FuzzInput) -> bool {
        let term_length = TermLength::new(NZU32!(3));
        let base = input.node_config(0, term_length);
        (1..input.configuration.n as usize).any(|node| {
            let config = input.node_config(node, term_length);
            config.knobs != base.knobs
                || config.optimistic_views != base.optimistic_views
                || std::mem::discriminant(&config.forwarding)
                    != std::mem::discriminant(&base.forwarding)
                || config.handoff != base.handoff
        })
    }

    /// A liveness-safe plan on each axis changes some honest engine and the
    /// run passes every check, progress included. The handoff axis also runs
    /// with distinct decisions, so some engine votes early under the run-wide
    /// `Wait`, and with a salt that forces per-request answers.
    #[test]
    fn liveness_safe_hetero_plans_pass_every_check() {
        use commonware_consensus_fuzz_core::hetero::{
            FORWARDING, HANDOFF, HeteroMode, LOOKAHEAD, Pattern, RETENTION, TIMERS,
        };
        let plan =
            |axes, pattern, salt| HeteroPlan::new(HeteroMode::LivenessSafe, axes, pattern, salt);
        let plans = [
            plan(LOOKAHEAD, Pattern::SplitHalf, 0),
            plan(TIMERS, Pattern::SplitHalf, 0),
            plan(RETENTION, Pattern::SplitHalf, 0),
            plan(FORWARDING, Pattern::AllDistinct, 0),
            plan(HANDOFF, Pattern::AllDistinct, 0),
            plan(HANDOFF, Pattern::Outlier, 2),
        ];
        for plan in plans {
            let input = hetero_input(plan);
            assert!(varies(&input), "{plan}");
            assert!(should_bound_standard_liveness(&input), "{plan}");
            standard(input);
        }
        let input = hetero_input(plans[4]);
        assert!(
            (0..4).any(
                |node| input.node_config(node, TermLength::new(NZU32!(3))).handoff
                    == Handoff::Vote(())
            ),
            "some engine votes early"
        );
        assert!(plans[5].forces_per_request_handoff());
    }

    /// The audited runner gives each engine its own settings, and a
    /// liveness-safe plan on the lookahead, the retention and the handoff
    /// decision passes every check, the per-node audit of early votes and the
    /// state bounds of each engine included.
    #[test]
    fn a_liveness_safe_hetero_audited_run_passes_every_check() {
        use commonware_consensus_fuzz_core::hetero::{
            HANDOFF, HeteroMode, LOOKAHEAD, Pattern, RETENTION,
        };
        let input = hetero_input(HeteroPlan::new(
            HeteroMode::LivenessSafe,
            LOOKAHEAD | RETENTION | HANDOFF,
            Pattern::AllDistinct,
            0,
        ));
        assert!(varies(&input));
        assert!(should_bound_standard_liveness(&input));
        let _ =
            run_audited_standard_once_with::<simplex::SimplexCertificateMock>(input, None, None);
    }

    /// A liveness-safe plan is still checked for progress: with no progress
    /// the run fails with the named failure, after the connected window
    /// stretched by its slowest engine. Salt 11 gives half the honest engines
    /// the liveness-safe skip policy, skips disabled, which stretches the
    /// window by 150%; the run's own knobs are the defaults.
    #[test_group("slow")]
    #[test]
    fn a_liveness_safe_hetero_run_without_progress_names_its_failure() {
        use commonware_consensus_fuzz_core::hetero::{HeteroMode, Pattern, TIMERS};
        let input = hetero_input(HeteroPlan::new(
            HeteroMode::LivenessSafe,
            TIMERS,
            Pattern::SplitHalf,
            11,
        ));
        assert!(input.knobs.is_default());
        let term_length = TermLength::new(NZU32!(3));
        assert!(
            (0..4).any(|node| matches!(
                input.node_config(node, term_length).knobs.skip(),
                SkipPolicy::Disabled
            )),
            "some engine runs with skips disabled"
        );
        assert!(should_bound_standard_liveness(&input));
        let window = input
            .window_scale()
            .scale_window(connected_window(input.required_containers));
        assert!(
            window > connected_window(input.required_containers),
            "{window:?}"
        );
        UNREACHABLE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| standard(input)));
        UNREACHABLE.set(false);
        let payload = result.expect_err("a liveness-safe run without progress must panic");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        let expected = format!("{NO_PROGRESS} within {window:?}: phase=connected;");
        assert!(message.starts_with(&expected), "{message}");
    }

    /// An aggressive plan checks safety only: the same run without progress
    /// passes.
    #[test]
    fn an_aggressive_hetero_run_checks_safety_only() {
        use commonware_consensus_fuzz_core::hetero::{HeteroMode, Pattern, TIMERS};
        let input = hetero_input(HeteroPlan::new(
            HeteroMode::Aggressive,
            TIMERS,
            Pattern::Outlier,
            0,
        ));
        assert!(!should_bound_standard_liveness(&input));
        assert!(!input.window_scale().is_liveness_safe());
        UNREACHABLE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| standard(input)));
        UNREACHABLE.set(false);
        assert!(result.is_ok(), "an aggressive run checks safety only");
    }

    /// A congestion plan with limits on every participant: both directions at
    /// `bandwidth` bytes per second, with `backlog`.
    fn congestion_of(
        mode: CongestionMode,
        bandwidth: usize,
        backlog: Option<NonZeroUsize>,
        burst: bool,
    ) -> CongestionPlan {
        CongestionPlan {
            mode,
            scope: Scope::All,
            direction: Direction::Both,
            bandwidth,
            backlog,
            peer_select: 0,
            burst,
        }
    }

    /// The input of a congestion test: four required containers, one Byzantine
    /// participant, a connected network and the congestion `plan`.
    fn congested_input(plan: CongestionPlan) -> FuzzInput {
        FuzzInput {
            congestion: plan,
            ..test_input(SEED, 4, TermLength::ONE)
        }
    }

    /// The Standard run of `input` as its target runs it: unpaced when its
    /// congestion draws unclog bursts.
    fn congested(input: FuzzInput) {
        clog::with_burst_release(input.congestion.unclog_burst(), || standard(input));
    }

    /// Temporary limits on every participant, with a small backlog and unclog
    /// bursts, give a connected run a fault phase, started with no lead-in;
    /// the run passes the post-GST progress check and every other check, at
    /// the smallest and at the default mailbox.
    #[test]
    fn temporary_congestion_with_bursts_passes_every_check() {
        let plan = congestion_of(CongestionMode::Temporary, 256, NonZeroUsize::new(2), true);
        for mailbox_size in [NZUsize!(1), DEFAULT_MAILBOX_SIZE] {
            let input = FuzzInput {
                mailbox_size,
                ..congested_input(plan)
            };
            assert!(has_network_fault(&input) && should_bound_standard_liveness(&input));
            assert!(!checked_as_quiet(&input, false, input.term_length));
            with_lead_in(0, || congested(input));
        }
    }

    /// A zero rate on every participant with no backlog limit and no unclog
    /// burst: the lift at GST hands each receiver the whole backlog, which
    /// leaves paced, and the heal reads its baselines once the honest nodes
    /// have read it; the run passes the post-GST progress check and every
    /// other check.
    #[test]
    fn a_paced_zero_rate_lift_passes_every_check() {
        let plan = congestion_of(CongestionMode::Temporary, 0, None, false);
        congested(congested_input(plan));
    }

    /// A zero rate on every participant with unclog bursts, started with no
    /// lead-in: the lift at GST delivers the whole backlog at once and the
    /// receivers hand it over unpaced; the run passes the post-GST progress
    /// check and every other check.
    #[test]
    fn a_zero_rate_lift_with_bursts_passes_every_check() {
        let plan = congestion_of(CongestionMode::Temporary, 0, None, true);
        with_lead_in(0, || congested(congested_input(plan)));
    }

    /// The post-GST progress check covers a congested run: a run under
    /// temporary limits that cannot progress fails with the named failure.
    #[test_group("slow")]
    #[test]
    fn temporary_congestion_without_progress_after_gst_names_its_failure() {
        let plan = congestion_of(CongestionMode::Temporary, 256, NonZeroUsize::new(2), true);
        let message = panic_without_progress_after_gst(|| congested(congested_input(plan)));
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
    }

    /// Persistent limits outlast GST, so the run checks safety only: the
    /// slowest plan finishes before the runtime timeout, also without
    /// progress.
    #[test]
    fn persistent_congestion_checks_safety_only() {
        let plan = congestion_of(CongestionMode::Persistent, 64, NonZeroUsize::new(1), false);
        let input = congested_input(plan);
        assert!(has_network_fault(&input) && !should_bound_standard_liveness(&input));
        congested(input.clone());
        UNREACHABLE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| congested(input)));
        UNREACHABLE.set(false);
        assert!(result.is_ok(), "a persistent run checks safety only");
    }

    /// A channel cut of `mode` on `channels`, in `direction`, of `scope`, with
    /// its targets starting at the first honest participant they may pick.
    fn channel_cut_of(
        mode: channel_cut::ChannelCutMode,
        channels: channel_cut::ChannelMask,
        direction: channel_cut::Direction,
        scope: channel_cut::Scope,
    ) -> ChannelCutPlan {
        ChannelCutPlan {
            mode,
            channels,
            direction,
            scope,
            peer_select: 0,
        }
    }

    /// The input of a channel cut test: four required containers, one
    /// Byzantine participant (node 0), a connected network and the channel
    /// cut `plan`.
    fn cut_input(plan: ChannelCutPlan) -> FuzzInput {
        FuzzInput {
            channel_cut: plan,
            ..test_input(SEED, 4, TermLength::ONE)
        }
    }

    /// The input of a fault profile test: four required containers, one
    /// Byzantine participant, a connected network and `profile` with salt
    /// `salt`.
    fn profiled_input(profile: fault_profile::Profile, salt: u8) -> FuzzInput {
        FuzzInput {
            fault_profile: fault_profile::FaultProfilePlan {
                profile,
                seed_salt: salt,
            },
            ..test_input(SEED, 4, TermLength::ONE)
        }
    }

    /// A temporary cut gives a connected run a fault phase, keeps its progress
    /// check and turns its quiet check off.
    fn assert_temporary_cut_checks(input: &FuzzInput) {
        assert!(has_network_fault(input), "{}", input.channel_cut);
        assert!(
            should_bound_standard_liveness(input),
            "{}",
            input.channel_cut
        );
        assert!(
            !checked_as_quiet(input, false, input.term_length),
            "{}",
            input.channel_cut
        );
    }

    /// The proposal arrives and the full block does not: temporary cuts of the
    /// block relay alone, outbound from node 1, which leads every fourth view,
    /// and inbound to node 2, a follower, under silent-voter forwarding and
    /// staged handoffs. Each run heals at GST and passes the post-GST progress
    /// check and every other check.
    #[test]
    fn temporary_block_relay_cuts_pass_every_check() {
        use channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope};
        let outbound = cut_input(channel_cut_of(
            ChannelCutMode::Temporary,
            ChannelMask::BLOCK_RELAY,
            Direction::Outbound,
            Scope::SingleHonest,
        ));
        let inbound = FuzzInput {
            forwarding: ForwardPolicy::SilentVoters,
            handoff: Handoff::Stage(()),
            ..cut_input(ChannelCutPlan {
                direction: Direction::Inbound,
                peer_select: 1,
                ..outbound.channel_cut
            })
        };
        assert_eq!(outbound.channel_cut.targets(4, 1), [1]);
        assert_eq!(inbound.channel_cut.targets(4, 1), [2]);
        for input in [outbound, inbound] {
            assert_temporary_cut_checks(&input);
            standard(input);
        }
    }

    /// The post-GST progress check covers a run with a cut of the block relay:
    /// a run under a temporary cut that cannot progress fails with the named
    /// failure.
    #[test_group("slow")]
    #[test]
    fn a_temporary_channel_cut_without_progress_after_gst_names_its_failure() {
        use channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope};
        let plan = channel_cut_of(
            ChannelCutMode::Temporary,
            ChannelMask::BLOCK_RELAY,
            Direction::Outbound,
            Scope::SingleHonest,
        );
        let message = panic_without_progress_after_gst(|| standard(cut_input(plan)));
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
    }

    /// The full block arrives and the proposal does not: temporary cuts of the
    /// vote channel alone, outbound from node 1 and both ways, with the block
    /// relay open. Each run passes the post-GST progress check and every other
    /// check.
    #[test]
    fn temporary_pending_cuts_pass_every_check() {
        use channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope};
        for direction in [Direction::Outbound, Direction::Bidirectional] {
            let plan = channel_cut_of(
                ChannelCutMode::Temporary,
                ChannelMask::PENDING,
                direction,
                Scope::SingleHonest,
            );
            assert!(!plan.cuts_block_relay());
            let input = cut_input(plan);
            assert_temporary_cut_checks(&input);
            standard(input);
        }
    }

    /// Temporary cuts of the resolver on every node and of the certificate
    /// channel on half of the honest nodes pass the post-GST progress check and
    /// every other check.
    #[test]
    fn temporary_resolver_and_recovered_cuts_pass_every_check() {
        use channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope};
        for (channels, scope) in [
            (ChannelMask::RESOLVER, Scope::All),
            (ChannelMask::RECOVERED, Scope::HalfHonest),
        ] {
            let input = cut_input(channel_cut_of(
                ChannelCutMode::Temporary,
                channels,
                Direction::Bidirectional,
                scope,
            ));
            assert_temporary_cut_checks(&input);
            standard(input);
        }
    }

    /// A persistent cut of the block relay, on one honest node and on every
    /// node, outlasts GST, so the run checks safety only: it finishes, also
    /// without progress.
    #[test]
    fn persistent_block_relay_cuts_check_safety_only() {
        use channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope};
        for scope in [Scope::SingleHonest, Scope::All] {
            let input = cut_input(channel_cut_of(
                ChannelCutMode::Persistent,
                ChannelMask::BLOCK_RELAY,
                Direction::Bidirectional,
                scope,
            ));
            assert!(has_network_fault(&input) && !should_bound_standard_liveness(&input));
            standard(input.clone());
            UNREACHABLE.set(true);
            let result = panic::catch_unwind(panic::AssertUnwindSafe(|| standard(input)));
            UNREACHABLE.set(false);
            assert!(
                result.is_ok(),
                "{scope:?}: a persistent cut checks safety only"
            );
        }
    }

    /// A run under a temporary cut of every channel but the resolver, on
    /// half of the honest nodes, replays exactly: the same faults, the same
    /// heal and the same views at the heal.
    #[test]
    fn a_channel_cut_run_replays_exactly() {
        use channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope};
        let input = cut_input(channel_cut_of(
            ChannelCutMode::Temporary,
            ChannelMask::from_bits(
                ChannelMask::PENDING.bits()
                    | ChannelMask::RECOVERED.bits()
                    | ChannelMask::BLOCK_RELAY.bits(),
            ),
            Direction::Inbound,
            Scope::HalfHonest,
        ));
        let first = fault_summary_of(|| standard(input.clone()));
        assert_eq!(first, fault_summary_of(|| standard(input)));
    }

    /// The audited runner applies the cut too: a temporary cut of the vote and
    /// certificate channels on one honest node of a fault-free run passes the
    /// post-GST progress check and the audit.
    #[test]
    fn an_audited_run_with_a_temporary_channel_cut_passes() {
        use channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope};
        let input = FuzzInput {
            channel_cut: channel_cut_of(
                ChannelCutMode::Temporary,
                ChannelMask::from_bits(ChannelMask::PENDING.bits() | ChannelMask::RECOVERED.bits()),
                Direction::Bidirectional,
                Scope::SingleHonest,
            ),
            ..audit_input()
        };
        assert_temporary_cut_checks(&input);
        let (valid, _) = run_audited_standard_once::<simplex::SimplexCertificateMock>(input);
        assert!(valid);
    }

    /// A profile's families reach a Standard run: the gray failure lands on an
    /// honest validator, an admitted cut becomes the run's static partition,
    /// the run gets a fault phase and keeps its liveness check, and it is not
    /// checked as quiet; a trusted continuation and a mild profile arm nothing.
    #[test]
    fn a_profile_arms_its_families_on_a_standard_run() {
        use fault_profile::{FaultFamily, Profile};
        for (profile, families) in [
            (
                Profile::GrayAndClog,
                &[FaultFamily::Clog, FaultFamily::GrayFailure][..],
            ),
            (
                Profile::GrayClogSlow,
                &[
                    FaultFamily::Clog,
                    FaultFamily::Slow,
                    FaultFamily::GrayFailure,
                ][..],
            ),
            (
                Profile::GrayAndCut,
                &[FaultFamily::GrayFailure, FaultFamily::Cut][..],
            ),
            (
                Profile::TornCrashAndGray,
                &[FaultFamily::Clog, FaultFamily::GrayFailure][..],
            ),
        ] {
            let mut input = profiled_input(profile, 7);
            let (admitted, budget) = admit_profile(&mut input, false, ProfileRunner::Standard);
            assert_eq!(admitted.families(), families, "{profile:?}");
            assert!(budget.is_some());
            let victim = admitted.gray.expect("a gray failure").victim;
            assert!((1..4).contains(&victim), "{profile:?}: victim {victim}");
            assert_eq!(
                input.partition,
                admitted.cut.map_or(Partition::Connected, Partition::Static)
            );
            assert!(has_network_fault(&input) && should_bound_standard_liveness(&input));
            assert!(!checked_as_quiet(&input, false, input.term_length));
        }
        let mut input = profiled_input(Profile::GrayAndClog, 7);
        assert!(
            admit_profile(&mut input, true, ProfileRunner::Standard)
                .0
                .is_empty()
        );
        let mut input = profiled_input(Profile::None, 7);
        assert!(
            admit_profile(&mut input, false, ProfileRunner::Standard)
                .0
                .is_empty()
        );
    }

    /// Standard runs under a two- and a three-family profile pass every check.
    #[test]
    fn gray_and_clog_profiles_pass_every_check() {
        for profile in [
            fault_profile::Profile::GrayAndClog,
            fault_profile::Profile::GrayClogSlow,
        ] {
            standard(profiled_input(profile, 3));
        }
    }

    /// Profiles compose with the committee sizes and the other axes of the
    /// Standard tuple: Standard runs of five and six nodes under a two- and a
    /// three-family profile, a profile with a temporary channel cut and one
    /// with liveness-safe heterogeneous settings pass every check, progress
    /// included; a persistent channel cut makes a profile run safety-only.
    #[test]
    fn profiles_compose_with_committee_sizes_channel_cuts_and_hetero_settings() {
        use channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope};
        use commonware_consensus_fuzz_core::hetero::{HeteroMode, Pattern, TIMERS};
        use fault_profile::Profile;
        for configuration in [N5F1C4, N6F1C5] {
            for profile in [Profile::GrayAndClog, Profile::GrayClogSlow] {
                let input = FuzzInput {
                    configuration,
                    ..profiled_input(profile, 3)
                };
                assert!(should_bound_standard_liveness(&input), "{profile:?}");
                standard(input);
            }
        }
        let temporary = channel_cut_of(
            ChannelCutMode::Temporary,
            ChannelMask::PENDING,
            Direction::Outbound,
            Scope::SingleHonest,
        );
        let cut = FuzzInput {
            channel_cut: temporary,
            ..profiled_input(Profile::GrayAndClog, 3)
        };
        assert!(should_bound_standard_liveness(&cut));
        standard(cut);
        let hetero = FuzzInput {
            hetero: HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, Pattern::SplitHalf, 0),
            ..profiled_input(Profile::GrayClogSlow, 3)
        };
        assert!(should_bound_standard_liveness(&hetero));
        standard(hetero);
        let persistent = FuzzInput {
            channel_cut: ChannelCutPlan {
                mode: ChannelCutMode::Persistent,
                ..temporary
            },
            ..profiled_input(Profile::GrayAndClog, 3)
        };
        assert!(!should_bound_standard_liveness(&persistent));
        standard(persistent);
    }

    /// The omission target takes no fault profile: its forced input clears an
    /// active one, and the target runs that input without a panic.
    #[test]
    fn the_notarize_omission_target_clears_a_fault_profile() {
        let mut input = profiled_input(fault_profile::Profile::GrayAndClog, 3);
        assert!(input.fault_profile.is_active());
        force_notarize_omission(&mut input);
        assert!(input.fault_profile.is_mild());
        fuzz_audit_notarize_omission::<simplex::SimplexCertificateMock>(profiled_input(
            fault_profile::Profile::PersistentGrayAndClog,
            3,
        ));
    }

    /// A Standard run under a gray failure with a cut, which becomes the run's
    /// static partition, passes every check and replays exactly.
    #[test]
    fn a_gray_and_cut_profile_passes_every_check() {
        let input = profiled_input(fault_profile::Profile::GrayAndCut, 3);
        let first = fault_summary_of(|| standard(input.clone()));
        assert_eq!(first, fault_summary_of(|| standard(input)));
    }

    /// The control of the backlog gate: a run under a profile's gray failure
    /// skips the honest-term check ([`backlog_free`]) and judges its progress
    /// gaps from the end of the heal's settle, or not at all without one
    /// ([`gap_window`]); the same run without it judges them from the opening
    /// of its progress window.
    #[test]
    fn a_gray_failure_judges_progress_gaps_after_the_drain() {
        let mut input = profiled_input(fault_profile::Profile::GrayAndClog, 7);
        let (admitted, _) = admit_profile(&mut input, false, ProfileRunner::Standard);
        let gray = admitted.gray.expect("a gray failure");
        let checked = || gaps_checked::<SimplexCertificateMock>(true, CertifyChoice::Always);
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let drained = since + Duration::from_secs(3);
        assert!(backlog_free() && checked().is_some());
        assert_eq!(gap_window(since, Some(drained)), Some(since));
        assert_eq!(gap_window(since, None), Some(since));
        gray_failure::run(gray, || {
            assert!(!backlog_free() && checked().is_some());
            assert_eq!(gap_window(since, Some(drained)), Some(drained));
            assert_eq!(gap_window(since, None), None);
        });
    }

    /// A clogged run and a slowed run judge their progress gaps from the end
    /// of the heal's settle ([`gap_window`]), as a gray failure does.
    #[test]
    fn clogged_and_slowed_runs_judge_progress_gaps_after_the_drain() {
        use commonware_cryptography::{Signer as _, ed25519};
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let drained = since + Duration::from_secs(3);
        let clog = clog::ClogPlan::new(vec![clog::Clog {
            node: 1,
            dir: clog::Dir::Both,
            start: Duration::ZERO,
            length: Duration::from_secs(1),
        }]);
        clog::Clogged {
            inner: (),
            plan: clog,
        }
        .run(|()| {
            let participants: Vec<_> = (0..4u64)
                .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                .collect();
            clog::prepare(&participants);
            assert!(!backlog_free());
            assert_eq!(gap_window(since, Some(drained)), Some(drained));
            assert_eq!(gap_window(since, None), None);
        });
        slow::Slowed {
            inner: (),
            plan: every_class(),
        }
        .run(|()| {
            slow::prepare(&slow::SIMPLEX_CLASSES);
            assert!(!backlog_free());
            assert_eq!(gap_window(since, Some(drained)), Some(drained));
            assert_eq!(gap_window(since, None), None);
        });
        assert!(backlog_free());
    }

    /// The persistent profile outlasts GST, so its run checks safety only: it
    /// finishes, also without progress.
    #[test]
    fn a_persistent_gray_failure_checks_safety_only() {
        let input = profiled_input(fault_profile::Profile::PersistentGrayAndClog, 3);
        assert!(has_network_fault(&input) && !should_bound_standard_liveness(&input));
        standard(input.clone());
        UNREACHABLE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| standard(input)));
        UNREACHABLE.set(false);
        assert!(result.is_ok(), "a persistent profile checks safety only");
    }

    /// The post-GST progress check covers a profile run: a run under a gray
    /// failure and clogs that cannot progress fails with the named failure.
    #[test_group("slow")]
    #[test]
    fn a_profile_run_without_progress_after_gst_names_its_failure() {
        let input = profiled_input(fault_profile::Profile::GrayAndClog, 3);
        let message = panic_without_progress_after_gst(|| standard(input));
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
    }

    /// The heal barrier covers a profile's gray failure: a run whose budget
    /// does not hear that the gray failure healed fails at the barrier.
    #[test]
    fn an_unhealed_gray_failure_fails_at_the_heal_barrier() {
        let input = profiled_input(fault_profile::Profile::GrayAndClog, 3);
        UNHEALED_GRAY.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| standard(input)));
        UNHEALED_GRAY.set(false);
        let payload = result.expect_err("an unhealed gray failure must panic");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.starts_with("fault budget: validator")
                && message.ends_with("still gray at the heal barrier"),
            "{message}"
        );
    }

    /// A live control of the honest-block check of the standard driver, end to
    /// end: in a run with a Byzantine participant, an honest engine receives a
    /// malformed vote from an honest peer and blocks it through its own blocker.
    #[test]
    fn an_honest_block_fails_a_byzantine_standard_run() {
        MALFORMED_HONEST_VOTE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            standard(test_input(SEED, MIN_REQUIRED_CONTAINERS, TermLength::ONE))
        }));
        MALFORMED_HONEST_VOTE.set(false);
        let payload = result.expect_err("a run with a block of an honest peer must panic");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.starts_with(invariants::HONEST_BLOCK), "{message}");
    }

    /// A live control of the honest-block check of the audited driver.
    #[test]
    fn an_honest_block_fails_an_audited_run() {
        let message = planted_block_failure(|| {
            let _ = run_audited_standard_once::<simplex::SimplexCertificateMock>(FuzzInput {
                configuration: N4F1C3,
                ..audit_input()
            });
        });
        assert!(message.starts_with(invariants::HONEST_BLOCK), "{message}");
    }

    /// Runs `run` with the blocks of the first honest participant withheld from
    /// every peer, so the peers cannot verify its proposals and its terms time
    /// out, and returns its panic message.
    fn withheld_blocks_failure(run: impl FnOnce()) -> String {
        WITHHOLD_HONEST_BLOCKS.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(run));
        WITHHOLD_HONEST_BLOCKS.set(false);
        let payload = result.expect_err("a run whose honest-led terms time out must panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    }

    /// A live control of the honest-term check of the standard driver: an
    /// all-honest run cut until GST.
    #[test]
    fn withheld_honest_blocks_fail_the_honest_term_check() {
        let message = withheld_blocks_failure(|| {
            standard(FuzzInput {
                configuration: N4F0C4,
                partition: Partition::Static(SetPartition::n4(5)),
                ..test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE)
            })
        });
        assert!(message.starts_with(invariants::HONEST_TERM), "{message}");
    }

    #[test]
    fn the_progress_gap_bound_covers_the_timeouts_of_every_term_in_a_row() {
        let stall = Duration::from_secs(12);
        assert_eq!(progress_gap_bound(0, stall), Duration::from_secs(61));
        assert_eq!(progress_gap_bound(1, stall), Duration::from_secs(91));
        assert_eq!(progress_gap_bound(2, stall), Duration::from_secs(121));
        let shortest = Duration::from_millis(*simplex::STALL_TIMEOUT_MS.start());
        assert!(progress_gap_bound(0, shortest) > STANDARD_CERTIFICATION_TIMEOUT * 2);
        assert!(shortest > STANDARD_CERTIFICATION_TIMEOUT);
        assert!(progress_gap_bound(2, stall) < POST_GST_WINDOW_FLOOR);
    }

    /// The gap check runs only for electors whose leaders cycle through the
    /// participants: the threshold VRF elector can elect a Byzantine leader any
    /// number of times in a row, and the Byzantine-first elector adds a
    /// Byzantine term to its cycle.
    #[test]
    fn only_cyclic_electors_check_progress_gaps() {
        assert!(gaps_checked::<SimplexBls12381ThresholdVrf>(true, CertifyChoice::Always).is_none());
        assert!(
            gaps_checked::<SimplexCertificateMockByzantineFirstLeader>(true, CertifyChoice::Always)
                .is_none()
        );
        assert!(gaps_checked::<SimplexCertificateMock>(true, CertifyChoice::Always).is_some());
        assert!(
            gaps_checked::<SimplexCertificateMockAttributable>(true, CertifyChoice::Always)
                .is_some()
        );
        assert!(gaps_checked::<SimplexCertificateMock>(false, CertifyChoice::Always).is_none());
    }

    /// A live control of the progress-gap check: an all-honest run cut until GST
    /// loses every link for longer than the bound once one node finalizes after
    /// the sync point, then finalizes its target within the window.
    #[test]
    fn an_outage_after_the_sync_point_fails_the_progress_gap_check() {
        POST_HEAL_OUTAGE.set(Some(Duration::from_secs(120)));
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            standard(FuzzInput {
                configuration: N4F0C4,
                partition: Partition::Static(SetPartition::n4(5)),
                ..test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE)
            })
        }));
        POST_HEAL_OUTAGE.set(None);
        let payload = result.expect_err("a run silent for longer than the bound must panic");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.starts_with(invariants::PROGRESS_GAP), "{message}");
    }

    /// A planted control of the progress-gap check after the drain: a clogged
    /// run and a slowed run of four honest validators cut until GST lose every
    /// link for longer than the bound once one node finalizes after the heal's
    /// settle, then finalize their target within the window. Each fails the
    /// progress-gap check.
    #[test]
    fn an_outage_after_the_drain_fails_the_progress_gap_check() {
        let input = FuzzInput {
            configuration: N4F0C4,
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE)
        };
        let clog = clog::ClogPlan::new(vec![clog::Clog {
            node: 2,
            dir: clog::Dir::Both,
            start: Duration::ZERO,
            length: clog::CLOG_WINDOW,
        }]);
        let outage = |run: Box<dyn FnOnce()>| {
            POST_HEAL_OUTAGE.set(Some(Duration::from_secs(120)));
            let result = panic::catch_unwind(panic::AssertUnwindSafe(run));
            POST_HEAL_OUTAGE.set(None);
            let payload = result.expect_err("a run silent for longer than the bound must panic");
            payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default()
        };
        let clogged = {
            let input = input.clone();
            outage(Box::new(move || {
                clog::Clogged {
                    inner: input,
                    plan: clog,
                }
                .run(standard)
            }))
        };
        let slowed = outage(Box::new(move || {
            slow::Slowed {
                inner: input,
                plan: every_class(),
            }
            .run(standard)
        }));
        for (label, message) in [("clog", clogged), ("slow", slowed)] {
            assert!(
                message.starts_with(invariants::PROGRESS_GAP),
                "{label}: {message}"
            );
        }
    }

    /// A live control of the honest-term tail: after the sync point of an
    /// all-honest run cut until GST, its nodes do not reach the tail target,
    /// and nothing is nullified.
    #[test]
    fn a_stall_after_the_sync_point_fails_the_honest_term_check() {
        TAIL_UNREACHABLE.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            standard(FuzzInput {
                configuration: N4F0C4,
                partition: Partition::Static(SetPartition::n4(5)),
                ..test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::ONE)
            })
        }));
        TAIL_UNREACHABLE.set(false);
        let payload = result.expect_err("a run that stalls after its sync point must panic");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.starts_with(invariants::HONEST_TERM), "{message}");
    }

    /// The same control with terms of five views.
    #[test]
    fn withheld_honest_blocks_fail_a_multi_view_term() {
        let message = withheld_blocks_failure(|| {
            standard(FuzzInput {
                configuration: N4F0C4,
                partition: Partition::Static(SetPartition::n4(5)),
                ..test_input(SEED, MAX_REQUIRED_CONTAINERS, TermLength::new(NZU32!(5)))
            })
        });
        assert!(message.starts_with(invariants::HONEST_TERM), "{message}");
    }

    /// A live control of the honest-term check of the audited driver: an
    /// all-honest run cut until GST.
    #[test]
    fn withheld_honest_blocks_fail_an_audited_run() {
        let message = withheld_blocks_failure(|| {
            let _ = run_audited_standard_once::<simplex::SimplexCertificateMock>(FuzzInput {
                partition: Partition::Static(SetPartition::n4(5)),
                required_containers: MAX_REQUIRED_CONTAINERS,
                ..audit_input()
            });
        });
        assert!(message.starts_with(invariants::HONEST_TERM), "{message}");
    }

    /// A live control of the honest-block check of the Twins driver: one honest
    /// participant blocks another in a campaign.
    #[test]
    fn an_honest_block_fails_a_twins_campaign() {
        let message = planted_block_failure(|| {
            run_twins::<simplex::SimplexCertificateMock>(
                test_input(SEED, MIN_REQUIRED_CONTAINERS, TermLength::ONE),
                TwinsRole::Campaign,
                false,
                false,
                false,
                None,
                None,
            );
        });
        assert!(message.starts_with(invariants::HONEST_BLOCK), "{message}");
    }

    /// A Twins campaign whose honest nodes cannot reach their post-prefix count
    /// fails within its window with a named panic, before the runtime timeout:
    /// each honest node's count, target and engine state.
    #[test]
    fn twins_campaign_without_progress_names_its_failure() {
        let input = test_input(SEED, 3, TermLength::ONE);
        let window = twins_window::<simplex::SimplexCertificateMock>(&input, false, false).1;
        let message = panic_without_progress_after_gst(|| {
            run_twins::<simplex::SimplexCertificateMock>(
                input,
                TwinsRole::Campaign,
                false,
                false,
                false,
                None,
                None,
            );
        });
        assert!(
            message.starts_with(&format!(
                "simplex Twins: no post-prefix progress within {window:?}: phase=post-prefix;"
            )),
            "{message}"
        );
        // Node 2 is the compromised identity; the three others are watched.
        for node in [0, 1, 3] {
            assert!(
                message.contains(&format!(
                    " node{node}={{baseline=0 target=18446744073709551615 current="
                )),
                "{message}"
            );
        }
        assert!(!message.contains(" node2={baseline="), "{message}");
        assert!(!message.contains("current=0}"), "{message}");
        assert!(
            message.contains(" voter={node0={current_view="),
            "{message}"
        );
        assert!(message.contains(" tracked_views="), "{message}");
        assert!(!message.contains("=?"), "{message}");
        assert!(message.ends_with(" held=0"), "{message}");
    }

    /// A TwinsMutator input that checks its post-prefix progress: four nodes
    /// with one fault, single-view terms, no lookahead, a `Wait` handoff and a
    /// Disrupter that acts on two fault views within the first three views.
    fn checked_mutator_input() -> FuzzInput {
        FuzzInput {
            optimistic_views: ViewDelta::zero(),
            strategy: StrategyChoice::SmallScope {
                fault_rounds: 2,
                fault_rounds_bound: 3,
            },
            ..test_input(SEED, 3, TermLength::ONE)
        }
    }

    #[test]
    fn twins_mutator_liveness_follows_its_predicate() {
        use commonware_consensus_fuzz_core::{
            N4F3C1,
            hetero::{HeteroMode, Pattern, TIMERS},
            knobs::KnobsExt,
        };
        let mock = should_check_twins_mutator_liveness::<SimplexCertificateMock>;
        let vrf = should_check_twins_mutator_liveness::<SimplexBls12381ThresholdVrf>;
        let base = checked_mutator_input();
        for handoff in HANDOFF_DECISIONS {
            let input = FuzzInput {
                handoff,
                ..base.clone()
            };
            assert!(mock(&input), "{handoff:?}");
            assert!(vrf(&input), "{handoff:?}");
        }
        for configuration in [N4F0C4, N4F3C1, N5F1C4, N6F1C5] {
            let input = FuzzInput {
                configuration,
                ..base.clone()
            };
            assert!(!mock(&input), "{configuration:?}");
        }
        let future = FuzzInput {
            strategy: StrategyChoice::FutureScope {
                fault_rounds: 2,
                fault_rounds_bound: 3,
            },
            ..base.clone()
        };
        assert!(mock(&future));
        for strategy in [
            StrategyChoice::AnyScope,
            StrategyChoice::HeaderScope {
                fault_rounds: 2,
                fault_rounds_bound: 3,
                mutation: commonware_consensus_fuzz_core::strategy::HeaderMutation::PreviousParent,
            },
            StrategyChoice::SplitHeader {
                fault_rounds: 2,
                fault_rounds_bound: 3,
            },
        ] {
            let unbounded = FuzzInput {
                strategy,
                ..base.clone()
            };
            assert!(!mock(&unbounded), "{strategy:?}");
            assert!(!vrf(&unbounded), "{strategy:?}");
        }
        let long_terms = FuzzInput {
            term_length: TermLength::new(NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            ..base.clone()
        };
        assert!(mock(&long_terms));
        assert!(vrf(&long_terms));
        let withheld = FuzzInput {
            block_filter: BlockFilterChoice::DropRecipient {
                view: View::new(2),
                target_idx: 1,
            },
            ..base.clone()
        };
        assert!(!mock(&withheld));
        let rejected = FuzzInput {
            certify: CertifyChoice::RejectView { view: View::new(3) },
            ..base.clone()
        };
        assert!(!mock(&rejected));
        let knobs = KnobsExt {
            raw: [0x0e, 0, 0, 0],
        }
        .resolve();
        assert!(!knobs.is_liveness_safe());
        let aggressive_knobs = FuzzInput {
            knobs,
            ..base.clone()
        };
        assert!(!mock(&aggressive_knobs));
        let aggressive_hetero = FuzzInput {
            hetero: HeteroPlan::new(HeteroMode::Aggressive, TIMERS, Pattern::Outlier, 0),
            ..base.clone()
        };
        assert!(!mock(&aggressive_hetero));
        let congestion = congestion_of(CongestionMode::Persistent, 64, NonZeroUsize::new(1), false);
        let cut = channel_cut_of(
            channel_cut::ChannelCutMode::Persistent,
            channel_cut::ChannelMask::BLOCK_RELAY,
            channel_cut::Direction::Bidirectional,
            channel_cut::Scope::All,
        );
        let profile = fault_profile::FaultProfilePlan {
            profile: fault_profile::Profile::PersistentGrayAndClog,
            seed_salt: 3,
        };
        assert!(!congestion.is_liveness_safe());
        assert!(!cut.is_liveness_safe());
        assert!(!profile.is_liveness_safe());
        for (persistent, safe) in [
            (
                FuzzInput {
                    congestion,
                    ..base.clone()
                },
                FuzzInput {
                    congestion: congestion.liveness_safe(),
                    ..base.clone()
                },
            ),
            (
                FuzzInput {
                    channel_cut: cut,
                    ..base.clone()
                },
                FuzzInput {
                    channel_cut: cut.liveness_safe(),
                    ..base.clone()
                },
            ),
            (
                FuzzInput {
                    fault_profile: profile,
                    ..base.clone()
                },
                FuzzInput {
                    fault_profile: profile.liveness_safe(),
                    ..base.clone()
                },
            ),
        ] {
            assert!(!mock(&persistent), "{persistent:?}");
            assert!(!vrf(&persistent), "{persistent:?}");
            assert!(mock(&safe), "{safe:?}");
            assert!(vrf(&safe), "{safe:?}");
        }
        let safe_hetero = FuzzInput {
            hetero: HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, Pattern::Outlier, 0),
            ..base
        };
        assert!(mock(&safe_hetero));
    }

    /// A checked TwinsMutator run whose honest nodes cannot reach their
    /// post-prefix count fails with the named post-prefix failure, under every
    /// handoff, and with three-view terms and a lookahead.
    #[test]
    fn twins_mutator_without_progress_names_its_failure() {
        let long_terms = FuzzInput {
            term_length: TermLength::new(NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            ..checked_mutator_input()
        };
        for (base, handoff) in [
            (checked_mutator_input(), Handoff::Wait),
            (checked_mutator_input(), Handoff::Stage(())),
            (checked_mutator_input(), Handoff::Vote(())),
            (long_terms, Handoff::Vote(())),
        ] {
            let input = FuzzInput { handoff, ..base };
            let message = panic_without_progress_after_gst(|| {
                run_twins::<simplex::SimplexCertificateMock>(
                    input,
                    TwinsRole::Mutator,
                    false,
                    false,
                    false,
                    None,
                    None,
                );
            });
            assert!(message.starts_with(NO_POST_PREFIX_PROGRESS), "{message}");
        }
    }

    /// A TwinsMutator run outside the predicate checks safety only: with no
    /// reachable post-prefix count, a run that withholds a block and a run
    /// whose Disrupter acts for the whole run pass.
    #[test]
    fn unchecked_twins_mutator_runs_check_safety_only() {
        let unbounded = FuzzInput {
            strategy: StrategyChoice::AnyScope,
            ..checked_mutator_input()
        };
        let withheld = FuzzInput {
            block_filter: BlockFilterChoice::DropRecipient {
                view: View::new(2),
                target_idx: 1,
            },
            ..checked_mutator_input()
        };
        for input in [withheld, unbounded] {
            reach::reset();
            UNREACHABLE.set(true);
            let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
                run_twins::<simplex::SimplexCertificateMock>(
                    input.clone(),
                    TwinsRole::Mutator,
                    false,
                    false,
                    false,
                    None,
                    None,
                );
            }));
            UNREACHABLE.set(false);
            assert!(result.is_ok(), "{input:?}");
            assert_eq!(reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY), 1);
            assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 0);
        }
    }

    /// A checked TwinsMutator run and a campaign run record their passed
    /// post-prefix check, and each repeats its end state.
    #[test]
    fn checked_twins_runs_pass_and_repeat() {
        for role in [TwinsRole::Mutator, TwinsRole::Campaign] {
            let ends = [0, 1].map(|_| {
                reach::reset();
                twin_config::observe::start();
                let _ = run_twins::<simplex::SimplexCertificateMock>(
                    checked_mutator_input(),
                    role,
                    false,
                    false,
                    false,
                    None,
                    None,
                );
                assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 1);
                assert_eq!(reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY), 0);
                twin_config::observe::take()
                    .auditor
                    .expect("a Twins run records its end state")
            });
            assert_eq!(ends[0], ends[1]);
        }
    }

    /// A TwinsMutator run checks liveness only while every honest engine keeps
    /// the Twins timers or longer ones: a liveness-safe knob value below them
    /// (a 500 ms leader timeout, a 250 ms certification gap, a fetch timeout
    /// under 1 s) leaves the run to safety, a longer one keeps the check.
    #[test]
    fn twins_mutator_liveness_needs_the_twins_timers() {
        use commonware_consensus_fuzz_core::knobs::{Knob, Pick};
        let mock = should_check_twins_mutator_liveness::<SimplexCertificateMock>;
        let base = checked_mutator_input();
        let with = |knob, pick| {
            let knobs = KnobPlan::default().with(knob, pick);
            assert!(knobs.is_liveness_safe(), "{knobs}");
            FuzzInput {
                knobs,
                ..base.clone()
            }
        };
        for (knob, pick) in [
            (Knob::LeaderTimeout, Pick::Safe(0)),
            (Knob::CertificationGap, Pick::Safe(0)),
            (Knob::FetchTimeout, Pick::Safe(0)),
            (Knob::FetchTimeout, Pick::Safe(1)),
        ] {
            assert!(!mock(&with(knob, pick)), "{knob} {pick:?}");
        }
        for (knob, pick) in [
            (Knob::LeaderTimeout, Pick::Safe(1)),
            (Knob::CertificationGap, Pick::Safe(1)),
            (Knob::CertificationGap, Pick::Safe(2)),
            (Knob::FetchTimeout, Pick::Safe(2)),
        ] {
            assert!(mock(&with(knob, pick)), "{knob} {pick:?}");
        }
    }

    /// The end state of a TwinsMutator run of `input`, audited when
    /// `record_audit`.
    fn twins_mutator_end(input: &FuzzInput, record_audit: bool) -> String {
        twin_config::observe::start();
        let _ = run_twins::<simplex::SimplexCertificateMock>(
            input.clone(),
            TwinsRole::Mutator,
            false,
            false,
            record_audit,
            None,
            None,
        );
        twin_config::observe::take()
            .auditor
            .expect("a Twins run records its end state")
    }

    /// Checked TwinsMutator runs with liveness-safe engine and network plans
    /// (changed knobs, heterogeneous timers and lookaheads, a temporary
    /// congestion and a temporary channel cut) pass and repeat their end
    /// state.
    #[test]
    fn twins_mutator_runs_apply_their_engine_and_network_plans() {
        use commonware_consensus_fuzz_core::{
            hetero::{HeteroMode, LOOKAHEAD, Pattern, TIMERS},
            knobs::KnobsExt,
        };
        let knobs = KnobsExt {
            raw: [0x3a, 0x11, 0x22, 0x33],
        }
        .resolve();
        assert!(!knobs.is_default() && knobs.is_liveness_safe());
        let base = checked_mutator_input();
        let long_terms = FuzzInput {
            term_length: TermLength::new(NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            ..base.clone()
        };
        let inputs = [
            FuzzInput {
                knobs,
                ..base.clone()
            },
            FuzzInput {
                hetero: HeteroPlan::new(
                    HeteroMode::LivenessSafe,
                    TIMERS | LOOKAHEAD,
                    Pattern::Outlier,
                    0,
                ),
                ..long_terms
            },
            FuzzInput {
                congestion: congestion_of(
                    CongestionMode::Temporary,
                    64,
                    NonZeroUsize::new(1),
                    false,
                ),
                ..base.clone()
            },
            FuzzInput {
                channel_cut: channel_cut_of(
                    channel_cut::ChannelCutMode::Temporary,
                    channel_cut::ChannelMask::PENDING,
                    channel_cut::Direction::Bidirectional,
                    channel_cut::Scope::All,
                ),
                ..base
            },
        ];
        for input in inputs {
            assert!(
                should_check_twins_mutator_liveness::<simplex::SimplexCertificateMock>(&input),
                "{input:?}"
            );
            let ends = [0, 1].map(|_| twins_mutator_end(&input, false));
            assert_eq!(ends[0], ends[1], "{input:?}");
        }
    }

    /// Audited TwinsMutator runs whose honest engines take lookaheads that
    /// differ from the run's own, and runs the liveness predicate leaves to
    /// safety (aggressive knobs, aggressive heterogeneous timers, a persistent
    /// congestion of one honest node and a persistent inbound cut of one
    /// honest node), pass and repeat their end state.
    #[test]
    fn audited_and_safety_only_twins_mutator_runs_repeat() {
        use commonware_consensus_fuzz_core::{
            hetero::{HeteroMode, LOOKAHEAD, Pattern, TIMERS},
            knobs::KnobsExt,
        };
        let base = checked_mutator_input();
        let two_view_terms = FuzzInput {
            term_length: TermLength::new(NZU32!(2)),
            ..base.clone()
        };
        let audited = [
            FuzzInput {
                optimistic_views: ViewDelta::new(4),
                hetero: HeteroPlan::new(
                    HeteroMode::LivenessSafe,
                    LOOKAHEAD,
                    Pattern::AllDistinct,
                    0,
                ),
                ..two_view_terms.clone()
            },
            FuzzInput {
                hetero: HeteroPlan::new(HeteroMode::LivenessSafe, LOOKAHEAD, Pattern::Outlier, 0),
                ..two_view_terms
            },
        ];
        for input in &audited {
            let ends = [0, 1].map(|_| twins_mutator_end(input, true));
            assert_eq!(ends[0], ends[1], "{input:?}");
        }
        let knobs = KnobsExt {
            raw: [0x0e, 0, 0, 0],
        }
        .resolve();
        assert!(!knobs.is_liveness_safe());
        let safety_only = [
            FuzzInput {
                knobs,
                ..base.clone()
            },
            FuzzInput {
                hetero: HeteroPlan::new(HeteroMode::Aggressive, TIMERS, Pattern::Outlier, 0),
                ..base.clone()
            },
            FuzzInput {
                congestion: CongestionPlan {
                    scope: Scope::SingleHonest,
                    ..congestion_of(CongestionMode::Persistent, 64, None, false)
                },
                ..base.clone()
            },
            FuzzInput {
                channel_cut: channel_cut_of(
                    channel_cut::ChannelCutMode::Persistent,
                    channel_cut::ChannelMask::PENDING,
                    channel_cut::Direction::Inbound,
                    channel_cut::Scope::SingleHonest,
                ),
                ..base
            },
        ];
        for input in &safety_only {
            assert!(
                !should_check_twins_mutator_liveness::<simplex::SimplexCertificateMock>(input),
                "{input:?}"
            );
            let ends = [0, 1].map(|_| twins_mutator_end(input, false));
            assert_eq!(ends[0], ends[1], "{input:?}");
        }
    }

    /// The window of a checked mutator run grows with its term length: its
    /// prefix holds `term_length` views per scripted round, and each prefix
    /// view adds to the window above its floor.
    #[test]
    fn twins_mutator_window_scales_with_the_term_length() {
        let base = FuzzInput {
            required_containers: 30,
            ..checked_mutator_input()
        };
        let window = |term| {
            let input = FuzzInput {
                term_length: TermLength::new(term),
                ..base.clone()
            };
            assert!(should_check_twins_mutator_liveness::<
                simplex::SimplexCertificateMock,
            >(&input));
            twins_window::<simplex::SimplexCertificateMock>(&input, false, false)
        };
        let (one_views, one) = window(NZU32!(1));
        let (five_views, five) = window(NZU32!(5));
        assert_eq!(five_views, 5 * one_views);
        assert!(five > one, "term 1: {one:?}, term 5: {five:?}");
    }

    /// TwinsMutator runs with three-view terms, with a lookahead, and with a
    /// `Vote` handoff under the round robin check their post-prefix progress,
    /// pass, and repeat their end state.
    #[test]
    fn twins_mutator_checks_long_terms_lookahead_and_vote() {
        let three = TermLength::new(NZU32!(3));
        let base = checked_mutator_input();
        for input in [
            FuzzInput {
                term_length: three,
                ..base.clone()
            },
            FuzzInput {
                term_length: three,
                optimistic_views: ViewDelta::new(2),
                handoff: Handoff::Stage(()),
                ..base.clone()
            },
            FuzzInput {
                handoff: Handoff::Vote(()),
                ..base.clone()
            },
            FuzzInput {
                term_length: three,
                optimistic_views: ViewDelta::new(2),
                handoff: Handoff::Vote(()),
                ..base
            },
        ] {
            assert!(should_check_twins_mutator_liveness::<
                simplex::SimplexCertificateMock,
            >(&input));
            let ends = [0, 1].map(|_| {
                reach::reset();
                twin_config::observe::start();
                let _ = run_twins::<simplex::SimplexCertificateMock>(
                    input.clone(),
                    TwinsRole::Mutator,
                    false,
                    false,
                    false,
                    None,
                    None,
                );
                assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 1);
                assert_eq!(reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY), 0);
                twin_config::observe::take()
                    .auditor
                    .expect("a Twins run records its end state")
            });
            assert_eq!(ends[0], ends[1], "{input:?}");
        }
    }

    /// Runs `run` with the fault summary armed and returns it.
    fn fault_summary_of(run: impl FnOnce()) -> fault_log::Summary {
        let _armed = fault_log::arm();
        run();
        fault_log::take().expect("the run is armed")
    }

    fn standard(input: FuzzInput) {
        let _ = run_standard_once::<simplex::SimplexCertificateMock>(
            input, false, false, false, None, None,
        );
    }

    fn adaptive_input(seed: u64) -> FuzzInput {
        FuzzInput {
            partition: Partition::Adaptive(Vec::new()),
            strategy: StrategyChoice::SmallScope {
                fault_rounds: 2,
                fault_rounds_bound: 3,
            },
            ..test_input(seed, 5, TermLength::ONE)
        }
    }

    #[test]
    fn fault_summary_counts_a_static_cut_and_its_heal() {
        // A 2-2 cut, {0,1} | {2,3}, from the start (an empty lead-in): nothing
        // is finalized before GST, so the target is the required containers.
        let input = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, 5, TermLength::ONE)
        };
        let target = input.required_containers;
        let audited = with_lead_in(0, || {
            fault_summary_of(|| {
                let _ = run_audited_standard_once_with::<simplex::SimplexCertificateMock>(
                    input.clone(),
                    None,
                    None,
                );
            })
        });
        let plain = with_lead_in(0, || fault_summary_of(|| standard(input.clone())));
        for summary in [plain, audited] {
            assert_eq!(
                (summary.cuts, summary.scheduled, summary.heals),
                (1, 0, 1),
                "{summary:?}"
            );
            assert_eq!(summary.withheld_rejections, 0);
            let events: Vec<_> = summary.events.iter().collect();
            assert!(
                matches!(
                    events.as_slice(),
                    [
                        fault_log::Event::Cut { partition, .. },
                        fault_log::Event::Heal { views, target: healed, .. },
                    ] if *partition == SetPartition::n4(5)
                        && views == &[0, 0, 0]
                        && *healed == target
                ),
                "{summary:?}"
            );
        }
    }

    #[test]
    fn fault_summary_of_a_connected_run_is_empty_or_counts_withheld_blocks() {
        let connected = test_input(SEED, 5, TermLength::ONE);
        assert_eq!(
            fault_summary_of(|| standard(connected.clone())),
            fault_log::Summary::default()
        );
        let withheld = fault_summary_of(|| {
            standard(FuzzInput {
                block_filter: BlockFilterChoice::DropRecipient {
                    view: View::new(1),
                    target_idx: 1,
                },
                ..connected
            })
        });
        assert!(withheld.withheld_rejections > 0, "{withheld:?}");
        assert_eq!(
            fault_log::Summary {
                withheld_rejections: 0,
                ..withheld
            },
            fault_log::Summary::default()
        );
    }

    /// With no Byzantine participant a run may withhold a block from any
    /// participant, the first included.
    #[test]
    fn a_run_without_a_byzantine_participant_withholds_from_the_first_participant() {
        standard(FuzzInput {
            configuration: N4F0C4,
            block_filter: BlockFilterChoice::DropRecipient {
                view: View::new(1),
                target_idx: 0,
            },
            ..test_input(SEED, 5, TermLength::ONE)
        });
    }

    /// Short inputs of the standard decoder run a Standard run to its end: the
    /// empty input, one byte, and the extensions of an adaptive partition with
    /// no tape bytes.
    #[test]
    fn short_inputs_run_to_the_end() {
        use commonware_consensus_fuzz_core::framing::{FramedInput, catalog::Standard};

        let mut adaptive = FramedInput::<Standard>::decode(&[]);
        adaptive.extensions.2.partition = 2;
        let adaptive = adaptive.encode();
        for bytes in [&[][..], &[9], &adaptive[..]] {
            let input =
                <FuzzInput as arbitrary::Arbitrary>::arbitrary(&mut Unstructured::new(bytes))
                    .unwrap();
            if bytes.len() > 1 {
                assert_eq!(input.partition, Partition::Adaptive(Vec::new()));
            }
            standard(input);
        }
    }

    #[test_group("slow")]
    #[test]
    fn a_panic_prints_the_fault_summary_once() {
        let input = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, 1, TermLength::ONE)
        };
        FAULT_SUMMARIES.take();
        let message = panic_without_progress_after_gst(|| {
            with_fault_summary(|| standard(input));
        });
        assert!(message.starts_with("simplex: no progress after GST"));
        let printed = FAULT_SUMMARIES.take();
        assert_eq!(printed.len(), 1, "{printed:?}");
        assert!(
            printed[0].starts_with("fault summary: cuts=1 scheduled=0 heals=1 relay_rejections="),
            "{}",
            printed[0]
        );
        assert!(printed[0].contains("  Heal {"), "{}", printed[0]);
        assert_eq!(fault_log::take(), None);
    }

    #[test]
    fn a_failed_omission_check_prints_the_fault_summary_once() {
        if std::env::var_os(FUZZ_LOG_ENV).is_some() {
            return;
        }
        let mut input = test_input(SEED, 4, TermLength::ONE);
        force_notarize_omission(&mut input);
        FAULT_SUMMARIES.take();
        OMISSION_INCOMPLETE.set(true);
        let result = panic::catch_unwind(|| {
            fuzz_audit_notarize_omission::<simplex::SimplexCertificateMock>(input)
        });
        OMISSION_INCOMPLETE.set(false);
        let payload = result.expect_err("the forced omission check must fail");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .unwrap_or_default()
            });
        assert!(
            message.starts_with("omission model did not omit"),
            "{message}"
        );
        let printed = FAULT_SUMMARIES.take();
        assert_eq!(printed.len(), 1, "{printed:?}");
        assert!(
            printed[0].starts_with("fault summary: cuts=0 scheduled=0 heals=0 "),
            "{}",
            printed[0]
        );
        assert_eq!(fault_log::take(), None);
    }

    #[test]
    fn a_run_that_ends_prints_no_fault_summary_without_the_log_switch() {
        if std::env::var_os(FUZZ_LOG_ENV).is_some() {
            return;
        }
        let input = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, 5, TermLength::ONE)
        };
        FAULT_SUMMARIES.take();
        with_fault_summary(|| standard(input));
        assert!(FAULT_SUMMARIES.take().is_empty());
        assert_eq!(fault_log::take(), None, "the run is disarmed at its end");
    }

    #[test]
    fn cut_with_a_quorum_must_pass_its_views_at_gst() {
        // {0} | {1,2,3}: the three honest nodes keep a quorum and finalize before GST.
        let input = FuzzInput {
            partition: Partition::Static(SetPartition::n4(4)),
            ..test_input(SEED, 5, TermLength::ONE)
        };
        HEALS.take();
        let _ = run_standard_once::<simplex::SimplexCertificateMock>(
            input, false, false, false, None, None,
        );
        let heals = HEALS.take();
        assert_eq!(heals.len(), 1);
        assert!(heals[0] > 5, "target {}", heals[0]);
    }

    #[test]
    fn reach_gst_stops_the_scheduler() {
        type P = simplex::SimplexCertificateMock;
        deterministic::Runner::default().start(|context| async move {
            let ticks = Arc::new(AtomicUsize::new(0));
            let scheduler = context.child("scheduler").spawn({
                let ticks = ticks.clone();
                move |context| async move {
                    loop {
                        context.sleep(Duration::from_millis(100)).await;
                        ticks.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
            let healed = AtomicBool::new(false);
            let mut reporters: Vec<(PublicKeyOf<P>, crate::ghost::Recorder<P>)> = Vec::new();
            let at = context.current() + Duration::from_secs(1);
            let heal = reach_gst(&context, at, Some(scheduler), Some(&healed), &mut reporters)
                .await
                .heal(&context);
            assert_eq!(heal.target, 1);
            assert!(healed.load(Ordering::Relaxed));
            let stopped = ticks.load(Ordering::Relaxed);
            context.sleep(Duration::from_secs(1)).await;
            assert_eq!(ticks.load(Ordering::Relaxed), stopped);
        });
    }

    /// A connected run whose clog spans the whole clog window: the clog is
    /// fitted into the fault phase, so it holds from the fault onset to GST,
    /// and the run heals once at GST and must then make progress.
    #[test]
    fn a_clog_is_fitted_into_the_fault_phase_of_a_connected_run() {
        let input = test_input(SEED, 5, TermLength::ONE);
        let fault_phase = gst_after(input.runtime_tape());
        let whole = clog::Clog {
            node: 2,
            dir: clog::Dir::Both,
            start: Duration::ZERO,
            length: clog::CLOG_WINDOW,
        };
        HEALS.take();
        clog::Clogged {
            inner: input,
            plan: clog::ClogPlan::new(vec![whole]),
        }
        .run(|input| {
            assert!(fault_schedule(&input, false).is_some());
            let _ = run_standard_once::<simplex::SimplexCertificateMock>(
                input, false, false, false, None, None,
            );
        });
        assert_eq!(HEALS.take().len(), 1);
        // Times count from the fault onset; the release comes at the clog's
        // fitted end or at the heal, whichever runs first, both at GST. The
        // clogger applies a change one or more runtime cycles (1 ms each)
        // after its time, so each bound allows 100 ms of virtual time for
        // those cycles; it is not a wall-clock tolerance.
        let log = clog::log();
        assert_eq!(log.len(), 2, "{log:?}");
        let (held, node, send, receive) = log[0];
        assert_eq!((node, send, receive), (2, true, true));
        assert!(held < Duration::from_millis(100), "held at {held:?}");
        let (released, node, send, receive) = log[1];
        assert_eq!((node, send, receive), (2, false, false));
        assert!(
            released >= fault_phase && released < fault_phase + Duration::from_millis(100),
            "fault phase of {fault_phase:?}, released at {released:?}"
        );
        assert!(clog::held_messages() > 0);
    }

    /// A degraded input with a withheld block: the run checks only safety.
    fn degraded_safety_only_input() -> FuzzInput {
        FuzzInput {
            degraded_network: true,
            block_filter: BlockFilterChoice::DropRecipient {
                view: View::new(1),
                target_idx: 1,
            },
            ..test_input(SEED, 5, TermLength::ONE)
        }
    }

    /// A connected degraded run that checks progress has the GST of a cut run:
    /// it heals once, at its GST, and ends at its post-GST progress check, well
    /// before the sleep a run without the check takes after GST.
    #[test]
    fn connected_degraded_run_that_checks_progress_heals_at_its_gst() {
        let input = FuzzInput {
            degraded_network: true,
            ..test_input(SEED, 5, TermLength::ONE)
        };
        let (earliest, latest) = gst_range(&input);
        HEALS.take();
        let run =
            run_audited_standard_once_with::<simplex::SimplexCertificateMock>(input, None, None);
        assert_eq!(HEALS.take().len(), 1);
        assert!(
            run.end > earliest && run.end < latest + MAX_SLEEP_DURATION,
            "GST in {earliest:?}..={latest:?}, the run ends at {:?}",
            run.end
        );
    }

    /// A connected degraded run that checks only safety also heals at its GST,
    /// with every degraded edge back on its healthy link, and then runs only
    /// the short post-heal safety tail.
    #[test]
    fn connected_degraded_run_that_checks_only_safety_heals_at_its_gst() {
        let input = degraded_safety_only_input();
        assert!(!should_bound_standard_liveness(&input));
        let (earliest, latest) = gst_range(&input);
        HEALS.take();
        let mut end = Duration::ZERO;
        let summary = fault_summary_of(|| {
            end = run_audited_standard_once_with::<simplex::SimplexCertificateMock>(
                input, None, None,
            )
            .end;
        });
        assert_eq!(HEALS.take().len(), 1);
        let healed_at = heal_time(&summary);
        assert!(healed_at >= earliest && healed_at <= latest, "{summary:?}");
        assert!(
            end <= healed_at + POST_HEAL_SAFETY_TAIL + Duration::from_secs(1),
            "healed at {healed_at:?}, ended at {end:?}"
        );
    }

    /// Degraded links need no particular configuration: a connected run of
    /// four correct validators with `degraded_network` set has degraded links,
    /// a GST and the heal, as a run with a Byzantine participant has. A
    /// connected run without degraded links has no GST and the absolute
    /// `required_containers` check.
    #[test]
    fn degraded_links_heal_at_gst_in_every_configuration() {
        let flag = FuzzInput {
            degraded_network: true,
            ..audit_input()
        };
        assert_eq!(flag.configuration, N4F0C4);
        assert!(should_bound_standard_liveness(&flag));
        assert!(flag.degraded_links_active());
        assert!(fault_schedule(&flag, false).is_some());
        HEALS.take();
        let (valid, _) = run_audited_standard_once::<simplex::SimplexCertificateMock>(flag);
        assert!(valid);
        assert_eq!(HEALS.take().len(), 1);

        let input = test_input(SEED, 5, TermLength::ONE);
        assert!(should_bound_standard_liveness(&input));
        assert_eq!(fault_schedule(&input, false), None);
        HEALS.take();
        let _ = run_standard_once::<simplex::SimplexCertificateMock>(
            input, false, false, false, None, None,
        );
        assert!(HEALS.take().is_empty());
    }

    /// Runs of each kind of network fault, and none: a connected run without
    /// degraded links (plain, audited and with slow links), a degraded run that
    /// checks only safety (plain and with slow links), and a cut run with slow
    /// links. Each one passes and ends in the same auditor state when it runs
    /// again.
    #[test]
    fn runs_without_a_degraded_gst_are_reproducible() {
        type P = simplex::SimplexCertificateMock;
        let standard = |input: FuzzInput| {
            run_standard_once::<P>(input, false, true, false, None, None)
                .expect("a valid run is audited")
                .auditor_state
        };
        let slowed = |input: FuzzInput| {
            slow::Slowed {
                inner: input,
                plan: every_class(),
            }
            .run(standard)
        };
        let connected = test_input(SEED, 5, TermLength::ONE);
        let cut = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..connected.clone()
        };
        let states = || {
            [
                ("connected", standard(connected.clone())),
                (
                    "connected audited",
                    run_audited_standard_once_with::<P>(connected.clone(), None, None).auditor,
                ),
                ("connected slowed", slowed(connected.clone())),
                (
                    "degraded safety-only",
                    standard(degraded_safety_only_input()),
                ),
                (
                    "degraded safety-only slowed",
                    slowed(degraded_safety_only_input()),
                ),
                ("cut slowed", slowed(cut.clone())),
            ]
        };
        assert_eq!(states(), states());
    }

    /// Extracts the timestamp of the first [`fault_log::Event::Heal`] recorded
    /// in `summary`.
    fn heal_time(summary: &fault_log::Summary) -> Duration {
        summary
            .events
            .iter()
            .find_map(|event| match event {
                fault_log::Event::Heal { at, .. } => Some(*at),
                _ => None,
            })
            .expect("summary contains a Heal event")
    }

    /// Static and Adaptive cuts combined with `DropRecipient` still heal at
    /// GST (or earlier when an adaptive schedule finishes) and end within
    /// `POST_HEAL_SAFETY_TAIL` instead of sleeping `gst + MAX_SLEEP_DURATION`.
    #[test]
    fn drop_recipient_with_cut_heals_and_ends_within_post_heal_tail() {
        let drop_view1 = BlockFilterChoice::DropRecipient {
            view: View::new(1),
            target_idx: 1,
        };
        let static_cut = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            block_filter: drop_view1,
            ..test_input(SEED, 5, TermLength::ONE)
        };
        let adaptive_cut = FuzzInput {
            block_filter: drop_view1,
            ..adaptive_input(3)
        };
        for (label, input) in [("static", static_cut), ("adaptive", adaptive_cut)] {
            let (_, latest) = gst_range(&input);
            HEALS.take();
            let mut end = Duration::ZERO;
            let summary = fault_summary_of(|| {
                let run = run_audited_standard_once_with::<simplex::SimplexCertificateMock>(
                    input.clone(),
                    None,
                    None,
                );
                end = run.end;
            });
            assert_eq!(HEALS.take().len(), 1, "{label}");
            assert_eq!(summary.heals, 1, "{label}: {summary:?}");
            assert!(summary.withheld_rejections > 0, "{label}: {summary:?}");
            let healed_at = heal_time(&summary);
            assert!(
                end <= healed_at + POST_HEAL_SAFETY_TAIL + Duration::from_secs(1),
                "{label}: healed at {healed_at:?}, ended at {end:?}"
            );
            assert!(
                end < latest + MAX_SLEEP_DURATION,
                "{label}: latest GST at {latest:?}, ended at {end:?}"
            );

            // Standard runner follows the same heal and bounded post-heal tail.
            HEALS.take();
            let std_summary = fault_summary_of(|| standard(input));
            assert_eq!(HEALS.take().len(), 1, "{label} standard");
            assert_eq!(std_summary.heals, 1, "{label} standard: {std_summary:?}");
            assert!(
                std_summary.withheld_rejections > 0,
                "{label} standard: {std_summary:?}"
            );
        }
    }

    /// A connected `DropRecipient` run ends well below `MAX_SLEEP_DURATION`
    /// while still dropping the withheld block and driving honest validators
    /// past the withheld view.
    #[test]
    fn connected_drop_recipient_ends_below_max_sleep_while_exercising_withheld_cert() {
        let input = FuzzInput {
            block_filter: BlockFilterChoice::DropRecipient {
                view: View::new(1),
                target_idx: 1,
            },
            ..test_input(SEED, 1, TermLength::ONE)
        };
        assert_eq!(fault_schedule(&input, false), None);

        HEALS.take();
        let mut end = Duration::ZERO;
        let summary = fault_summary_of(|| {
            let run = run_audited_standard_once_with::<simplex::SimplexCertificateMock>(
                input.clone(),
                None,
                None,
            );
            end = run.end;
        });
        assert!(HEALS.take().is_empty());
        assert!(summary.withheld_rejections > 0, "{summary:?}");
        assert!(
            end < MAX_SLEEP_DURATION && end <= DROP_RECIPIENT_WAIT_CAP + Duration::from_secs(1),
            "ended at {end:?}"
        );

        // Verify the Standard runner also withholds the block and finalizes past
        // the withheld view (non-withheld honest nodes reach `withheld_view + 2`).
        let mut audit = None;
        let std_summary = fault_summary_of(|| {
            audit = run_standard_once::<simplex::SimplexCertificateMock>(
                input, false, true, false, None, None,
            );
        });
        assert!(std_summary.withheld_rejections > 0, "{std_summary:?}");
        let audit = audit.expect("valid run produces audit");
        let max_finalized = audit
            .reporter_states
            .values()
            .filter_map(|state| state.finalizations.keys().max().copied())
            .max()
            .unwrap_or(0);
        assert!(
            max_finalized >= 3,
            "expected finalizations past withheld view 1, got max={max_finalized}"
        );
    }

    /// An adaptive cut that stalls before completing its schedule still waits
    /// until its GST, heals at GST, and enforces post-GST progress.
    #[test_group("slow")]
    #[test]
    fn adaptive_cut_stalled_before_gst_heals_at_gst_and_checks_post_gst_progress() {
        let input = adaptive_input(3);
        let (gst, latest) = gst_range(&input);
        HEALS.take();
        let mut end = Duration::ZERO;
        let summary = fault_summary_of(|| {
            let run = run_audited_standard_once_with::<simplex::SimplexCertificateMock>(
                input.clone(),
                None,
                None,
            );
            end = run.end;
        });
        assert_eq!(HEALS.take().len(), 1);
        assert_eq!(summary.heals, 1, "{summary:?}");
        let healed_at = heal_time(&summary);
        assert!(
            healed_at >= gst,
            "stalled adaptive cut must wait a whole fault phase of {gst:?}, healed at {healed_at:?}"
        );
        assert!(
            end > gst && end < latest + MAX_SLEEP_DURATION,
            "GST in {gst:?}..={latest:?}, ended at {end:?}"
        );

        // When post-GST progress is blocked, the progress gate still fails with
        // the named post-GST stall message.
        let message = panic_without_progress_after_gst(|| standard(input));
        assert!(
            message.starts_with("simplex: no progress after GST"),
            "{message}"
        );
    }

    /// A plan with every class: `(sender + receiver) % 4` on each pair. On the
    /// last node's edges it gives classes 0, 1 and 3.
    fn every_class() -> slow::SlowPlan {
        slow::SlowPlan::new(std::array::from_fn(|sender| {
            std::array::from_fn(|receiver| {
                if sender == receiver {
                    0
                } else {
                    ((sender + receiver) % slow::CLASSES) as u8
                }
            })
        }))
    }

    /// A connected degraded run with slow links that checks progress: until GST
    /// each pair runs its class over its own link, the degraded link with its
    /// success rate on the last node's six edges; at the drawn GST it heals once
    /// and every pair gets the loss-free default link, the degraded ones
    /// included, and the run then passes its post-GST progress check.
    #[test]
    fn slow_classes_compose_with_degraded_links_and_end_at_gst() {
        let input = FuzzInput {
            degraded_network: true,
            ..test_input(SEED, 5, TermLength::ONE)
        };
        let plan = every_class();
        HEALS.take();
        let log = slow::Slowed {
            inner: input,
            plan: plan.clone(),
        }
        .run(|input| {
            let _ = run_standard_once::<simplex::SimplexCertificateMock>(
                input, false, false, false, None, None,
            );
            slow::log()
        });
        assert_eq!(HEALS.take().len(), 1);
        let degraded = commonware_consensus_fuzz_core::degraded_link();
        let last = slow::NODES - 1;
        slow::check_log_healed(
            &log,
            &plan,
            &slow::SIMPLEX_CLASSES,
            |sender, receiver| {
                if sender == last || receiver == last {
                    degraded.clone()
                } else {
                    default_link()
                }
            },
            |_, _| default_link(),
        );
        let lossy: std::collections::BTreeSet<_> = log
            .iter()
            .filter(|call| call.success_rate == degraded.success_rate)
            .map(|call| (call.sender, call.receiver, call.after_gst))
            .collect();
        // The last node's six edges are lossy before GST, none after it.
        assert_eq!(lossy.len(), 6, "{log:?}");
        assert!(lossy.iter().all(|(sender, receiver, after_gst)| {
            (*sender == last || *receiver == last) && !after_gst
        }));
        assert!(
            log.iter()
                .filter(|call| call.after_gst)
                .all(|call| { call.success_rate == default_link().success_rate })
        );
    }

    /// A connected degraded run with slow links that checks only safety: at its
    /// GST every pair gets the healthy default link, the last node's six lossy
    /// edges included, as in a run that checks progress.
    #[test]
    fn slow_degraded_run_that_checks_only_safety_heals_its_lossy_links() {
        let plan = every_class();
        HEALS.take();
        let log = slow::Slowed {
            inner: degraded_safety_only_input(),
            plan: plan.clone(),
        }
        .run(|input| {
            let _ = run_standard_once::<simplex::SimplexCertificateMock>(
                input, false, false, false, None, None,
            );
            slow::log()
        });
        assert_eq!(HEALS.take().len(), 1);
        let degraded = commonware_consensus_fuzz_core::degraded_link();
        let last = slow::NODES - 1;
        slow::check_log_healed(
            &log,
            &plan,
            &slow::SIMPLEX_CLASSES,
            |sender, receiver| {
                if sender == last || receiver == last {
                    degraded.clone()
                } else {
                    default_link()
                }
            },
            |_, _| default_link(),
        );
        assert!(
            log.iter()
                .any(|call| !call.after_gst && call.success_rate == degraded.success_rate),
            "{log:?}"
        );
    }

    /// A cut run with slow links keeps the classes on the links that stay and
    /// restores the default link on every pair at its GST.
    #[test]
    fn slow_classes_survive_a_static_cut_and_end_at_its_gst() {
        let input = FuzzInput {
            partition: Partition::Static(SetPartition::n4(5)),
            ..test_input(SEED, 5, TermLength::ONE)
        };
        let plan = every_class();
        HEALS.take();
        let log = slow::Slowed {
            inner: input,
            plan: plan.clone(),
        }
        .run(|input| {
            let _ = run_standard_once::<simplex::SimplexCertificateMock>(
                input, false, false, false, None, None,
            );
            slow::log()
        });
        assert_eq!(HEALS.take().len(), 1);
        // The lead-in links every pair with the default link; from the fault
        // onset, {0,1} | {2,3}, only the four pairs within a side are slowed.
        let healthy = |call: &&slow::LinkCall| {
            (call.latency, call.jitter) == (default_link().latency, default_link().jitter)
        };
        let slowed: Vec<(usize, usize)> = log
            .iter()
            .filter(|call| !call.after_gst && !healthy(call))
            .map(|call| (call.sender, call.receiver))
            .collect();
        assert_eq!(slowed, [(0, 1), (1, 0), (2, 3), (3, 2)]);
        for call in log.iter().filter(|call| !call.after_gst && !healthy(call)) {
            let class = usize::from(plan.class(call.sender, call.receiver));
            let slowed = slow::SIMPLEX_CLASSES[class].apply(&default_link());
            assert_eq!((call.latency, call.jitter), (slowed.latency, slowed.jitter));
        }
        let restored = log.iter().filter(|call| call.after_gst);
        assert_eq!(restored.clone().count(), 12);
        for call in restored {
            assert_eq!(
                (call.latency, call.jitter),
                (default_link().latency, default_link().jitter)
            );
        }
    }

    mod late_timers;
    mod slow_spells;

    /// A quiet input is not checked as quiet in a run with slow links.
    #[test]
    fn slow_links_turn_the_quiet_check_off() {
        let quiet = quiet_slow_pair_input();
        assert!(checked_as_quiet(&quiet, false, quiet.term_length));
        slow::Slowed {
            inner: (),
            plan: every_class(),
        }
        .run(|()| {
            slow::attach(&slow::SIMPLEX_CLASSES);
            assert!(!checked_as_quiet(&quiet, false, quiet.term_length));
        });
        assert!(checked_as_quiet(&quiet, false, quiet.term_length));
    }

    /// A quiet input keeps the quiet check under heterogeneous timers and loses
    /// it, but not its progress check, once its honest engines run different
    /// lookaheads, under which early proposals can lose their views.
    #[test]
    fn a_mixed_lookahead_turns_the_quiet_check_off() {
        use commonware_consensus_fuzz_core::hetero::{HeteroMode, LOOKAHEAD, Pattern, TIMERS};
        let quiet = quiet_slow_pair_input();
        let term_length = quiet.term_length;
        let with = |axes| FuzzInput {
            hetero: HeteroPlan::new(HeteroMode::LivenessSafe, axes, Pattern::SplitHalf, 0),
            ..quiet.clone()
        };
        assert!(checked_as_quiet(&quiet, false, term_length));
        let timers = with(TIMERS);
        assert!(timers.honest_lookaheads_agree(term_length));
        assert!(checked_as_quiet(&timers, false, term_length));
        let mixed = with(LOOKAHEAD | TIMERS);
        assert!(!mixed.honest_lookaheads_agree(term_length));
        assert!(!checked_as_quiet(&mixed, false, term_length));
        assert!(should_bound_standard_liveness(&mixed));
    }

    /// A live smoke of the quiet check under heterogeneous settings: a
    /// fault-free N4F0C4 run whose engines differ in their timers keeps the
    /// quiet check and passes it; one whose honest engines also differ in
    /// their lookahead passes without it, its progress check kept.
    #[test]
    fn quiet_runs_with_heterogeneous_settings_pass() {
        use commonware_consensus_fuzz_core::hetero::{HeteroMode, LOOKAHEAD, Pattern, TIMERS};
        let term_length = TermLength::new(NZU32!(3));
        let quiet = FuzzInput {
            term_length,
            optimistic_views: ViewDelta::new(1),
            ..audit_input()
        };
        for (axes, checked) in [(TIMERS, true), (LOOKAHEAD | TIMERS, false)] {
            let input = FuzzInput {
                hetero: HeteroPlan::new(HeteroMode::LivenessSafe, axes, Pattern::SplitHalf, 0),
                ..quiet.clone()
            };
            let plan = input.hetero;
            assert_eq!(
                checked_as_quiet(&input, false, term_length),
                checked,
                "{plan}"
            );
            assert!(should_bound_standard_liveness(&input), "{plan}");
            standard(input);
        }
    }

    /// A live smoke of the audited rejection run's observer, the faulty slot's
    /// normal engine at the run's own settings, when every honest engine runs
    /// a smaller lookahead: the run passes every check, the observer's vote
    /// check at the observer's own lookahead included.
    #[test]
    fn a_rejection_observer_above_every_honest_lookahead_passes_the_audit() {
        use commonware_consensus_fuzz_core::hetero::{HeteroMode, LOOKAHEAD, Pattern};
        let term_length = TermLength::new(NZU32!(3));
        let view = <simplex::SimplexCertificateMock as simplex::Simplex>::audit_rejection_view(
            N4F1C3,
            term_length,
        )
        .expect("N4F1C3 samples a rejection view");
        let mut input = audit_input();
        input.configuration = N4F1C3;
        input.term_length = term_length;
        input.optimistic_views = ViewDelta::new(term_length.get() + 2);
        input.required_containers = view.get() + 1;
        input.certify = CertifyChoice::RejectView { view };
        input.hetero =
            HeteroPlan::new(HeteroMode::LivenessSafe, LOOKAHEAD, Pattern::AllDistinct, 0);
        assert!(input.max_honest_optimistic_views(term_length) < input.optimistic_views);
        let run =
            run_audited_standard_once_with::<simplex::SimplexCertificateMock>(input, None, None);
        assert!(run.valid, "audit run was not checked");
    }

    /// The runs of the two attributable audit targets end in the same auditor
    /// state when they run again: an audited Standard run with its Disrupter
    /// and an audited Twins campaign.
    #[test]
    fn attributable_audit_runs_are_reproducible() {
        type P = simplex::SimplexCertificateMockAttributable;
        let input = test_input(SEED, 3, TermLength::ONE);
        let audited = || {
            let run = run_audited_standard_once_with::<P>(input.clone(), None, None);
            assert!(run.valid, "audit run was not checked");
            run.auditor
        };
        let twins = || {
            twin_config::observe::start();
            let _ = run_twins::<P>(
                input.clone(),
                TwinsRole::Campaign,
                false,
                false,
                true,
                None,
                None,
            );
            twin_config::observe::take()
                .auditor
                .expect("a Twins run records its end state")
        };
        assert_eq!(audited(), audited());
        assert_eq!(twins(), twins());
    }

    /// An empty plan, and a plan with class 0 on every pair and no spell, run
    /// exactly as the plain run does.
    #[test]
    fn slow_plan_of_class_zero_reproduces_the_plain_run() {
        type P = simplex::SimplexCertificateMock;
        for input in [
            FuzzInput {
                degraded_network: true,
                ..test_input(SEED, 3, TermLength::ONE)
            },
            FuzzInput {
                partition: Partition::Static(SetPartition::n4(5)),
                ..test_input(SEED, 3, TermLength::ONE)
            },
            audit_input(),
        ] {
            let plain = run_standard_once::<P>(input.clone(), false, true, false, None, None)
                .expect("a valid run is audited")
                .auditor_state;
            for plan in [
                slow::SlowPlan::default(),
                slow::SlowPlan::new([[0; slow::NODES]; slow::NODES]),
            ] {
                let slowed = slow::Slowed {
                    inner: input.clone(),
                    plan,
                }
                .run(|input| {
                    let audit = run_standard_once::<P>(input, false, true, false, None, None);
                    assert!(!slow::slowed_run());
                    audit
                })
                .expect("a valid run is audited")
                .auditor_state;
                assert_eq!(slowed, plain, "{:?}", input.partition);
            }
        }
    }

    #[test]
    fn twins_runs_ignore_a_drawn_degraded_link() {
        // The decode draws degraded links for any connected input that is not
        // a quiet pair, whatever its configuration; Twins ignores them.
        for role in [TwinsRole::Campaign, TwinsRole::Mutator] {
            let ends = [false, true].map(|degraded_network| {
                twin_config::observe::start();
                let _ = run_twins::<simplex::SimplexCertificateMock>(
                    FuzzInput {
                        degraded_network,
                        ..test_input(SEED, 3, TermLength::ONE)
                    },
                    role,
                    false,
                    false,
                    false,
                    None,
                    None,
                );
                twin_config::observe::take()
                    .auditor
                    .expect("a Twins run records its end state")
            });
            assert_eq!(ends[0], ends[1]);
        }
    }

    #[test]
    fn audited_twins_checks_campaign_and_mutator() {
        for role in [TwinsRole::Campaign, TwinsRole::Mutator] {
            let _ = run_twins::<simplex::SimplexCertificateMock>(
                audit_input(),
                role,
                false,
                false,
                true,
                None,
                None,
            );
        }
    }

    #[test]
    fn audited_standard_observes_rejected_certification() {
        let mut input = audit_input();
        input.configuration = N4F1C3;
        input.required_containers = 4;
        // With epoch 333 and four round-robin participants, view 3 is led by
        // the compromised participant at index 0. Rejecting that proposal does
        // not violate any correct proposer's certifiable-by-construction duty.
        input.certify = CertifyChoice::RejectView { view: View::new(3) };
        let run =
            run_audited_standard_once_with::<simplex::SimplexCertificateMock>(input, None, None);
        assert!(run.valid, "audit run was not checked");
        assert!(run.rejected, "audit run did not trace voter rejection");
        assert!(run.traced_votes.0, "audit run did not trace own notarize");
        assert!(run.traced_votes.1, "audit run did not trace own finalize");
    }

    /// A live control of the invalid-report check of the audited rejection run's
    /// faulty slot: its normal engine's reporter holds an unverifiable
    /// accusation.
    #[test]
    fn an_unverifiable_accusation_fails_the_rejection_observer() {
        let mut input = audit_input();
        input.configuration = N4F1C3;
        input.required_containers = 4;
        input.certify = CertifyChoice::RejectView { view: View::new(3) };
        FORGED_OBSERVER_ACCUSATION.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            run_audited_standard_once::<simplex::SimplexCertificateMock>(input)
        }));
        FORGED_OBSERVER_ACCUSATION.set(false);
        let payload = result.expect_err("an unverifiable accusation must fail the run");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.starts_with("assertion `left == right` failed: invalid votes detected"),
            "{message}"
        );
    }

    /// Each scheme's elector kind: the threshold VRF's elector elects only
    /// from certificates, and every round robin is cyclic.
    #[test]
    fn elector_kinds_follow_the_elector_mode() {
        assert_eq!(
            elector_kind::<SimplexBls12381ThresholdVrf>(),
            ElectorKind::Dynamic
        );
        assert_eq!(
            elector_kind::<SimplexCertificateMock>(),
            ElectorKind::Cyclic
        );
        assert_eq!(
            elector_kind::<SimplexCertificateMockAttributable>(),
            ElectorKind::Cyclic
        );
        assert_eq!(
            elector_kind::<SimplexCertificateMockByzantineFirstLeader>(),
            ElectorKind::Cyclic
        );
        assert_eq!(
            elector_kind::<SimplexCertificateMockCustomRoundRobin>(),
            ElectorKind::Cyclic
        );
    }

    /// A run with a Byzantine participant checks progress under every
    /// handoff, term length and lookahead, under the cyclic and under the
    /// dynamic elector, and so does one whose plan gives an honest engine a
    /// `Vote` handoff, which only a scheduled non-cyclic elector makes
    /// safety-only; a withheld block or an invalid configuration makes it
    /// safety-only under both.
    #[test]
    fn standard_liveness_follows_the_shared_table() {
        let both = |input: &FuzzInput| {
            let cyclic = should_bound_standard_liveness_for::<SimplexCertificateMock>(input);
            let dynamic = should_bound_standard_liveness_for::<SimplexBls12381ThresholdVrf>(input);
            assert_eq!(should_bound_standard_liveness(input), cyclic);
            assert_eq!(cyclic, dynamic, "{input:?}");
            cyclic
        };
        for handoff in HANDOFF_DECISIONS {
            for views in 1..=MAX_TERM_LENGTH {
                let term = TermLength::new(NZU32!(views));
                for lookahead in 0..=u64::from(views) + 2 {
                    let input = FuzzInput {
                        handoff,
                        optimistic_views: ViewDelta::new(lookahead),
                        ..test_input(SEED, 3, term)
                    };
                    assert!(both(&input), "{handoff:?} {term:?} {lookahead}");
                }
            }
        }
        let base = test_input(SEED, 3, TermLength::ONE);
        let per_node_vote = FuzzInput {
            hetero: HeteroPlan::new(
                commonware_consensus_fuzz_core::hetero::HeteroMode::LivenessSafe,
                commonware_consensus_fuzz_core::hetero::HANDOFF,
                commonware_consensus_fuzz_core::hetero::Pattern::AllDistinct,
                0,
            ),
            ..base.clone()
        };
        assert!((1..N4F1C3.n as usize).any(|node| {
            per_node_vote.node_config(node, TermLength::ONE).handoff == Handoff::Vote(())
        }));
        assert!(both(&per_node_vote));
        let scheduled = |input: &FuzzInput| {
            standard_liveness(input, ElectorKind::ScheduledNonCyclic, TermLength::ONE)
        };
        assert!(scheduled(&base));
        assert!(!scheduled(&per_node_vote));
        let withheld = FuzzInput {
            block_filter: BlockFilterChoice::DropRecipient {
                view: View::new(2),
                target_idx: 1,
            },
            ..base.clone()
        };
        assert!(!both(&withheld));
        let invalid = FuzzInput {
            configuration: commonware_consensus_fuzz_core::N4F3C1,
            ..base
        };
        assert!(!both(&invalid));
    }

    #[test]
    fn certify_variants_preserve_liveness_with_full_honesty() {
        // With four honest validators, disabling one certifier leaves exactly
        // the finalize quorum. Both incomplete-result paths must retain
        // liveness.
        for certify in [
            CertifyChoice::SingleCancel { target_idx: 0 },
            CertifyChoice::SinglePending { target_idx: 0 },
        ] {
            let mut input = audit_input();
            input.certify = certify;
            let audit = run_standard_once::<simplex::SimplexCertificateMock>(
                input, false, true, false, None, None,
            );
            assert!(audit.is_some(), "run with {certify:?} produced no audit");
        }
    }

    /// Under rejected certification the faulty slot runs a correct engine and
    /// leads view 3. With rotating leaders and `Handoff::Vote` it casts its
    /// view-3 notarize from view 2 on its own view-2 notarize. The network is
    /// partitioned in view 2, so view 2 never certifies or nullifies and no
    /// audited peer records the slot's one-shot view-2 notarize: only the
    /// slot's own reporter, which the audit leaves out, holds the vote that
    /// exempts its handoff vote.
    #[cfg(feature = "mocks")]
    #[test]
    fn rejected_view_handoff_vote_is_exempt() {
        let input = FuzzInput {
            tape: Vec::new(),
            raw_bytes: vec![0x5c],
            required_containers: 8,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            slow_certifiers: false,
            handoff: Handoff::Vote(()),
            degraded_network: false,
            degraded_victim: N4F1C3.n as usize - 1,
            configuration: N4F1C3,
            partition: Partition::Adaptive(Vec::new()),
            strategy: StrategyChoice::SmallScope {
                fault_rounds: 2,
                fault_rounds_bound: 5,
            },
            mailbox_size: NZUsize!(4),
            forwarding: ForwardPolicy::SilentLeader,
            certify: CertifyChoice::Always,
            block_filter: BlockFilterChoice::None,
            reporting: ReporterWiring::EmptySlot,
            sizes_enable: true,
            knobs: commonware_consensus_fuzz_core::knobs::KnobPlan::default(),
            congestion: commonware_consensus_fuzz_core::congestion::CongestionPlan::default(),
            hetero: commonware_consensus_fuzz_core::hetero::HeteroPlan::default(),
            channel_cut: commonware_consensus_fuzz_core::channel_cut::ChannelCutPlan::default(),
            storage_io: commonware_consensus_fuzz_core::storage_io::StorageIoPlan::default(),
            fault_profile: commonware_consensus_fuzz_core::fault_profile::FaultProfilePlan::default(
            ),
        };
        fuzz_audit::<simplex::SimplexCertificateMock>(input);
    }

    /// The rejection view lies inside the Byzantine leader's stable term at
    /// every term length, and an audited run that rejects it there passes
    /// under every handoff, without and with the widest lookahead (a no-panic
    /// smoke).
    #[test]
    fn a_rejection_inside_a_stable_term_passes_the_audit() {
        for length in [2, crate::MAX_TERM_LENGTH] {
            let term_length = TermLength::new(NZU32!(length));
            let view = <simplex::SimplexCertificateMock as simplex::Simplex>::audit_rejection_view(
                N4F1C3,
                term_length,
            )
            .expect("N4F1C3 samples a rejection view");
            for optimistic_views in [0, u64::from(length) + 2] {
                for handoff in HANDOFF_DECISIONS {
                    let mut input = audit_input();
                    input.configuration = N4F1C3;
                    input.term_length = term_length;
                    input.optimistic_views = ViewDelta::new(optimistic_views);
                    input.handoff = handoff;
                    input.required_containers = view.get() + 1;
                    input.certify = CertifyChoice::RejectView { view };
                    let _ = run_audited_standard_once::<simplex::SimplexCertificateMock>(input);
                }
            }
        }
    }

    #[test]
    fn rejected_byzantine_leader_view_preserves_liveness() {
        let mut input = audit_input();
        input.configuration = N4F1C3;
        input.required_containers = 4;
        input.certify = CertifyChoice::RejectView { view: View::new(3) };
        let (valid, rejected) = run_audited_standard_once::<simplex::SimplexCertificateMock>(input);
        assert!(valid, "rejecting one Byzantine-led view prevented recovery");
        assert!(rejected, "the Byzantine-led view was not rejected");
    }

    #[test]
    fn twins_happens_before_traces_honest_validators_only() {
        // N4F1C3 twins compromise one identity (two engines, one key): the
        // three honest validators are captured, twin halves contribute no
        // attributed events, and receives from the twin merge nothing.
        let summary = run_twins::<simplex::SimplexCertificateMock>(
            audit_input(),
            TwinsRole::Campaign,
            false,
            true,
            false,
            None,
            None,
        )
        .expect("happens-before summary");
        assert_eq!(summary.node_count(), 3, "only honest validators tracked");
        let toks = summary.tokens();
        assert!(!toks.is_empty());
        assert!(
            toks.iter().any(|t| t.contains("proc_")),
            "expected tracing certificate-processing tokens for honest validators"
        );
    }

    #[test]
    fn resolver_sniff_decodes_backfill_responses() {
        use commonware_codec::Encode;
        use commonware_consensus::{
            simplex::types::{Notarization, Notarize, Proposal},
            types::Round,
        };

        let executor = deterministic::Runner::seeded(7);
        executor.start(|mut context| async move {
            let (_, schemes) = <simplex::SimplexCertificateMock as simplex::Simplex>::setup(
                &mut context,
                NAMESPACE,
                4,
            );
            let proposal = Proposal::new(
                Round::new(Epoch::new(EPOCH), View::new(3)),
                View::new(2),
                Sha256Digest::from([7u8; 32]),
            );
            let votes: Vec<_> = schemes[..3]
                .iter()
                .map(|s| Notarize::sign(s, proposal.clone()).unwrap())
                .collect();
            let cert = Certificate::Notarization(
                Notarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential)
                    .unwrap(),
            );
            let response = ResolverMessage::<U64> {
                id: 9,
                payload: ResolverPayload::Response(cert.encode()),
            };
            assert_eq!(
                sniff_event::<simplex::SimplexCertificateMock>(
                    SniffChannel::Resolver,
                    &IoBuf::from(response.encode()),
                    &(),
                ),
                Some((3, happens_before::EventKind::ReceiveNotarization)),
            );

            // Requests deliver no certificate; nothing is recorded.
            let request = ResolverMessage::<U64> {
                id: 9,
                payload: ResolverPayload::Request(U64::from(3u64)),
            };
            assert_eq!(
                sniff_event::<simplex::SimplexCertificateMock>(
                    SniffChannel::Resolver,
                    &IoBuf::from(request.encode()),
                    &(),
                ),
                None,
            );
        });
    }

    #[test]
    fn happens_before_capture_is_node_attributed_and_deterministic() {
        let input = audit_input();

        let a = run_standard_once::<simplex::SimplexCertificateMock>(
            input.clone(),
            false,
            true,
            true,
            None,
            None,
        )
        .expect("valid connected run should produce audit data");
        let b = run_standard_once::<simplex::SimplexCertificateMock>(
            input, false, true, true, None, None,
        )
        .expect("valid connected run should produce audit data");

        let summary = a.happens_before.as_ref().expect("hb capture requested");
        // Dispatch propagation attributed events to each honest validator, and each
        // recorded real causal history over a live run.
        assert!(
            summary.node_count() >= 2,
            "expected multiple attributed nodes, got {}",
            summary.node_count()
        );
        assert!(
            !summary.tokens().is_empty(),
            "expected non-empty happens-before token set"
        );
        // p2p-boundary sniffing captured wire arrivals of votes (which tracing
        // cannot observe): notarize votes are exchanged on the way to finalization.
        assert!(
            summary.tokens().iter().any(|t| t.contains("recv_notarize")),
            "expected p2p-sniffed vote-arrival tokens"
        );
        // Certificate arrival (p2p) and certificate processing (tracing) are
        // captured as distinct events.
        let toks = summary.tokens();
        assert!(
            toks.iter().any(|t| t.contains("recv_notarization")),
            "expected p2p-sniffed certificate-arrival tokens"
        );
        assert!(
            toks.iter().any(|t| t.contains("proc_")),
            "expected tracing certificate-processing tokens"
        );
        // Same seed and inputs must yield an identical summary.
        assert_eq!(a.happens_before, b.happens_before);
    }

    #[test]
    fn happens_before_tee_preserves_warn_trace_collection() {
        let input = audit_input();
        let collect = |happens_before: bool| {
            let store = TraceStorage::default();
            let dispatch = warn_trace_dispatch(store.clone());
            let warn_dispatch = happens_before.then(|| dispatch.clone());
            let audit = dispatcher::with_default(&dispatch, || {
                run_standard_once::<simplex::SimplexCertificateMock>(
                    input.clone(),
                    false,
                    true,
                    happens_before,
                    warn_dispatch,
                    None,
                )
            })
            .expect("valid connected run should produce audit data");
            let events: Vec<_> = store.get_all().iter().map(|e| format!("{e:?}")).collect();
            (audit, events)
        };

        let (_, plain) = collect(false);
        let (audit, teed) = collect(true);
        // Both signals coexist: the per-node subscribers captured happens-before
        // events while the shadowed collector still received the identical
        // trace-event stream (spans included) through the tee.
        let summary = audit.happens_before.as_ref().expect("hb capture requested");
        assert!(
            summary.tokens().iter().any(|t| t.contains("proc_")),
            "expected per-node tracing events while teeing"
        );
        assert!(!plain.is_empty(), "expected collected trace events");
        assert_eq!(plain, teed);
    }

    /// The clean all-honest input of the tracing oracle's controls: four
    /// views, so the faulty engine is asked for several verifications and
    /// certifications.
    fn oracle_control_input() -> FuzzInput {
        FuzzInput {
            required_containers: 4,
            ..audit_input()
        }
    }

    /// The panic message of `run`, which must panic.
    fn oracle_failure(run: impl FnOnce()) -> String {
        let payload = panic::catch_unwind(panic::AssertUnwindSafe(run))
            .expect_err("a run with a planted fault must panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    }

    /// The start of the tracing oracle's message for the voter actor's
    /// `WARN` site with `message`.
    fn voter_violation(message: &str) -> String {
        format!(
            "TRACING-ORACLE violated: forbidden tracing event [WARN] \
             commonware_consensus::simplex::actors::voter::actor: {message}"
        )
    }

    /// A live control of the tracing oracle: in a clean all-honest Standard
    /// run, one honest engine's application answers every certification with
    /// false at once. It runs with and without state coverage and
    /// happens-before, so each way the oracle collects is shown to receive
    /// the validator tasks' events, the per-node subscribers' tee included.
    #[test]
    fn a_rejected_certification_fails_the_tracing_oracle() {
        use trace_oracle::plant::{Fault, fail};
        for state_coverage in [false, true] {
            for happens_before in [false, true] {
                let _planted = fail(1, Fault::Certify);
                let message = oracle_failure(|| {
                    run::<simplex::SimplexCertificateMock>(
                        oracle_control_input(),
                        state_coverage,
                        happens_before,
                        true,
                        None,
                    )
                });
                assert!(
                    message.starts_with(&voter_violation("proposal failed certification")),
                    "state_coverage={state_coverage} happens_before={happens_before}: {message}"
                );
            }
        }
    }

    /// A live control of the tracing oracle: in a clean all-honest Standard
    /// run, one honest engine's application answers every verification with
    /// false at once.
    #[test]
    fn a_failed_verification_fails_the_tracing_oracle() {
        use trace_oracle::plant::{Fault, fail};
        let _planted = fail(1, Fault::Verify);
        let message = oracle_failure(|| {
            run::<simplex::SimplexCertificateMock>(oracle_control_input(), false, false, true, None)
        });
        assert!(
            message.starts_with(&voter_violation("proposal failed verification")),
            "{message}"
        );
    }

    /// The Disrupter plan of the planted control below, with quorum joins:
    /// every view faulty, no strategy messages, both proposals to everyone.
    fn equivocating_plan(join: bool) -> disrupter::Plan {
        disrupter::Plan {
            always_active: true,
            noise: false,
            lead: true,
            receivers: disrupter::Receivers::Both,
            join,
        }
    }

    /// A planted control of the Disrupter's leading: in the views it leads it
    /// sends every honest node two valid conflicting proposals, and one honest
    /// node that accepts a second proposal in a view signs both, which the
    /// Standard family reports. An engine that still holds the node's first
    /// notarize in full reports the pair as fault evidence. One that compacted
    /// the phase keeps only signer facts, so it blocks the node without
    /// evidence, and the honest-block check reports that block.
    #[test]
    fn an_honest_node_that_accepts_a_second_proposal_fails_a_standard_run() {
        use trace_oracle::plant::{Fault, fail};
        const PLANTED: usize = 1;
        let _plan = disrupter::force(equivocating_plan(false));
        let _planted = fail(PLANTED, Fault::AcceptSecond);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            let _ = run_standard_once::<simplex::SimplexCertificateMockAttributable>(
                test_input(SEED, PROPERTY_TEST_CONTAINERS, TermLength::ONE),
                false,
                false,
                false,
                None,
                None,
            );
        }));
        let payload = result.expect_err("a correct signer's second notarize must fail the run");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        let evidence =
            message.starts_with("Invariant violation: fault evidence against correct signers");
        let blocked = message.starts_with(invariants::HONEST_BLOCK)
            && message.ends_with(&format!(" blocked honest participant {PLANTED}"));
        assert!(evidence || blocked, "{message}");
    }

    /// The same Disrupter, joining quorums too, against honest engines only.
    #[test]
    fn an_equivocating_disrupter_smoke() {
        let _plan = disrupter::force(equivocating_plan(true));
        let _ = run_standard_once::<simplex::SimplexCertificateMockAttributable>(
            test_input(SEED, PROPERTY_TEST_CONTAINERS, TermLength::ONE),
            false,
            false,
            false,
            None,
            None,
        );
    }

    /// The same Disrupter over terms of five views, where a nullification
    /// moves honest nodes to the next term.
    #[test]
    fn an_equivocating_disrupter_over_stable_terms_smoke() {
        let _plan = disrupter::force(equivocating_plan(true));
        let _ = run_standard_once::<simplex::SimplexCertificateMockAttributable>(
            test_input(SEED, PROPERTY_TEST_CONTAINERS, TermLength::new(NZU32!(5))),
            false,
            false,
            false,
            None,
            None,
        );
    }

    /// A Standard run that does not ask for the oracle, as Faulty-Net runs
    /// do, is not checked: the same planted fault passes.
    #[test]
    fn runs_without_the_oracle_are_not_checked() {
        use trace_oracle::plant::{Fault, fail};
        let _planted = fail(1, Fault::Certify);
        run::<simplex::SimplexCertificateMock>(oracle_control_input(), false, false, false, None);
    }

    pub(crate) fn test_input(seed: u64, containers: u64, term_length: TermLength) -> FuzzInput {
        FuzzInput {
            tape: Vec::new(),
            raw_bytes: seed.to_be_bytes().to_vec(),
            partition: Partition::Connected,
            configuration: N4F1C3,
            required_containers: containers,
            term_length,
            optimistic_views: ViewDelta::new(term_length.get()),
            slow_certifiers: true,
            handoff: Handoff::Wait,
            degraded_network: false,
            degraded_victim: N4F1C3.n as usize - 1,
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

    #[test_group("slow")]
    #[test_traced]
    fn test_certificate_mock_connected() {
        fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(test_input(
            SEED,
            TEST_CONTAINERS,
            TermLength::ONE,
        ));
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_certificate_mock_twin_connected() {
        fuzz::<SimplexCertificateMock, TwinsMutator, CodeCoverage>(test_input(
            SEED,
            TEST_CONTAINERS,
            TermLength::ONE,
        ));
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_certificate_mock_stable_leader_connected() {
        // Multi-view terms exercise the stable-leader path, unlike the
        // TermLength::ONE tests above.
        fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(test_input(
            SEED,
            TEST_CONTAINERS,
            TermLength::new(NZU32!(5)),
        ));
    }

    /// A Standard run holds every check under the smallest sizes
    /// (`sizes::Sizes::SMALLEST`): a journal section per view, journal
    /// buffers of one and two pages and a one-page cache (no-panic smoke).
    #[test]
    fn a_standard_run_under_the_smallest_sizes_smoke() {
        let _sizes = sizes::force(sizes::Sizes::SMALLEST);
        fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(test_input(
            SEED,
            PROPERTY_TEST_CONTAINERS,
            TermLength::ONE,
        ));
    }

    /// A pipelined handoff vote at a term start whose parent never certifies
    /// before the run ends: the incoming leader's own notarize at the term
    /// start is legal entry evidence, not a premature vote.
    #[test_traced]
    fn test_certificate_mock_twins_mutator_pipelined_handoff_vote() {
        fuzz::<SimplexCertificateMock, TwinsMutator, CodeCoverage>(FuzzInput {
            handoff: Handoff::Vote(()),
            ..test_input(
                0x6472_82CB_8572_3852,
                PROPERTY_TEST_CONTAINERS,
                TermLength::ONE,
            )
        });
    }

    /// Stable-leader terms with optimistic views and an early handoff decision
    /// on both Twins drivers, the composition the fixed upstream tests run only
    /// in parts. The counter proves the decision was taken at a term start
    /// whose parent was uncertified, so a pass cannot be vacuous.
    fn stable_leader_optimistic_handoff(handoff: Handoff<()>) -> FuzzInput {
        FuzzInput {
            term_length: TermLength::new(NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            handoff,
            ..test_input(
                0x6472_82CB_8572_3852,
                PROPERTY_TEST_CONTAINERS,
                TermLength::ONE,
            )
        }
    }

    fn assert_handoff_taken(handoff: Handoff<()>, run: impl FnOnce(FuzzInput)) {
        let label = match handoff {
            Handoff::Vote(()) => block_relay::HANDOFF_VOTE,
            Handoff::Stage(()) => block_relay::HANDOFF_STAGE,
            Handoff::Wait => unreachable!("an early handoff decision"),
        };
        commonware_consensus_fuzz_core::reach::reset();
        run(stable_leader_optimistic_handoff(handoff));
        assert!(
            commonware_consensus_fuzz_core::reach::count(label) > 0,
            "{label} never happened: {:?}",
            commonware_consensus_fuzz_core::reach::snapshot()
        );
    }

    #[test_traced]
    fn test_certificate_mock_twins_mutator_stable_leader_optimistic_vote() {
        assert_handoff_taken(
            Handoff::Vote(()),
            fuzz::<SimplexCertificateMock, TwinsMutator, CodeCoverage>,
        );
    }

    #[test_traced]
    fn test_certificate_mock_twins_mutator_stable_leader_optimistic_stage() {
        assert_handoff_taken(
            Handoff::Stage(()),
            fuzz::<SimplexCertificateMock, TwinsMutator, CodeCoverage>,
        );
    }

    #[test_traced]
    fn test_certificate_mock_twins_campaign_stable_leader_optimistic_vote() {
        assert_handoff_taken(
            Handoff::Vote(()),
            fuzz::<SimplexCertificateMock, TwinsCampaign, CodeCoverage>,
        );
    }

    #[test_traced]
    fn test_certificate_mock_twins_campaign_stable_leader_optimistic_stage() {
        assert_handoff_taken(
            Handoff::Stage(()),
            fuzz::<SimplexCertificateMock, TwinsCampaign, CodeCoverage>,
        );
    }

    /// Seeds of earlier property-test failures, replayed on every run.
    const REGRESSION_SEEDS: [u64; 3] = [0, 724_576_353_607_149_242, 5_290_823_716_117_804_262];

    /// A connected run at a term-length boundary under one honest handoff decision, with a seed
    /// drawn from `u`.
    fn property_test_input(u: &mut Unstructured<'_>) -> arbitrary::Result<FuzzInput> {
        let term_length = *u.choose(&TERM_LENGTH_BOUNDARIES)?;
        let handoff = *u.choose(&HANDOFF_DECISIONS)?;
        let seed = u64::from_be_bytes(u.bytes(size_of::<u64>())?.try_into().unwrap());
        Ok(FuzzInput {
            handoff,
            ..test_input(seed, PROPERTY_TEST_CONTAINERS, term_length)
        })
    }

    /// Runs `run` on 100 connected inputs.
    fn minifuzz_connected(run: fn(FuzzInput)) {
        minifuzz::Builder::default()
            .with_search_limit(100)
            .test(|u| {
                run(property_test_input(u)?);
                Ok(())
            });
    }

    /// Replays each regression seed at every term-length boundary and honest handoff decision,
    /// in both modes the connected property tests run.
    #[test_group("slow")]
    #[test]
    fn test_connected_regression_seeds() {
        for seed in REGRESSION_SEEDS {
            for term_length in TERM_LENGTH_BOUNDARIES {
                for handoff in HANDOFF_DECISIONS {
                    let input = || FuzzInput {
                        handoff,
                        ..test_input(seed, PROPERTY_TEST_CONTAINERS, term_length)
                    };
                    fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(input());
                    fuzz::<SimplexCertificateMock, TwinsMutator, CodeCoverage>(input());
                }
            }
        }
    }

    #[test_group("slow")]
    #[test]
    fn minifuzz_certificate_mock_connected() {
        minifuzz_connected(fuzz::<SimplexCertificateMock, Standard, CodeCoverage>);
    }

    #[test_group("slow")]
    #[test]
    fn minifuzz_certificate_mock_twins_mutator_connected() {
        minifuzz_connected(fuzz::<SimplexCertificateMock, TwinsMutator, CodeCoverage>);
    }

    /// One smoke run per fuzz target with a Byzantine actor: under a fixed
    /// input the actor the target exists for must act, so a regression that
    /// mutes it (a twin secondary the split routes to nobody, an actor never
    /// spawned) fails here even while another actor keeps sending. Honest
    /// configurations must count nothing. Targets without a Byzantine actor
    /// (chaos, notarize omission) appear only among the silent runs.
    mod adversary_smoke {
        use super::*;
        use crate::{
            byzzfuzz::injector,
            mallory::{adversary::AdversaryRole, schedule},
        };
        use commonware_consensus_fuzz_core::{byzantine, disrupter};

        const SMOKE_CONTAINERS: u64 = 2;

        fn assert_acted(actor: &'static str, run: impl FnOnce()) {
            byzantine::reset();
            run();
            assert!(
                byzantine::count(actor) > 0,
                "{actor} took no action: {:?}",
                byzantine::snapshot()
            );
        }

        fn assert_silent(run: impl FnOnce()) {
            byzantine::reset();
            run();
            assert_eq!(
                byzantine::total(),
                0,
                "an honest run counted Byzantine actions: {:?}",
                byzantine::snapshot()
            );
        }

        fn smoke_input(seed: u64) -> FuzzInput {
            test_input(seed, SMOKE_CONTAINERS, TermLength::ONE)
        }

        /// The Mallory schedule: the role byte, `NoFault` at every step, then
        /// runtime entropy, which is also the runtime tape.
        fn mallory_input(role: AdversaryRole) -> FuzzInput {
            let mut input = smoke_input(SEED);
            let entropy = input.runtime_tape().to_vec();
            let mut raw_bytes = vec![schedule::encode_role(role)];
            raw_bytes.extend([0u8; schedule::SCHEDULE_STEPS]);
            raw_bytes.extend(entropy.iter());
            input.raw_bytes = raw_bytes;
            input.tape = entropy;
            input
        }

        macro_rules! smoke {
            ($name:ident, $actor:expr, $p:ty, $mode:ty, $coverage:ty) => {
                #[test]
                fn $name() {
                    assert_acted($actor, || fuzz::<$p, $mode, $coverage>(smoke_input(SEED)));
                }
            };
        }

        smoke!(
            simplex_cert_mock,
            disrupter::ACTOR,
            SimplexCertificateMock,
            Standard,
            CodeCoverage
        );
        smoke!(
            simplex_cert_mock_state_cov,
            disrupter::ACTOR,
            SimplexCertificateMock,
            Standard,
            StateCoverage
        );
        smoke!(
            simplex_cert_mock_hb,
            disrupter::ACTOR,
            SimplexCertificateMock,
            Standard,
            HappensBeforeCoverage
        );
        smoke!(
            simplex_cert_mock_hb_state_cov,
            disrupter::ACTOR,
            SimplexCertificateMock,
            Standard,
            HappensBeforeStateCoverage
        );
        smoke!(
            simplex_cert_mock_byzantine_first_leader,
            disrupter::ACTOR,
            SimplexCertificateMockByzantineFirstLeader,
            Standard,
            CodeCoverage
        );
        smoke!(
            simplex_cert_mock_faulty_net,
            disrupter::ACTOR,
            SimplexCertificateMock,
            FaultyNet,
            CodeCoverage
        );
        smoke!(
            simplex_cert_mock_twins_mutator,
            byzantine::TWIN_SECONDARY,
            SimplexCertificateMock,
            TwinsMutator,
            CodeCoverage
        );
        smoke!(
            simplex_cert_mock_twins_mutator_hb,
            byzantine::TWIN_SECONDARY,
            SimplexCertificateMock,
            TwinsMutator,
            HappensBeforeCoverage
        );
        smoke!(
            simplex_cert_mock_twins_mutator_state_cov,
            byzantine::TWIN_SECONDARY,
            SimplexCertificateMock,
            TwinsMutator,
            StateCoverage
        );
        smoke!(
            simplex_cert_mock_shuffled_twins_mutator,
            byzantine::TWIN_SECONDARY,
            SimplexCertificateMockCustomRoundRobin,
            TwinsMutator,
            CodeCoverage
        );
        smoke!(
            simplex_cert_mock_twins_campaign,
            byzantine::TWIN_SECONDARY,
            SimplexCertificateMock,
            TwinsCampaign,
            CodeCoverage
        );
        smoke!(
            simplex_cert_mock_twins_campaign_hb,
            byzantine::TWIN_SECONDARY,
            SimplexCertificateMock,
            TwinsCampaign,
            HappensBeforeCoverage
        );
        smoke!(
            simplex_cert_mock_twins_campaign_state_cov,
            byzantine::TWIN_SECONDARY,
            SimplexCertificateMock,
            TwinsCampaign,
            StateCoverage
        );
        smoke!(
            simplex_cert_mock_chaos_twins,
            byzantine::TWIN_SECONDARY,
            SimplexCertificateMock,
            ChaosTwins,
            CodeCoverage
        );

        #[test]
        fn simplex_cert_mock_audit() {
            let mut input = smoke_input(SEED);
            // A leading byte that is not a multiple of four keeps the audit
            // target from replacing the Disrupter with a correct engine.
            input.raw_bytes[0] = 1;
            assert_acted(disrupter::ACTOR, || {
                fuzz_audit::<SimplexCertificateMock>(input)
            });
        }

        #[test]
        fn simplex_cert_mock_attributable_audit() {
            let mut input = smoke_input(SEED);
            // As in `simplex_cert_mock_audit`, a leading byte that is not a
            // multiple of four keeps the Disrupter.
            input.raw_bytes[0] = 1;
            fuzz_audit::<SimplexCertificateMockAttributable>(input);
        }

        #[test]
        fn simplex_cert_mock_attributable_twins_campaign_audit() {
            fuzz_twins_audit::<SimplexCertificateMockAttributable, TwinsCampaign>(smoke_input(
                SEED,
            ));
        }

        #[test]
        fn simplex_cert_mock_twins_mutator_audit() {
            assert_acted(byzantine::TWIN_SECONDARY, || {
                fuzz_twins_audit::<SimplexCertificateMock, TwinsMutator>(smoke_input(SEED))
            });
        }

        #[test]
        fn simplex_cert_mock_twins_campaign_audit() {
            assert_acted(byzantine::TWIN_SECONDARY, || {
                fuzz_twins_audit::<SimplexCertificateMock, TwinsCampaign>(smoke_input(SEED))
            });
        }

        /// The ByzzFuzz adversary is its sampled process-fault schedule, so a
        /// mutated vote is injected only on inputs whose schedule reaches one.
        #[test]
        fn simplex_cert_mock_byzzfuzz() {
            assert_acted(injector::ACTOR, || {
                for seed in 0..8u64 {
                    fuzz::<SimplexCertificateMock, Byzzfuzz, CodeCoverage>(smoke_input(seed));
                }
            });
        }

        /// Every Byzantine profile acts under the same all-`NoFault` schedule.
        #[test]
        fn simplex_cert_mock_mallory() {
            for role in [
                AdversaryRole::Disrupter,
                AdversaryRole::Conflicter,
                AdversaryRole::Nuller,
                AdversaryRole::Equivocator,
                AdversaryRole::Impersonator,
                AdversaryRole::Outdated,
                AdversaryRole::NullifyOnly,
            ] {
                assert_acted(role.actor(), || {
                    fuzz::<SimplexCertificateMock, MalloryContainer, CodeCoverage>(mallory_input(
                        role,
                    ))
                });
            }
        }

        #[test]
        fn honest_runs_count_nothing() {
            let mut honest = smoke_input(SEED);
            honest.configuration = N4F0C4;
            assert_silent(|| {
                fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(honest.clone())
            });
            assert_silent(|| {
                fuzz::<SimplexCertificateMock, FaultyNet, CodeCoverage>(honest.clone())
            });
            assert_silent(|| fuzz_audit_notarize_omission::<SimplexCertificateMock>(honest));
            assert_silent(|| {
                fuzz::<SimplexCertificateMock, Chaos, CodeCoverage>(smoke_input(SEED))
            });
            assert_silent(|| {
                fuzz::<SimplexCertificateMock, MalloryContainer, CodeCoverage>(mallory_input(
                    AdversaryRole::Honest,
                ))
            });
        }
    }

    /// Negative controls of the checks the ByzzFuzz and TwinsCampaign runners
    /// make: each plants one fault in the call of the check it names.
    mod runner_oracles {
        use super::*;
        use crate::invariants::{ENGINE_RETURNED, Plant, plant};

        fn input() -> FuzzInput {
            test_input(SEED, 3, TermLength::ONE)
        }

        fn byzzfuzz_with(fault: Plant) -> String {
            let _plant = plant(fault, 0);
            catch_panic(|| fuzz::<SimplexCertificateMock, Byzzfuzz, CodeCoverage>(input()))
        }

        #[test]
        fn byzzfuzz_checks_that_engines_run() {
            let message = byzzfuzz_with(Plant::EngineReturned);
            assert!(message.contains(ENGINE_RETURNED), "{message}");
        }

        #[test]
        fn byzzfuzz_checks_certificates() {
            let message = byzzfuzz_with(Plant::InvalidCertificate);
            assert!(
                message.contains("counted 1 invalid certificates"),
                "{message}"
            );
        }

        #[test]
        fn byzzfuzz_checks_histories() {
            let message = byzzfuzz_with(Plant::HistoryVoteWithoutEntry);
            assert!(
                message.contains("local notarize without entry evidence for view 1000000"),
                "{message}"
            );
        }

        #[test]
        fn byzzfuzz_checks_state_bounds() {
            let message = byzzfuzz_with(Plant::PeerVoteBeyondAdmission);
            assert!(message.starts_with("C6-I1:"), "{message}");
        }

        #[test]
        fn twins_campaign_checks_state_bounds() {
            let _plant = plant(Plant::PeerVoteBeyondAdmission, 0);
            let message =
                catch_panic(
                    || fuzz::<SimplexCertificateMock, TwinsCampaign, CodeCoverage>(input()),
                );
            assert!(message.starts_with("C6-I1:"), "{message}");
        }

        /// A Standard run whose three Byzantine participants of four can form a
        /// quorum alone still checks that its honest engine runs.
        #[test]
        fn an_invalid_committee_standard_run_checks_that_engines_run() {
            let input = FuzzInput {
                configuration: commonware_consensus_fuzz_core::N4F3C1,
                ..input()
            };
            let _plant = plant(Plant::EngineReturned, 0);
            let message =
                catch_panic(|| fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(input));
            assert!(message.contains(ENGINE_RETURNED), "{message}");
        }
    }
}
