//! The finalized-floor audited Simplex profile: [`FloorFuzzInput`],
//! [`FloorMode`] and [`fuzz_floor_audit`].
//!
//! Every other Standard driver starts its engines from the epoch genesis. Here
//! honest engines start from a finalized floor (`Floor::Finalized`) in one of
//! two ways ([`FloorMode`]): a late joiner that starts from a finalization the
//! rest of the cluster produced, and may restart over its journal with the
//! lower genesis floor, or a whole cluster that starts cold from a floor built
//! before the run. The run is checked by the audited Standard oracles, made
//! floor-aware where a pre-built floor has no history in the run
//! ([`invariants::check_with_floor`]), and by the floor invariants
//! ([`invariants::check_floor_invariants`]).

use crate::{
    BlockCut, FaultSchedule, FuzzInput, Heal, Healing, NO_PROGRESS, NO_PROGRESS_AFTER_GST,
    SIMPLEX_GST_MAX, StandardNetwork, check_honest_blocks, check_state_bounds, connected_window,
    end_fault_phase, fault_schedule,
    invariants::{self, FloorAnchor},
    join_finalizers,
    mallory::lifecycle,
    n7::{pick, pick_delivery, pick_strategy},
    post_gst_window, race_finalizers, reporter_view, spawn_disrupter_with_relay, spawn_finalizers,
    standard_network, standard_phase, start_fault_phase, watched_stall_state, with_fault_summary,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    Monitor,
    simplex::{
        Floor,
        mocks::application,
        types::{Finalization, Finalize, Proposal},
    },
    types::{Epoch, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, Configuration, EPOCH, EngineSettings, FUZZ_LOG_ENV,
    HANDOFF_DECISIONS, MAX_RAW_BYTES, MAX_TERM_LENGTH, MIN_TERM_LENGTH, ManagedValidator, Mode,
    N4F0C4, N4F1C3, N7F1C6, N7F2C5, NAMESPACE, PublicKeyOf, ReporterWiring, block_relay,
    bounded_fuzz_runtime_config, build_filtered_validator_with_floor,
    channel_cut::{self, ChannelCutGate},
    genesis_floor,
    hetero::WindowScale,
    journaled_votes,
    knobs::{KNOB_OVERRIDE_ENV, KnobPlan},
    print_fuzz_input,
    progress::{
        self, FaultPhaseOutcome, HealMode, Phase, PipelineOutcome, PostGstPlan, ThreePhaseDriver,
        Watch,
    },
    reach,
    run_digest::RecordedRunner as _,
    sample_optimistic_views, simplex, start_disrupter_with_epoch_relay_and_tag, state_bounds,
    utils::{self, BaselineTopology, Partition, SetPartition},
    yielding_sync,
};
use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
use commonware_macros::select;
use commonware_p2p::simulated::Oracle;
use commonware_parallel::Sequential;
#[cfg(test)]
use commonware_runtime::Runner;
use commonware_runtime::{Clock, Handle, Supervisor as _, deterministic};
use commonware_utils::{FuzzRng, NZU32, TestRng, non_empty};
use std::{
    collections::HashSet,
    panic,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, SystemTime},
};

/// How the honest engines of a floor run start ([`FloorFuzzInput::mode`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorMode {
    /// Every node but the last starts from the genesis floor (the faulty ones
    /// as Byzantine participants) and finalizes up to the floor view; the last,
    /// honest node then joins from the lowest finalization at or above that
    /// view. With `restart_lower_floor` the joiner is later crashed and
    /// restarted over its journal with the genesis floor, which must not take
    /// it below the finalized floor.
    LateJoiner {
        /// Whether the joiner restarts with the genesis floor.
        restart_lower_floor: bool,
    },
    /// Every honest engine starts from one finalization built before the run
    /// ([`build_bootstrap_floor`]) and signed by a quorum of honest keys.
    ClusterBootstrap,
}

/// The most views a late joiner's floor view lies above genesis.
pub const LATE_JOINER_MAX_FLOOR: u64 = 6;

/// The most views a cluster bootstrap's floor view lies above genesis.
pub const BOOTSTRAP_MAX_FLOOR: u64 = 12;

/// The most containers above the floor every honest node must finalize.
pub const MAX_REQUIRED_ABOVE_FLOOR: u64 = 10;

/// How long a late joiner that restarts may take to finalize past its floor
/// before it is crashed anyway.
pub const RESTART_WAIT: Duration = Duration::from_secs(10);

/// How long before GST a restarting late joiner is crashed at the latest. A
/// restart takes a few milliseconds of simulated time and a fault phase lasts a
/// second or more, so the restart ends inside the fault phase.
pub const RESTART_MARGIN: Duration = Duration::from_millis(500);

/// The prefix of the harness failure of a late joiner whose restart ended after
/// the network heal.
pub const RESTART_AFTER_HEAL: &str = "floor harness: the late joiner restarted after the heal";

/// A finalized-floor audited Simplex input.
///
/// `base` carries the run shape the audited Standard driver reads (term
/// length, lookahead, handoff, partition, strategy, mailbox size, forwarding,
/// degraded links, reporter wiring, tapes) with the floor run's configuration
/// and `required_containers = floor_view + required_above_floor`; the floor
/// run always certifies and never withholds a block.
///
/// Decoding picks the mode first (25% a late joiner that keeps running, 25% one
/// that restarts with the genesis floor, 50% a cluster bootstrap), then the
/// configuration: 70% `N4F0C4` and 30% `N7F1C6` for a late joiner, whose
/// genesis nodes are then an honest quorum on their own; 60% `N4F1C3`, 20%
/// `N4F0C4` and 20% `N7F2C5` for a cluster bootstrap. Every selector falls back
/// to its first arm once the bytes run out. The engine knobs, the congestion,
/// the heterogeneous settings and the channel cut of `base` come from a tagged
/// stream of the tape (`draw_tagged_plans`), so every field above
/// decodes from the same bytes whatever they are. A late joiner draws its
/// engine knobs and heterogeneous settings in the liveness lane, since its
/// genesis nodes must finalize the floor view before it joins; its congestion
/// and channel cut, armed after the join, keep their drawn mode. A replay
/// override that pins a knob value that is not liveness-safe fails a late
/// joiner as it decodes.
#[derive(Debug, Clone)]
pub struct FloorFuzzInput {
    /// How the honest engines start.
    pub mode: FloorMode,
    /// The view the floor is taken at: 1 to [`LATE_JOINER_MAX_FLOOR`] for a
    /// late joiner (which takes the lowest finalization at or above it), 1 to
    /// [`BOOTSTRAP_MAX_FLOOR`] for a cluster bootstrap.
    pub floor_view: View,
    /// Picks the parent view of a cluster bootstrap's floor at a term start:
    /// `floor_view - 1 - delta % floor_view`. A floor inside a term always has
    /// parent `floor_view - 1`.
    pub bootstrap_parent_delta: u8,
    /// How many views above the floor every honest node must finalize, 1 to
    /// [`MAX_REQUIRED_ABOVE_FLOOR`].
    pub required_above_floor: u64,
    /// The rest of the run, as the audited Standard driver reads it.
    pub base: FuzzInput,
}

impl Arbitrary<'_> for FloorFuzzInput {
    fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        decode(u)
    }
}

fn decode(u: &mut Unstructured<'_>) -> arbitrary::Result<FloorFuzzInput> {
    // Runtime entropy peeked before any draw.
    let tape = u
        .peek_bytes(u.len().min(MAX_RAW_BYTES))
        .map(<[u8]>::to_vec)
        .unwrap_or_default();

    let mode = pick(
        u,
        [
            (
                25,
                FloorMode::LateJoiner {
                    restart_lower_floor: false,
                },
            ),
            (
                25,
                FloorMode::LateJoiner {
                    restart_lower_floor: true,
                },
            ),
            (50, FloorMode::ClusterBootstrap),
        ],
    )?;
    let max_floor = match mode {
        FloorMode::LateJoiner { .. } => LATE_JOINER_MAX_FLOOR,
        FloorMode::ClusterBootstrap => BOOTSTRAP_MAX_FLOOR,
    };
    let floor_view = View::new(u.int_in_range(1..=max_floor)?);
    let bootstrap_parent_delta = u8::arbitrary(u)?;
    let required_above_floor = u.int_in_range(1..=MAX_REQUIRED_ABOVE_FLOOR)?;
    let configuration: Configuration = match mode {
        FloorMode::LateJoiner { .. } => pick(u, [(70, N4F0C4), (30, N7F1C6)])?,
        FloorMode::ClusterBootstrap => pick(u, [(60, N4F1C3), (20, N4F0C4), (20, N7F2C5)])?,
    };
    let required_containers = floor_view.get() + required_above_floor;

    let term_length = TermLength::new(NZU32!(u.int_in_range(MIN_TERM_LENGTH..=MAX_TERM_LENGTH)?));
    let optimistic_views = ViewDelta::new(sample_optimistic_views(u, term_length)?);
    let handoff = *u.choose(&HANDOFF_DECISIONS)?;

    // The static partition's seed is drawn for every input, so the bytes after
    // it keep their position whichever arm is picked.
    let static_seed = u64::arbitrary(u)?;
    let static_partition = SetPartition::sample_nontrivial(
        configuration.n as usize,
        &mut FuzzRng::new(static_seed.to_le_bytes().to_vec()),
    );
    let partition = pick(
        u,
        [
            (30, Partition::Connected),
            (20, Partition::Static(static_partition)),
            (50, Partition::Adaptive(Vec::new())),
        ],
    )?;
    let degraded = pick(u, [(99, false), (1, true)])?;
    let degraded_network = degraded && partition == Partition::Connected;

    let (strategy, _) = pick_strategy(u, required_containers)?;
    let (mailbox_size, forwarding) = pick_delivery(u)?;
    let reporting = ReporterWiring::arbitrary(u)?;
    let remaining = u.len().min(MAX_RAW_BYTES);
    let raw_bytes = u.bytes(remaining)?.to_vec();

    let mut base = FuzzInput {
        required_containers,
        term_length,
        optimistic_views,
        slow_certifiers: false,
        handoff,
        degraded_network,
        degraded_victim: configuration.n as usize - 1,
        configuration,
        partition,
        strategy,
        mailbox_size,
        forwarding,
        certify: CertifyChoice::Always,
        block_filter: BlockFilterChoice::None,
        reporting,
        sizes_enable: true,
        knobs: commonware_consensus_fuzz_core::knobs::KnobPlan::default(),
        congestion: commonware_consensus_fuzz_core::congestion::CongestionPlan::default(),
        hetero: commonware_consensus_fuzz_core::hetero::HeteroPlan::default(),
        channel_cut: commonware_consensus_fuzz_core::channel_cut::ChannelCutPlan::default(),
        storage_io: commonware_consensus_fuzz_core::storage_io::StorageIoPlan::default(),
        fault_profile: commonware_consensus_fuzz_core::fault_profile::FaultProfilePlan::default(),
        tape,
        raw_bytes,
    };
    // A late joiner's genesis nodes must finalize the floor view before it
    // joins, so they run liveness-safe engine settings.
    let lane = match mode {
        FloorMode::LateJoiner { .. } => crate::PlansLane::Engines,
        FloorMode::ClusterBootstrap => crate::PlansLane::Drawn,
    };
    crate::draw_tagged_plans(&mut base, lane);
    check_override(mode, &base.knobs);
    Ok(FloorFuzzInput {
        mode,
        floor_view,
        bootstrap_parent_delta,
        required_above_floor,
        base,
    })
}

/// Fails a late joiner whose engine knobs are not liveness-safe
/// ([`KnobPlan::is_liveness_safe`]). Its decoder draws them in the liveness
/// lane, so only the replay override ([`KNOB_OVERRIDE_ENV`]) sets such a
/// value. Its genesis nodes could then fail to finalize the floor view before
/// the join, and the run would report their stall as a liveness failure of a
/// run that checks safety only.
///
/// # Panics
///
/// Panics, naming the variable and the plan, on a late joiner whose knobs are
/// not liveness-safe.
fn check_override(mode: FloorMode, knobs: &KnobPlan) {
    assert!(
        !matches!(mode, FloorMode::LateJoiner { .. }) || knobs.is_liveness_safe(),
        "{KNOB_OVERRIDE_ENV} pins a value that is not liveness-safe on a floor late joiner, \
         whose genesis nodes must finalize the floor view before it joins: {knobs}"
    );
}

/// The parent view of a cluster bootstrap's floor at `floor_view` (see
/// [`FloorFuzzInput::bootstrap_parent_delta`]): `floor_view - 1` inside a
/// term, where a proposal always extends the preceding view, and at a term
/// start `floor_view - 1 - delta % floor_view`, a parent whose skipped views
/// the cluster nullified before the floor.
pub fn bootstrap_parent(floor_view: View, term_length: TermLength, delta: u8) -> View {
    let view = floor_view.get();
    assert!(view >= 1, "a finalized floor lies above genesis");
    let term_start = (view - 1) / term_length.get() * term_length.get() + 1;
    if view != term_start {
        return View::new(view - 1);
    }
    View::new(view - 1 - u64::from(delta) % view)
}

/// A finalization of the mock block at round (`epoch`, `floor_view`) whose
/// parent view is `parent` and whose contents carry `nonce`, signed with the
/// schemes of `signers` (indices into `schemes`, a quorum of honest ones).
///
/// # Panics
///
/// Panics if `parent` is not below `floor_view`, or if the signers do not
/// assemble a certificate that verifies.
pub fn build_bootstrap_floor<P: simplex::Simplex>(
    schemes: &[P::Scheme],
    epoch: Epoch,
    floor_view: View,
    parent: View,
    nonce: u64,
    signers: impl IntoIterator<Item = usize>,
) -> Finalization<P::Scheme, Sha256Digest> {
    assert!(parent < floor_view, "the floor's parent precedes it");
    let round = Round::new(epoch, floor_view);
    let (payload, _) = block_relay::mock_block(round, application::genesis::<Sha256>(epoch), nonce);
    let proposal = Proposal::new(round, parent, payload);
    let votes: Vec<_> = signers
        .into_iter()
        .map(|signer| {
            Finalize::sign(&schemes[signer], proposal.clone()).expect("an honest scheme signs")
        })
        .collect();
    let finalization =
        Finalization::from_finalizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
            .expect("a quorum assembles the floor");
    assert!(
        finalization.verify(&mut TestRng::new(0), &schemes[0], &Sequential),
        "the floor verifies"
    );
    finalization
}

/// The recorder of an honest engine of a floor run.
type Recorder<P> = commonware_consensus_fuzz_core::simplex_audit::RecordingReporter<
    deterministic::Context,
    <P as simplex::Simplex>::Scheme,
    <P as simplex::Simplex>::Elector,
    Sha256Digest,
>;

/// Fuzz the audited Standard harness with honest engines that start from a
/// finalized floor (see [`FloorMode`]).
pub fn fuzz_floor_audit<P: simplex::Simplex>(input: FloorFuzzInput) {
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    print_floor_input::<P>(&input);
    let raw_bytes = input.base.raw_bytes.clone();
    let (knobs, congestion, hetero, channel_cut) = (
        input.base.knobs,
        input.base.congestion,
        input.base.hetero,
        input.base.channel_cut,
    );
    let run_result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        with_fault_summary(|| run::<P>(input))
    }));
    if let Err(payload) = run_result {
        eprintln!(
            "Panicked with raw_bytes: {raw_bytes:?} {knobs} {congestion} {hetero} {channel_cut}"
        );
        panic::resume_unwind(payload);
    }
}

/// Prints the floor fields and then the base input when the fuzz log is on.
fn print_floor_input<P: simplex::Simplex>(input: &FloorFuzzInput) {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!(
            "consensus fuzz floor: mode={:?} floor_view={} required_above_floor={} bootstrap_parent_delta={} n={} faults={}",
            input.mode,
            input.floor_view,
            input.required_above_floor,
            input.bootstrap_parent_delta,
            input.base.configuration.n,
            input.base.configuration.faults,
        );
    }
    print_fuzz_input::<P>(Mode::Standard, &input.base);
}

/// How a floor run ended.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the auditor state and the floor are for tests")
)]
pub(crate) struct FloorRun {
    /// The runtime's auditor state at the end.
    pub(crate) auditor: String,
    /// The view of the floor the floored engines started from.
    pub(crate) floor: u64,
}

/// The runtime of a floor run: its tape's randomness and a timeout past the end
/// of every window the run waits in, so the named failure of a wait always
/// comes first. A late joiner first waits for its genesis nodes (a
/// [`connected_window`] of the floor view) and, on a connected run, for a
/// restart ([`RESTART_WAIT`]); then any fault phase (a lead-in, up to
/// [`SIMPLEX_GST_MAX`] of faults, inside which a restart ends, and the drain
/// of a heal) and the progress window. Each window and the restart wait
/// stretch with the slowest engine of the run ([`FuzzInput::window_scale`]).
fn runtime_config(input: &FloorFuzzInput) -> deterministic::Config {
    let base = &input.base;
    let scale = base.window_scale();
    let scaled = |window| scale.scale_window(window);
    let required = base.required_containers + LATE_JOINER_MAX_FLOOR;
    let prefix = match input.mode {
        FloorMode::LateJoiner { .. } => {
            scaled(connected_window(input.floor_view.get())) + scaled(RESTART_WAIT)
        }
        FloorMode::ClusterBootstrap => Duration::ZERO,
    };
    let faults = crate::LEAD_IN_TIMEOUT + SIMPLEX_GST_MAX + progress::CLOG_DRAIN_BOUND;
    let window = scaled(connected_window(required).max(post_gst_window(required)));
    bounded_fuzz_runtime_config(base.runtime_tape(), base.required_containers, 0).with_timeout(
        Some(prefix + faults + window + progress::DEADLINE_MARGIN * 2),
    )
}

/// The mode of a floor run of `input`: [`HealMode::Progress`] while every
/// engine's settings keep the liveness check ([`FuzzInput::window_scale`]) and
/// no congestion or channel cut outlasts GST
/// ([`CongestionPlan::is_liveness_safe`], [`ChannelCutPlan::is_liveness_safe`]),
/// [`HealMode::SafetyOnly`] otherwise.
///
/// [`CongestionPlan::is_liveness_safe`]: commonware_consensus_fuzz_core::congestion::CongestionPlan::is_liveness_safe
/// [`ChannelCutPlan::is_liveness_safe`]: commonware_consensus_fuzz_core::channel_cut::ChannelCutPlan::is_liveness_safe
fn run_mode(input: &FuzzInput) -> HealMode {
    if input.window_scale().is_liveness_safe()
        && input.congestion.is_liveness_safe()
        && input.channel_cut.is_liveness_safe()
    {
        HealMode::Progress
    } else {
        HealMode::SafetyOnly
    }
}

/// One floor run, checked by the audited Standard oracles with the floor
/// extensions, after it records the engine and network plans of its input
/// ([`reach::record_engine_and_network_plans`]).
fn run<P: simplex::Simplex>(input: FloorFuzzInput) -> FloorRun {
    reach::record_engine_and_network_plans(&input.base);
    // Syncs of every engine suspend, so a restart can land while one is in flight.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _sizes = commonware_consensus_fuzz_core::sizes::arm(input.base.runtime_tape());
    // The engines take a stall timeout drawn per input for their stable terms,
    // above the certification timeout of every honest engine.
    let _stall = simplex::arm_stall_timeout(
        input.base.runtime_tape(),
        input.base.max_honest_certification_timeout(),
    );
    let executor = deterministic::Runner::new(runtime_config(&input));
    executor.start_recorded(move |mut context| async move {
        let FloorFuzzInput {
            mode,
            floor_view,
            bootstrap_parent_delta,
            required_above_floor,
            base: mut input,
        } = input;
        let started = context.current();
        let schedule = fault_schedule(&input, false);
        let StandardNetwork {
            mut oracle,
            participants,
            schemes,
            mut registrations,
            baseline,
            relay,
            cut,
            healed,
            channel_cut,
        } = standard_network::<P>(&mut context, &mut input, false).await;
        #[cfg(test)]
        tests::plant_isolated_joiner(&mut input);
        let config = input.configuration;
        let n = config.n as usize;
        let faults = config.faults as usize;
        let term_length = P::effective_term_length(input.term_length);
        // Every honest engine runs its own settings (`FuzzInput::node_config`);
        // the cluster-wide checks allow the largest lookahead any honest engine
        // runs with, and ask each engine's own handoff decision.
        let shape = input.clone();
        let optimistic_views = shape.max_honest_optimistic_views(term_length);
        let _per_node_handoff = crate::arm_per_node_handoff(&shape, &participants, term_length);
        let scale = shape.window_scale();
        let mode_of_run = run_mode(&shape);
        let (mailbox_size, handoff, reporting) =
            (input.mailbox_size, input.handoff, input.reporting);
        let elector = || P::elector(term_length, optimistic_views);

        // The Byzantine participants. A cluster bootstrap executes no view at
        // or below its floor, so its Disrupters sample their fault views among
        // the views above it.
        let byzantine: HashSet<usize> = (0..faults).collect();
        for (i, validator) in participants.iter().enumerate().take(faults) {
            let channels = registrations.remove(validator).expect("registered");
            let ctx = context
                .child("validator")
                .with_attribute("public_key", validator);
            match mode {
                FloorMode::ClusterBootstrap => {
                    let (vote, certificate, resolver) = channels;
                    start_disrupter_with_epoch_relay_and_tag::<P>(
                        ctx.child("disrupter"),
                        schemes[i].clone(),
                        &input.strategy,
                        required_above_floor,
                        Epoch::new(EPOCH),
                        vote,
                        certificate,
                        resolver,
                        Some(relay.clone()),
                        None,
                        floor_view.get(),
                    );
                }
                FloorMode::LateJoiner { .. } => spawn_disrupter_with_relay::<P>(
                    ctx,
                    schemes[i].clone(),
                    &input,
                    channels,
                    Some(relay.clone()),
                ),
            }
        }

        // Builds honest engine `i` from `floor` over its own partition.
        let build = |oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
                     i: usize,
                     existing: Option<Recorder<P>>,
                     scheme: P::Scheme,
                     channels: commonware_consensus_fuzz_core::NetworkChannels<PublicKeyOf<P>>,
                     floor: Floor<P::Scheme, Sha256Digest>| {
            let validator = participants[i].clone();
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            let node = shape.node_config(i, term_length);
            let (pending, recovered, resolver) =
                channel_cut::wrap(&channel_cut, &validator, channels);
            build_filtered_validator_with_floor::<P, P::Elector, Recorder<P>, _, _, _, _, _, _>(
                existing,
                ctx,
                oracle,
                &participants,
                scheme,
                validator.clone(),
                P::elector(term_length, node.optimistic_views),
                relay.clone(),
                node.knobs.leader_timeout(),
                node.knobs.certification_timeout(),
                mailbox_size,
                node.forwarding,
                validator.to_string(),
                pending,
                recovered,
                resolver,
                CertifyChoice::Always,
                node.handoff,
                reporting,
                floor,
                EngineSettings::from_knobs(&node.knobs),
            )
        };

        let mut managed: Vec<ManagedValidator<P, Recorder<P>>> = Vec::new();
        let mut reporters: Vec<(PublicKeyOf<P>, Recorder<P>)> = Vec::new();
        let (floor, anchor, joined_at) = match mode {
            FloorMode::ClusterBootstrap => {
                let parent = bootstrap_parent(floor_view, term_length, bootstrap_parent_delta);
                let finalization = build_bootstrap_floor::<P>(
                    &schemes,
                    Epoch::new(EPOCH),
                    floor_view,
                    parent,
                    u64::from(bootstrap_parent_delta),
                    (faults..n)
                        .take(commonware_consensus_fuzz_core::bounds::quorum(config.n) as usize),
                );
                for i in faults..n {
                    let channels = registrations.remove(&participants[i]).expect("registered");
                    let validator = build(
                        &oracle,
                        i,
                        None,
                        schemes[i].clone(),
                        channels,
                        Floor::Finalized(finalization.clone()),
                    );
                    reporters.push((participants[i].clone(), validator.reporter()));
                    managed.push(validator);
                }
                let anchor = FloorAnchor {
                    proposal: finalization.proposal.clone(),
                };
                (finalization, Some(anchor), started)
            }
            FloorMode::LateJoiner { .. } => {
                // The joiner is offline until its genesis peers finalize the
                // floor view: its channels are dropped, as a crashed node's.
                let joiner = n - 1;
                drop(registrations.remove(&participants[joiner]));
                for i in faults..joiner {
                    let channels = registrations.remove(&participants[i]).expect("registered");
                    let validator = build(
                        &oracle,
                        i,
                        None,
                        schemes[i].clone(),
                        channels,
                        genesis_floor::<P>(),
                    );
                    reporters.push((participants[i].clone(), validator.reporter()));
                    managed.push(validator);
                }
                // The genesis nodes are an honest quorum on a connected
                // network, so they must finalize the floor view.
                let (finalizers, watches) = spawn_finalizers(
                    &context,
                    &participants,
                    &mut reporters,
                    floor_view.get(),
                    None,
                    None,
                )
                .await;
                join_finalizers(
                    &context,
                    &standard_phase(started, None, floor_view.get(), scale),
                    finalizers,
                    &watches,
                    &participants,
                    &mut reporters,
                )
                .await;
                let finalization = reporters[0]
                    .1
                    .inner()
                    .finalizations
                    .lock()
                    .iter()
                    .filter(|(view, _)| **view >= floor_view)
                    .min_by_key(|(view, _)| **view)
                    .map(|(_, (finalization, _))| finalization.clone())
                    .expect("a node that finalized the floor view retains a finalization there");
                let channels = utils::register(&context, &mut oracle, &participants[joiner..])
                    .await
                    .remove(&participants[joiner])
                    .expect("registered");
                let validator = build(
                    &oracle,
                    joiner,
                    None,
                    schemes[joiner].clone(),
                    channels,
                    Floor::Finalized(finalization.clone()),
                );
                reporters.push((participants[joiner].clone(), validator.reporter()));
                managed.push(validator);
                (finalization, None, context.current())
            }
        };
        let floor_view = floor.proposal.round.view();
        let required = floor_view.get() + required_above_floor;
        input.required_containers = input.required_containers.max(required);

        // Every engine starts at or above the floor, so the lead-in counts its
        // finalized views from there. A cluster bootstrap always waits for the
        // floor, which its engines report at startup, so the onset's offset is
        // at least the floor and its adaptive cut falls above it; a late
        // joiner's genesis nodes finalized the floor before it joined.
        let schedule = schedule.map(|mut schedule| {
            if schedule.lead_in_blocks > 0 || mode == FloorMode::ClusterBootstrap {
                schedule.lead_in_blocks += floor_view.get();
            }
            schedule
        });

        // The restart runs alongside the end of the fault phase and ends a margin
        // before GST (`restart_deadline`). A restart is a crash and, like the
        // crash runs of the unified GST model, a restarting run keeps its fixed
        // GST: an adaptive cut that ends early does not heal it early, so the
        // heal comes at GST, after the restart.
        let restart = matches!(
            mode,
            FloorMode::LateJoiner {
                restart_lower_floor: true
            }
        );
        #[cfg(test)]
        let follows_heal = !tests::RESTART_IGNORES_HEAL.get();
        #[cfg(not(test))]
        let follows_heal = true;
        let mut restart_oracle = oracle.clone();
        let audited: Vec<Recorder<P>> = reporters.iter().map(|(_, r)| r.clone()).collect();
        let (restart_context, build) = (&context, &build);
        let restarting = async move |gst: Option<SystemTime>| {
            let joiner = managed.last_mut().expect("an honest engine runs");
            let restarted = if restart {
                let restarted = restart_joiner::<P, _>(
                    restart_context,
                    &mut restart_oracle,
                    joiner,
                    &audited,
                    floor_view,
                    gst.filter(|_| follows_heal),
                    scale,
                    |oracle, existing, scheme, channels| {
                        build(
                            oracle,
                            n - 1,
                            Some(existing),
                            scheme,
                            channels,
                            genesis_floor::<P>(),
                        )
                    },
                )
                .await;
                Some(restarted)
            } else {
                None
            };
            (restarted, managed)
        };
        let finish = async |FloorEnd {
                                reporters,
                                mut managed,
                                stops,
                            }: FloorEnd<P>| {
            // Oracles.
            let honest: Vec<Recorder<P>> = reporters.iter().map(|(_, r)| r.clone()).collect();
            let floored: Vec<Recorder<P>> = match mode {
                FloorMode::ClusterBootstrap => honest.clone(),
                FloorMode::LateJoiner { .. } => {
                    vec![honest.last().expect("the joiner runs").clone()]
                }
            };
            let summary = commonware_consensus_fuzz_core::simplex_audit::summaries(&honest);
            crate::check_managed_engines(managed.iter_mut());
            invariants::check_no_invalid_certificates(&honest);
            if byzantine.is_empty() {
                invariants::check_no_invalid_reports(&summary);
            }
            invariants::check_recorded_vote_invariants_with_floor(
                &byzantine,
                elector(),
                Epoch::new(EPOCH),
                term_length,
                optimistic_views,
                handoff,
                &honest,
                &[],
                anchor.as_ref(),
            );
            reach::record(reach::labels::oracle::SAFETY_MEASURED);
            invariants::check_with_floor::<P, _, _>(
                config,
                term_length,
                optimistic_views,
                &honest,
                &stops,
                anchor.as_ref(),
            );
            invariants::check_floor_invariants(
                &floor.proposal,
                &floored,
                &honest,
                matches!(mode, FloorMode::ClusterBootstrap),
            );
            let run = FloorRun {
                auditor: context.auditor().state(),
                floor: floor_view.get(),
            };
            check_honest_blocks(&oracle, &participants, &byzantine).await;
            // A restarted joiner is measured over its last incarnation, whose
            // gauges are the ones read.
            let measured: Vec<_> = reporters
                .iter()
                .map(|(validator, reporter)| {
                    (state_bounds::Node::public_key(validator), reporter.clone())
                })
                .collect();
            check_state_bounds::<P, _>(
                &context,
                config,
                term_length,
                crate::node_state_settings(&shape, term_length),
                &measured,
            );
            run
        };
        let driver = FloorDriver {
            mode: mode_of_run,
            scale,
            joined_at,
            schedule,
            restart,
            follows_heal,
            input: &mut input,
            oracle: &oracle,
            participants: &participants,
            baseline: &baseline,
            cut: cut.as_ref(),
            healed: &healed,
            channel_cut: &channel_cut,
            reporters,
            required,
            restarting: Some(restarting),
            finish,
            healing: None,
            heal: None,
            finalizers: Vec::new(),
            managed: Vec::new(),
            restarted: None,
        };
        progress::run_three_phase(&context, &oracle, &participants, driver).await
    })
}

/// What the end-of-run checks of a floor run take back from its
/// [`FloorDriver`].
struct FloorEnd<P: simplex::Simplex> {
    /// The honest reporters.
    reporters: Vec<(PublicKeyOf<P>, Recorder<P>)>,
    /// The honest engines.
    managed: Vec<ManagedValidator<P, Recorder<P>>>,
    /// The audit-log length of each honest recorder at the joiner's crash, a
    /// stop point of [`invariants::check_with_floor`].
    stops: Vec<Vec<usize>>,
}

/// A late joiner's restart, as [`restart_joiner`] ends it.
struct Restart {
    /// When the restart ended.
    at: SystemTime,
    /// The audit-log length of each honest recorder at the crash, a stop point
    /// of [`invariants::check_with_floor`].
    stop: Vec<usize>,
    /// The highest finalization in the joiner's journal read at the crash, at or
    /// above every finalization it reported before the crash. Replay reports no
    /// more than the journal holds, so only the restarted incarnation reports a
    /// finalization above it.
    journaled: View,
}

/// The [`ThreePhaseDriver`] of a floor run in `mode` ([`run_mode`]): its fault
/// phase ([`start_fault_phase`], [`end_fault_phase`]) runs alongside the late
/// joiner's restart (`restarting`), which must end by the heal
/// ([`RESTART_AFTER_HEAL`]). Under [`HealMode::Progress`] its honest reporters
/// must then finalize the target, the heal's ([`Healing::read`]) within
/// [`post_gst_window`] of the heal, or `required` within [`connected_window`]
/// of `joined_at`, each window stretched by `scale`; under
/// [`HealMode::SafetyOnly`] they wait for it at most the safety tail of the run
/// and never fail. After a restart the target is at least the view after
/// [`Restart::journaled`], so the restarted joiner runs before `finish`, and a
/// connected run counts its window from the restart. `finish` runs the
/// end-of-run checks in both modes.
struct FloorDriver<'a, P: simplex::Simplex, S, F> {
    /// The run's mode ([`run_mode`]).
    mode: HealMode,
    /// The window scale of the run's slowest engine.
    scale: WindowScale,
    joined_at: SystemTime,
    schedule: Option<FaultSchedule>,
    restart: bool,
    follows_heal: bool,
    input: &'a mut FuzzInput,
    oracle: &'a Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &'a [PublicKeyOf<P>],
    baseline: &'a BaselineTopology,
    cut: Option<&'a BlockCut>,
    healed: &'a AtomicBool,
    channel_cut: &'a Arc<ChannelCutGate<PublicKeyOf<P>>>,
    reporters: Vec<(PublicKeyOf<P>, Recorder<P>)>,
    required: u64,
    /// The late joiner's restart: it takes the fault phase's GST and gives
    /// back the restart and the honest engines.
    restarting: Option<S>,
    finish: F,
    /// What the heal leaves to do.
    healing: Option<Healing<PublicKeyOf<P>>>,
    /// The run at its heal.
    heal: Option<Heal>,
    /// The gate's finalizer tasks.
    finalizers: Vec<Handle<()>>,
    /// The honest engines, once the restart gave them back.
    managed: Vec<ManagedValidator<P, Recorder<P>>>,
    /// The restart, once it ended.
    restarted: Option<Restart>,
}

impl<P, S, F, T> ThreePhaseDriver for FloorDriver<'_, P, S, F>
where
    P: simplex::Simplex,
    S: AsyncFnOnce(Option<SystemTime>) -> (Option<Restart>, Vec<ManagedValidator<P, Recorder<P>>>),
    F: AsyncFnOnce(FloorEnd<P>) -> T,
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
        let mut phase = match &self.schedule {
            Some(schedule) => Some(
                start_fault_phase::<P, _>(
                    context,
                    schedule,
                    self.input,
                    self.oracle,
                    self.participants,
                    self.baseline,
                    self.cut,
                    self.channel_cut,
                    &mut self.reporters,
                )
                .await,
            ),
            None => None,
        };
        if self.restart
            && self.follows_heal
            && let Some(phase) = phase.as_mut()
        {
            phase.early_heal = false;
        }
        let gst = phase.as_ref().map(|phase| phase.gst);
        let restarting = self.restarting.take().expect("the fault phase runs once");
        let (oracle, participants, healed) = (self.oracle, self.participants, self.healed);
        let healing = async {
            match phase {
                Some(phase) => {
                    Some(end_fault_phase(context, phase, oracle, participants, healed).await)
                }
                None => None,
            }
        };
        // Boxed, so the layout of the run's future stays within the compiler's
        // query depth.
        let ((restarted, managed), healing) = futures::join!(Box::pin(restarting(gst)), healing);
        if let (Some(restarted), Some(healing)) = (&restarted, &healing) {
            assert!(
                restarted.at <= healing.at,
                "{RESTART_AFTER_HEAL}: {:?} after it, and the heal came {:?} before the scheduled GST",
                restarted.at.duration_since(healing.at).unwrap_or_default(),
                gst.and_then(|gst| gst.duration_since(healing.at).ok())
                    .unwrap_or_default(),
            );
        }
        self.managed = managed;
        self.restarted = restarted;
        match healing {
            Some(healing) => {
                self.healing = Some(healing);
                FaultPhaseOutcome::Heal
            }
            None => FaultPhaseOutcome::Connected {
                since: self
                    .restarted
                    .as_ref()
                    .map_or(self.joined_at, |restarted| restarted.at),
            },
        }
    }

    async fn after_heal(&mut self, context: &deterministic::Context, _healed_at: SystemTime) {
        if let Some(healing) = &self.healing {
            let honest: Vec<_> = self.reporters.iter().map(|(key, _)| key.clone()).collect();
            healing.settle(context, &honest, self.mode).await;
        }
    }

    async fn plan_post_gst(
        &mut self,
        context: &deterministic::Context,
        healed_at: Option<SystemTime>,
    ) -> PostGstPlan {
        if let Some(healing) = &self.healing {
            self.heal = Some(
                healing
                    .read(context, self.required, &mut self.reporters)
                    .await,
            );
        }
        let target = self.heal.as_ref().map_or(self.required, |heal| heal.target);
        let target = self.restarted.as_ref().map_or(target, |restarted| {
            target.max(restarted.journaled.get().saturating_add(1))
        });
        #[cfg(test)]
        let target = crate::tests::unreachable_or(target);
        let (finalizers, watches) = spawn_finalizers(
            context,
            self.participants,
            &mut self.reporters,
            target,
            None,
            self.heal.as_ref().map(|heal| heal.views.as_slice()),
        )
        .await;
        self.finalizers = finalizers;
        let progress_window = self.scale.scale_window(match healed_at {
            Some(_) => post_gst_window(self.required),
            None => connected_window(self.required),
        });
        let safety_tail = match self.mode {
            HealMode::Progress => progress_window,
            HealMode::SafetyOnly => {
                crate::safety_tail(
                    false,
                    self.scale,
                    self.heal.as_ref(),
                    BlockFilterChoice::None,
                    self.required,
                )
                .cap
            }
        };
        PostGstPlan::Wait {
            watches,
            progress_window,
            safety_tail,
        }
    }

    async fn wait_gate(
        &mut self,
        context: &deterministic::Context,
        phase: &Phase<'_>,
        _watches: &[Watch],
    ) -> bool {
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
        Some(watched_stall_state(context, self.participants, stall))
    }

    async fn check_safety(self, _context: &deterministic::Context, _outcome: PipelineOutcome) -> T {
        // The crash is a stop point of the audit checks whose verdict a later
        // event can reverse, so the joiner's first incarnation is judged too.
        let stops = self
            .restarted
            .map(|restarted| restarted.stop.into_iter().map(|len| vec![len]).collect())
            .unwrap_or_default();
        (self.finish)(FloorEnd {
            reporters: self.reporters,
            managed: self.managed,
            stops,
        })
        .await
    }
}

/// When a late joiner that restarts is crashed at the latest: [`RESTART_WAIT`],
/// stretched by the slowest engine of the run (`scale`,
/// [`WindowScale::scale_window`]), after `now`, and, when a fault phase with
/// GST `gst` runs, [`RESTART_MARGIN`] before GST (at once if that has passed),
/// so its restart ends before GST.
pub fn restart_deadline(
    now: SystemTime,
    gst: Option<SystemTime>,
    scale: WindowScale,
) -> SystemTime {
    let wait = now + scale.scale_window(RESTART_WAIT);
    match gst {
        Some(gst) => {
            let cap = gst
                .checked_sub(RESTART_MARGIN)
                .map_or(now, |cap| cap.max(now));
            wait.min(cap)
        }
        None => wait,
    }
}

/// Crashes the late joiner `joiner` once it finalized past its floor at
/// `floor_view`, or at [`restart_deadline`] (with the fault phase's GST
/// `gst` and the run's window scale `scale`), and restarts it over its journal
/// through `rebuild` (with the same recorder, its scheme after a restart and
/// fresh channels), which starts it from the genesis floor. Before the restart
/// its journal must hold the floor ([`invariants::check_floor_journal_persisted`])
/// and everything it reported ([`invariants::check_reported_votes_durable`]),
/// and must not lose ground ([`ManagedValidator::advance_journal_frontier`]).
/// Returns the [`Restart`]: the audit-log length of each recorder of `audited`
/// at the crash and the highest finalization of the journal read then.
///
/// The wait (until a view above the floor, at most [`RESTART_WAIT`], and about
/// half a second or more when a fault phase runs) also lets the voter finish its
/// startup, which reports the floor before it journals it, so both checks
/// judge a started engine. Syncs suspend in this runner
/// ([`yielding_sync::SYNC_SUSPEND_TURNS`]), so the crash can land while a
/// journal sync is in flight and the durability check judges what the voter
/// reported before that sync completed; the floor check has its own planted
/// control (a journal removed before the restart).
#[allow(clippy::too_many_arguments)]
async fn restart_joiner<P, F>(
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    joiner: &mut ManagedValidator<P, Recorder<P>>,
    audited: &[Recorder<P>],
    floor_view: View,
    gst: Option<SystemTime>,
    scale: WindowScale,
    rebuild: F,
) -> Restart
where
    P: simplex::Simplex,
    F: FnOnce(
        &Oracle<PublicKeyOf<P>, deterministic::Context>,
        Recorder<P>,
        P::Scheme,
        commonware_consensus_fuzz_core::NetworkChannels<PublicKeyOf<P>>,
    ) -> ManagedValidator<P, Recorder<P>>,
{
    let mut reporter = joiner.reporter();
    let (mut latest, mut monitor) = reporter.subscribe().await;
    let past_floor = async move {
        while latest <= floor_view {
            match monitor.recv().await {
                Some(view) => latest = view,
                None => std::future::pending::<()>().await,
            }
        }
    };
    let deadline = restart_deadline(context.current(), gst, scale);
    select! {
        _ = past_floor => {},
        _ = context.sleep_until(deadline) => {},
    }

    lifecycle::abort_tasks(joiner).await;
    let stop = audited
        .iter()
        .map(|recorder| recorder.audit().len())
        .collect();
    #[cfg(test)]
    tests::wipe_planted_journal(context, joiner.partition()).await;
    let journaled = journaled_votes::<P>(
        context
            .child("durability")
            .with_attribute("public_key", joiner.validator()),
        joiner.scheme(),
        joiner.partition(),
        u64::from(joiner.generation()),
    )
    .await;
    invariants::check_floor_journal_persisted(joiner.validator(), floor_view, &journaled);
    invariants::check_reported_votes_durable(
        joiner.validator(),
        joiner.reporter().inner(),
        &journaled,
    );
    joiner.advance_journal_frontier(&journaled);
    let journaled = journaled
        .max_finalized
        .expect("the floor check passed, so the journal holds a finalization");

    let validator = joiner.validator().clone();
    let channels = utils::register(context, oracle, std::slice::from_ref(&validator))
        .await
        .remove(&validator)
        .expect("registered");
    let scheme = P::restart_scheme(joiner.scheme(), NAMESPACE);
    let rebuilt = rebuild(oracle, joiner.reporter(), scheme, channels);
    joiner.adopt(rebuilt);
    joiner.reporter().set_generation(joiner.generation());
    #[cfg(test)]
    tests::abort_planted_restart(joiner).await;
    Restart {
        at: context.current(),
        stop,
        journaled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SimplexCertificateMockAttributable,
        tests::{PLANT_HONEST_BLOCK, UNREACHABLE, failure, with_lead_in},
    };
    use commonware_consensus::{Handoff, simplex::ForwardPolicy};
    use commonware_consensus_fuzz_core::{
        DEFAULT_MAILBOX_SIZE,
        channel_cut::{ChannelCutMode, ChannelCutPlan, ChannelMask},
        congestion::{self, CongestionMode, CongestionPlan},
        hetero::{HeteroMode, HeteroPlan, LOOKAHEAD, Pattern, TIMERS},
        knobs::{KnobPlan, KnobsExt},
        simplex::Simplex as _,
        strategy::StrategyChoice,
    };
    use commonware_macros::test_group;
    use std::{cell::Cell, num::NonZeroU32};

    type P = SimplexCertificateMockAttributable;

    thread_local! {
        /// Makes every restart on this thread ignore the heal: the run keeps the
        /// adaptive cut's early heal and the wait is not capped by GST.
        pub(super) static RESTART_IGNORES_HEAL: Cell<bool> = const { Cell::new(false) };

        /// Replaces the adaptive schedule of every run on this thread with one
        /// that isolates the last participant on every view it schedules.
        static ISOLATED_JOINER: Cell<bool> = const { Cell::new(false) };
    }

    /// With [`ISOLATED_JOINER`] set, replaces the adaptive schedule drawn for
    /// `input` with one that cuts the last participant (a late joiner) off from
    /// the others on every view up to its required containers, past which the
    /// scheduler stops.
    pub(super) fn plant_isolated_joiner(input: &mut FuzzInput) {
        if !ISOLATED_JOINER.get() || !matches!(input.partition, Partition::Adaptive(_)) {
            return;
        }
        let n = input.configuration.n as usize;
        let mut blocks = vec![0; n];
        blocks[n - 1] = 1;
        let cut = SetPartition::from_blocks(&blocks);
        input.partition = Partition::Adaptive(
            (1..=input.required_containers)
                .map(|view| (View::new(view), cut))
                .collect(),
        );
    }

    /// Runs `run` with [`ISOLATED_JOINER`] set, then clears it.
    fn with_isolated_joiner<R>(run: impl FnOnce() -> R) -> R {
        ISOLATED_JOINER.set(true);
        let result = panic::catch_unwind(panic::AssertUnwindSafe(run));
        ISOLATED_JOINER.set(false);
        result.unwrap_or_else(|payload| panic::resume_unwind(payload))
    }

    thread_local! {
        /// Makes the next late-joiner restart on this thread remove the
        /// joiner's journal before reading it, as a journal that lost the floor.
        static WIPE_JOURNAL: Cell<bool> = const { Cell::new(false) };
    }

    /// Removes the joiner's journal partition before its restart reads it,
    /// once, when a test planted that ([`WIPE_JOURNAL`]).
    pub(super) async fn wipe_planted_journal(context: &deterministic::Context, partition: &str) {
        use commonware_runtime::Storage as _;

        if WIPE_JOURNAL.take() {
            context
                .remove(partition, None)
                .await
                .expect("the planted wipe removes the journal");
        }
    }

    thread_local! {
        /// Makes the next late-joiner restart on this thread abort the restarted
        /// engine before it runs, as an incarnation that never starts.
        static DEAD_RESTART: Cell<bool> = const { Cell::new(false) };
    }

    /// Aborts the restarted joiner's engine before it runs, once, when a test
    /// planted that ([`DEAD_RESTART`]).
    pub(super) async fn abort_planted_restart<P: simplex::Simplex, R: Clone>(
        joiner: &mut ManagedValidator<P, R>,
    ) {
        if DEAD_RESTART.take() {
            lifecycle::abort_tasks(joiner).await;
        }
    }

    fn decode_bytes(bytes: &[u8]) -> FloorFuzzInput {
        FloorFuzzInput::arbitrary(&mut Unstructured::new(bytes)).expect("every byte string decodes")
    }

    /// A hand-built floor input.
    fn input(
        mode: FloorMode,
        configuration: Configuration,
        floor_view: u64,
        required_above_floor: u64,
        partition: Partition,
    ) -> FloorFuzzInput {
        FloorFuzzInput {
            mode,
            floor_view: View::new(floor_view),
            bootstrap_parent_delta: 1,
            required_above_floor,
            base: FuzzInput {
                tape: Vec::new(),
                raw_bytes: vec![1, 2, 3, 4, 5, 6, 7, 8],
                required_containers: floor_view + required_above_floor,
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
                fault_profile:
                    commonware_consensus_fuzz_core::fault_profile::FaultProfilePlan::default(),
            },
        }
    }

    const JOIN: FloorMode = FloorMode::LateJoiner {
        restart_lower_floor: false,
    };
    const RESTART: FloorMode = FloorMode::LateJoiner {
        restart_lower_floor: true,
    };

    #[test]
    fn short_inputs_decode_to_a_connected_late_joiner() {
        for bytes in [&[][..], &[0x00][..]] {
            let input = decode_bytes(bytes);
            assert_eq!(input.mode, JOIN);
            assert_eq!(input.floor_view, View::new(1));
            assert_eq!(input.required_above_floor, 1);
            assert_eq!(input.base.configuration, N4F0C4);
            assert_eq!(input.base.partition, Partition::Connected);
            assert_eq!(input.base.required_containers, 2);
        }
    }

    #[test]
    fn decoded_inputs_stay_in_the_floor_profile() {
        let mut modes = HashSet::new();
        for seed in 0..128u8 {
            let bytes: Vec<u8> = (0..64u8)
                .map(|i| i.wrapping_mul(89).wrapping_add(seed.wrapping_mul(53)))
                .collect();
            let input = decode_bytes(&bytes);
            assert_eq!(format!("{input:?}"), format!("{:?}", decode_bytes(&bytes)));
            let floor = input.floor_view.get();
            match input.mode {
                FloorMode::LateJoiner { .. } => {
                    assert!((1..=LATE_JOINER_MAX_FLOOR).contains(&floor));
                    assert!([N4F0C4, N7F1C6].contains(&input.base.configuration));
                }
                FloorMode::ClusterBootstrap => {
                    assert!((1..=BOOTSTRAP_MAX_FLOOR).contains(&floor));
                    assert!([N4F1C3, N4F0C4, N7F2C5].contains(&input.base.configuration));
                }
            }
            modes.insert(format!("{:?}", input.mode));
            assert!((1..=MAX_REQUIRED_ABOVE_FLOOR).contains(&input.required_above_floor));
            assert_eq!(
                input.base.required_containers,
                floor + input.required_above_floor
            );
            assert_eq!(input.base.certify, CertifyChoice::Always);
            assert_eq!(input.base.block_filter, BlockFilterChoice::None);
            assert!(!input.base.slow_certifiers);
            if let Partition::Static(partition) = &input.base.partition {
                assert_eq!(partition.nodes(), input.base.configuration.n as usize);
                assert!(partition.block_count() >= 2);
            }
        }
        assert_eq!(modes.len(), 3, "{modes:?}");
    }

    #[test]
    fn bootstrap_parents_follow_the_term_rule() {
        let one = TermLength::ONE;
        let five = TermLength::new(NZU32!(5));
        // Inside a term the parent is the preceding view.
        for delta in [0, 1, 7, 255] {
            assert_eq!(bootstrap_parent(View::new(7), five, delta), View::new(6));
        }
        // At a term start the parent skips `delta % floor_view` views.
        assert_eq!(bootstrap_parent(View::new(6), five, 0), View::new(5));
        assert_eq!(bootstrap_parent(View::new(6), five, 3), View::new(2));
        assert_eq!(bootstrap_parent(View::new(6), five, 5), View::new(0));
        assert_eq!(bootstrap_parent(View::new(6), five, 6), View::new(5));
        assert_eq!(bootstrap_parent(View::new(1), one, 9), View::new(0));
        assert_eq!(bootstrap_parent(View::new(4), one, 2), View::new(1));
    }

    #[test]
    fn a_bootstrap_floor_verifies_and_carries_the_mock_block() {
        let (schemes, floor) = deterministic::Runner::seeded(0).start(|mut context| async move {
            let (_, schemes) = P::setup(&mut context, NAMESPACE, 7);
            let floor = build_bootstrap_floor::<P>(
                &schemes,
                Epoch::new(EPOCH),
                View::new(4),
                View::new(3),
                9,
                2..7,
            );
            (schemes, floor)
        });
        assert_eq!(
            floor.proposal.round,
            Round::new(Epoch::new(EPOCH), View::new(4))
        );
        assert_eq!(floor.proposal.parent, View::new(3));
        assert!(floor.verify(&mut TestRng::new(1), &schemes[6], &Sequential));
        // The payload is the mock block the fuzz application would propose
        // there. The block relay verifies a child by its round and parent
        // digest only, so a child of the floor needs no parent bytes; the live
        // bootstrap runs propose and verify such children.
        let (payload, _) = block_relay::mock_block(
            floor.proposal.round,
            application::genesis::<Sha256>(Epoch::new(EPOCH)),
            9,
        );
        assert_eq!(floor.proposal.payload, payload);
    }

    #[test]
    fn a_restart_crashes_the_joiner_a_margin_before_gst() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let scale = WindowScale::DEFAULT;
        assert_eq!(restart_deadline(now, None, scale), now + RESTART_WAIT);
        for millis in (0..=20_000).step_by(250) {
            let gst = now + Duration::from_millis(millis);
            let deadline = restart_deadline(now, Some(gst), scale);
            assert!(deadline >= now, "{millis}");
            assert!(deadline <= now + RESTART_WAIT, "{millis}");
            if gst >= now + RESTART_MARGIN {
                assert_eq!(
                    deadline,
                    (gst - RESTART_MARGIN).min(now + RESTART_WAIT),
                    "{millis}"
                );
            } else {
                assert_eq!(deadline, now, "{millis}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "a quorum assembles the floor")]
    fn a_bootstrap_floor_below_quorum_does_not_assemble() {
        deterministic::Runner::seeded(0).start(|mut context| async move {
            let (_, schemes) = P::setup(&mut context, NAMESPACE, 7);
            build_bootstrap_floor::<P>(
                &schemes,
                Epoch::new(EPOCH),
                View::new(4),
                View::new(3),
                0,
                3..7,
            );
        });
    }

    /// The empty input, the first a fuzzer runs, and two short byte strings,
    /// decoded and run: a restarting late joiner on `N4F0C4` under a static
    /// cut and an `N7F2C5` cluster bootstrap under an adaptive one, both with
    /// the default strategy and a runtime tape. Each decoded shape is asserted
    /// before its run.
    #[test]
    fn decoded_inputs_run_without_a_violation() {
        let bootstrap: Vec<u8> = (0..56u32).map(|i| (i * 13 + 200) as u8).collect();
        for (bytes, mode, configuration, kind) in [
            (&[][..], JOIN, N4F0C4, "connected"),
            (&[0x5a; 24][..], RESTART, N4F0C4, "static"),
            (
                &bootstrap[..],
                FloorMode::ClusterBootstrap,
                N7F2C5,
                "adaptive",
            ),
        ] {
            let input = decode_bytes(bytes);
            assert_eq!(input.mode, mode, "{bytes:?}");
            assert_eq!(input.base.configuration, configuration, "{bytes:?}");
            let decoded = match input.base.partition {
                Partition::Connected => "connected",
                Partition::Static(_) => "static",
                Partition::Adaptive(_) => "adaptive",
            };
            assert_eq!(decoded, kind, "{bytes:?}");
            fuzz_floor_audit::<P>(input);
        }
    }

    /// Runs under a cut whose fault phase starts after a lead-in above the
    /// floor, and a cluster bootstrap whose Byzantine participant draws its
    /// fault views with `SmallScope` (above the floor).
    #[test]
    fn lead_in_floor_smokes_run_without_a_violation() {
        let cut4 = Partition::Static(SetPartition::n4(5));
        let cut7 = Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 0, 1, 1]));
        let mut small_scope = input(FloorMode::ClusterBootstrap, N4F1C3, 4, 3, cut4.clone());
        small_scope.base.strategy = StrategyChoice::SmallScope {
            fault_rounds: 2,
            fault_rounds_bound: 7,
        };
        with_lead_in(2, || {
            for input in [
                input(JOIN, N4F0C4, 2, 2, cut4.clone()),
                input(RESTART, N7F1C6, 2, 2, cut7),
                input(FloorMode::ClusterBootstrap, N4F1C3, 3, 2, cut4),
                input(
                    FloorMode::ClusterBootstrap,
                    N7F2C5,
                    3,
                    2,
                    Partition::Adaptive(Vec::new()),
                ),
                small_scope,
            ] {
                fuzz_floor_audit::<P>(input);
            }
        });
    }

    /// Cluster bootstraps under an adaptive cut with no lead-in: the onset
    /// still waits for the floor, so the cut's scheduled views lie above it.
    #[test]
    fn zero_lead_in_bootstraps_run_without_a_violation() {
        let small_scope = |configuration, floor_view, above| {
            let mut input = input(
                FloorMode::ClusterBootstrap,
                configuration,
                floor_view,
                above,
                Partition::Adaptive(Vec::new()),
            );
            input.base.strategy = StrategyChoice::SmallScope {
                fault_rounds: 2,
                fault_rounds_bound: floor_view + above,
            };
            input
        };
        with_lead_in(0, || {
            for input in [small_scope(N4F1C3, 6, 3), small_scope(N7F2C5, 8, 2)] {
                fuzz_floor_audit::<P>(input);
            }
        });
    }

    #[test]
    fn floor_smokes_run_without_a_violation() {
        let cut4 = Partition::Static(SetPartition::n4(5));
        let cut7 = Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 0, 1, 1]));
        for input in [
            input(JOIN, N4F0C4, 2, 2, Partition::Connected),
            input(JOIN, N7F1C6, 3, 1, Partition::Adaptive(Vec::new())),
            input(RESTART, N4F0C4, 3, 2, Partition::Connected),
            input(RESTART, N7F1C6, 2, 2, cut7.clone()),
            input(
                FloorMode::ClusterBootstrap,
                N4F1C3,
                5,
                2,
                Partition::Connected,
            ),
            input(FloorMode::ClusterBootstrap, N4F0C4, 1, 2, cut4),
            input(FloorMode::ClusterBootstrap, N7F2C5, 4, 2, cut7),
        ] {
            with_lead_in(0, || fuzz_floor_audit::<P>(input));
        }
        // A bootstrap at a term start whose parent skips views, pipelined.
        let mut skipping = input(
            FloorMode::ClusterBootstrap,
            N4F1C3,
            6,
            3,
            Partition::Connected,
        );
        skipping.base.term_length = TermLength::new(NZU32!(5));
        skipping.base.optimistic_views = ViewDelta::new(2);
        skipping.base.handoff = Handoff::Vote(());
        skipping.bootstrap_parent_delta = 3;
        fuzz_floor_audit::<P>(skipping);
    }

    /// `input` with terms of `term` views, `lookahead` optimistic views and
    /// `handoff`.
    fn with_terms(
        mut input: FloorFuzzInput,
        term: u32,
        lookahead: u64,
        handoff: Handoff<()>,
    ) -> FloorFuzzInput {
        input.base.term_length = TermLength::new(NonZeroU32::new(term).expect("a term has views"));
        input.base.optimistic_views = ViewDelta::new(lookahead);
        input.base.handoff = handoff;
        input
    }

    /// Floors inside a term, and late joiners, under terms of several views.
    #[test]
    fn multi_view_term_floor_smokes_run_without_a_violation() {
        let cut4 = Partition::Static(SetPartition::n4(5));
        let cut7 = Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 0, 1, 1]));
        // View 5 lies inside the term of views 4 to 6, so the floor's parent
        // is view 4.
        assert_eq!(
            bootstrap_parent(View::new(5), TermLength::new(NZU32!(3)), 1),
            View::new(4)
        );
        for input in [
            with_terms(
                input(
                    FloorMode::ClusterBootstrap,
                    N7F2C5,
                    5,
                    4,
                    Partition::Connected,
                ),
                3,
                0,
                Handoff::Wait,
            ),
            with_terms(
                input(FloorMode::ClusterBootstrap, N7F2C5, 5, 3, cut7.clone()),
                3,
                1,
                Handoff::Stage(()),
            ),
            with_terms(
                input(FloorMode::ClusterBootstrap, N4F1C3, 5, 3, cut4),
                3,
                1,
                Handoff::Stage(()),
            ),
            with_terms(
                input(RESTART, N4F0C4, 4, 3, Partition::Connected),
                3,
                0,
                Handoff::Wait,
            ),
            with_terms(
                input(JOIN, N7F1C6, 5, 2, Partition::Adaptive(Vec::new())),
                2,
                1,
                Handoff::Vote(()),
            ),
            with_terms(input(RESTART, N7F1C6, 3, 2, cut7), 2, 0, Handoff::Wait),
        ] {
            with_lead_in(0, || fuzz_floor_audit::<P>(input));
        }
    }

    #[test]
    fn floor_runs_repeat() {
        for input in [
            input(RESTART, N4F0C4, 2, 2, Partition::Connected),
            input(
                FloorMode::ClusterBootstrap,
                N7F2C5,
                3,
                2,
                Partition::Connected,
            ),
        ] {
            let state = || {
                let run = run::<P>(input.clone());
                (run.auditor, run.floor)
            };
            assert_eq!(state(), state());
        }
    }

    /// A late joiner cut off by an adaptive schedule that ends before GST
    /// (the genesis nodes are a quorum without it) restarts before the heal.
    #[test]
    fn an_isolated_joiner_restarts_before_an_adaptive_heal() {
        with_lead_in(0, || {
            with_isolated_joiner(|| {
                fuzz_floor_audit::<P>(input(
                    RESTART,
                    N4F0C4,
                    2,
                    1,
                    Partition::Adaptive(Vec::new()),
                ))
            })
        });
    }

    /// A restart that ignores the heal fails the harness check: under an
    /// adaptive cut that heals early, the joiner restarts after the heal.
    #[test]
    fn a_restart_after_an_adaptive_heal_fails_the_harness_check() {
        let message = with_lead_in(0, || {
            with_isolated_joiner(|| {
                failure(&RESTART_IGNORES_HEAL, || {
                    fuzz_floor_audit::<P>(input(
                        RESTART,
                        N4F0C4,
                        2,
                        1,
                        Partition::Adaptive(Vec::new()),
                    ))
                })
            })
        });
        assert!(message.starts_with(RESTART_AFTER_HEAL), "{message}");
    }

    /// A restart that ignores the heal fails the harness check: under a static
    /// cut that isolates the joiner, it restarts after the heal at GST.
    #[test]
    fn a_restart_after_a_static_heal_fails_the_harness_check() {
        let cut = Partition::Static(SetPartition::from_blocks(&[0, 0, 0, 0, 0, 0, 1]));
        let message = with_lead_in(0, || {
            failure(&RESTART_IGNORES_HEAL, || {
                fuzz_floor_audit::<P>(input(RESTART, N7F1C6, 2, 1, cut))
            })
        });
        assert!(message.starts_with(RESTART_AFTER_HEAL), "{message}");
    }

    /// A late joiner whose journal lost its floor before the restart fails the
    /// persistence check.
    #[test]
    fn a_wiped_journal_fails_the_floor_persistence_check() {
        let message = failure(&WIPE_JOURNAL, || {
            fuzz_floor_audit::<P>(input(RESTART, N4F0C4, 2, 1, Partition::Connected))
        });
        assert!(
            message.starts_with(invariants::FLOOR_JOURNAL_PERSISTED),
            "{message}"
        );
    }

    /// A restarted joiner that never runs fails a connected floor run, whose
    /// joiner reached the target before its crash: the run must also finalize
    /// above the joiner's journal.
    #[test_group("slow")]
    #[test]
    fn a_restarted_joiner_that_never_runs_fails_a_connected_floor_run() {
        let message = failure(&DEAD_RESTART, || {
            fuzz_floor_audit::<P>(input(RESTART, N4F0C4, 2, 1, Partition::Connected))
        });
        assert!(
            message.starts_with("simplex: no progress within"),
            "{message}"
        );
    }

    /// Liveness-safe knobs that change three settings.
    fn safe_knobs() -> KnobPlan {
        let knobs = KnobsExt {
            raw: [0x3a, 0x11, 0x22, 0x33],
        }
        .resolve();
        assert!(!knobs.is_default() && knobs.is_liveness_safe());
        knobs
    }

    /// A congestion of every participant in `mode`.
    fn congestion_in(mode: CongestionMode) -> CongestionPlan {
        CongestionPlan {
            mode,
            scope: congestion::Scope::All,
            direction: congestion::Direction::Both,
            bandwidth: 4_096,
            backlog: std::num::NonZeroUsize::new(4),
            peer_select: 0,
            burst: false,
        }
    }

    /// A cut of the pending channel of every participant in `mode`.
    fn cut_in(mode: ChannelCutMode) -> ChannelCutPlan {
        ChannelCutPlan {
            mode,
            channels: ChannelMask::PENDING,
            direction: channel_cut::Direction::Bidirectional,
            scope: channel_cut::Scope::All,
            peer_select: 0,
        }
    }

    /// A late joiner's decode draws liveness-safe engine knobs and
    /// heterogeneous settings, whose genesis nodes must finalize the floor view
    /// before it joins, and keeps the drawn mode of its congestion and channel
    /// cut: over raw bytes that step through every byte value, no late joiner
    /// draws an aggressive engine setting, some draw a persistent congestion or
    /// channel cut, and some cluster bootstraps draw aggressive engine
    /// settings.
    #[test]
    fn a_late_joiner_draws_liveness_safe_engine_settings() {
        let (mut persistent, mut aggressive) = (false, false);
        for seed in 0..=u8::MAX {
            let raw: Vec<u8> = (0..64u8)
                .map(|offset| seed.wrapping_mul(31).wrapping_add(offset.wrapping_mul(7)))
                .collect();
            let input = FloorFuzzInput::arbitrary(&mut Unstructured::new(&raw))
                .expect("a floor input decodes from any bytes");
            let engines_safe =
                input.base.knobs.is_liveness_safe() && input.base.hetero.is_liveness_safe();
            match input.mode {
                FloorMode::LateJoiner { .. } => {
                    assert!(engines_safe, "{input:?}");
                    persistent |= input.base.congestion.is_persistent()
                        || input.base.channel_cut.is_persistent();
                }
                FloorMode::ClusterBootstrap => aggressive |= !engines_safe,
            }
        }
        assert!(persistent && aggressive);
    }

    /// The check a late joiner's decode makes after the replay override
    /// ([`check_override`]) accepts the default and a liveness-safe plan in
    /// every mode, and fails a late joiner, but not a cluster bootstrap, under
    /// an override that pins an aggressive or an unlisted value.
    #[test]
    fn a_late_joiner_refuses_knobs_that_are_not_liveness_safe() {
        use commonware_consensus_fuzz_core::knobs::KnobOverride;
        let joiners = [false, true].map(|restart_lower_floor| FloorMode::LateJoiner {
            restart_lower_floor,
        });
        for mode in joiners.into_iter().chain([FloorMode::ClusterBootstrap]) {
            check_override(mode, &KnobPlan::DEFAULT);
            check_override(mode, &safe_knobs());
        }
        for text in [
            "leader_timeout=20ms,certification_gap=1ms",
            "leader_timeout=10ms",
        ] {
            let pins = KnobOverride::parse(text).expect("a valid override");
            let plan = pins.apply(KnobPlan::DEFAULT);
            assert!(!plan.is_liveness_safe(), "{text}");
            check_override(FloorMode::ClusterBootstrap, &plan);
            for mode in joiners {
                let payload = panic::catch_unwind(|| check_override(mode, &plan))
                    .expect_err("a late joiner refuses the plan");
                let text = payload
                    .downcast_ref::<String>()
                    .expect("a formatted panic message");
                assert!(
                    text.starts_with(&format!(
                        "{KNOB_OVERRIDE_ENV} pins a value that is not liveness-safe on a floor late joiner"
                    )),
                    "{text}"
                );
            }
        }
    }

    /// A run keeps its progress check while every engine's settings and its
    /// congestion and channel cut keep the liveness check, and checks safety
    /// only under aggressive knobs or heterogeneous settings or a persistent
    /// congestion or channel cut.
    #[test]
    fn a_floor_run_checks_progress_unless_a_plan_outlasts_gst() {
        let base = input(JOIN, N4F0C4, 2, 2, Partition::Connected).base;
        let with = |change: &dyn Fn(&mut FuzzInput)| {
            let mut input = base.clone();
            change(&mut input);
            run_mode(&input)
        };
        assert_eq!(with(&|_| {}), HealMode::Progress);
        assert_eq!(
            with(&|input| input.knobs = safe_knobs()),
            HealMode::Progress
        );
        assert_eq!(
            with(&|input| {
                input.hetero =
                    HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, Pattern::Outlier, 0)
            }),
            HealMode::Progress
        );
        assert_eq!(
            with(&|input| input.congestion = congestion_in(CongestionMode::Temporary)),
            HealMode::Progress
        );
        assert_eq!(
            with(&|input| input.channel_cut = cut_in(ChannelCutMode::Temporary)),
            HealMode::Progress
        );
        let aggressive = KnobsExt {
            raw: [0x0e, 0, 0, 0],
        }
        .resolve();
        assert!(!aggressive.is_liveness_safe());
        assert_eq!(
            with(&|input| input.knobs = aggressive),
            HealMode::SafetyOnly
        );
        assert_eq!(
            with(&|input| {
                input.hetero = HeteroPlan::new(HeteroMode::Aggressive, TIMERS, Pattern::Outlier, 0)
            }),
            HealMode::SafetyOnly
        );
        assert_eq!(
            with(&|input| input.congestion = congestion_in(CongestionMode::Persistent)),
            HealMode::SafetyOnly
        );
        assert_eq!(
            with(&|input| input.channel_cut = cut_in(ChannelCutMode::Persistent)),
            HealMode::SafetyOnly
        );
    }

    /// Floor runs under liveness-safe plans (changed knobs, heterogeneous
    /// timers and lookaheads, a temporary congestion and a temporary channel
    /// cut) pass their progress and end-of-run checks and repeat their end
    /// state.
    #[test]
    fn floor_runs_under_engine_and_network_plans_repeat() {
        let mut knobs = input(RESTART, N4F0C4, 2, 2, Partition::Connected);
        knobs.base.knobs = safe_knobs();
        let mut hetero = input(
            FloorMode::ClusterBootstrap,
            N4F1C3,
            3,
            2,
            Partition::Connected,
        );
        hetero.base.term_length = TermLength::new(NonZeroU32::new(3).expect("non-zero"));
        hetero.base.optimistic_views = ViewDelta::new(2);
        hetero.base.hetero = HeteroPlan::new(
            HeteroMode::LivenessSafe,
            TIMERS | LOOKAHEAD,
            Pattern::Outlier,
            0,
        );
        let mut congested = input(RESTART, N4F0C4, 2, 2, Partition::Connected);
        congested.base.congestion = congestion_in(CongestionMode::Temporary);
        let mut cut = input(
            FloorMode::ClusterBootstrap,
            N7F2C5,
            3,
            2,
            Partition::Connected,
        );
        cut.base.channel_cut = cut_in(ChannelCutMode::Temporary);
        for input in [knobs, hetero, congested, cut] {
            assert_eq!(run_mode(&input.base), HealMode::Progress);
            let state = || {
                let run = run::<P>(input.clone());
                (run.auditor, run.floor)
            };
            assert_eq!(state(), state(), "{input:?}");
        }
    }

    /// Safety-only floor runs (aggressive knobs on a cluster bootstrap, a
    /// persistent congestion on a restarting late joiner, a persistent channel
    /// cut on a cluster bootstrap) pass their end-of-run checks.
    #[test]
    fn safety_only_floor_runs_pass_their_end_checks() {
        let mut aggressive = input(
            FloorMode::ClusterBootstrap,
            N4F1C3,
            2,
            2,
            Partition::Connected,
        );
        aggressive.base.knobs = KnobsExt {
            raw: [0x0e, 0, 0, 0],
        }
        .resolve();
        let mut congested = input(RESTART, N4F0C4, 2, 2, Partition::Connected);
        congested.base.congestion = congestion_in(CongestionMode::Persistent);
        let mut cut = input(
            FloorMode::ClusterBootstrap,
            N4F1C3,
            2,
            2,
            Partition::Connected,
        );
        cut.base.channel_cut = cut_in(ChannelCutMode::Persistent);
        for input in [aggressive, congested, cut] {
            assert_eq!(run_mode(&input.base), HealMode::SafetyOnly);
            fuzz_floor_audit::<P>(input);
        }
    }

    /// A late joiner whose journal lost its floor before the restart fails the
    /// persistence check of a safety-only run.
    #[test]
    fn a_wiped_journal_fails_a_safety_only_floor_run() {
        let mut input = input(RESTART, N4F0C4, 2, 1, Partition::Connected);
        input.base.channel_cut = cut_in(ChannelCutMode::Persistent);
        let message = failure(&WIPE_JOURNAL, || fuzz_floor_audit::<P>(input));
        assert!(
            message.starts_with(invariants::FLOOR_JOURNAL_PERSISTED),
            "{message}"
        );
    }

    /// A planted block of an honest peer fails a safety-only cluster bootstrap.
    #[test]
    fn an_honest_block_fails_a_safety_only_floor_run() {
        let mut input = input(
            FloorMode::ClusterBootstrap,
            N4F1C3,
            2,
            1,
            Partition::Connected,
        );
        input.base.congestion = congestion_in(CongestionMode::Persistent);
        let message = failure(&PLANT_HONEST_BLOCK, || fuzz_floor_audit::<P>(input));
        assert!(message.starts_with(invariants::HONEST_BLOCK), "{message}");
    }

    /// A planted block of an honest peer fails a cluster bootstrap with a
    /// Byzantine participant.
    #[test]
    fn an_honest_block_fails_a_floor_run() {
        let message = failure(&PLANT_HONEST_BLOCK, || {
            fuzz_floor_audit::<P>(input(
                FloorMode::ClusterBootstrap,
                N4F1C3,
                2,
                1,
                Partition::Connected,
            ))
        });
        assert!(message.starts_with(invariants::HONEST_BLOCK), "{message}");
    }

    /// An unreachable progress target fails a connected floor run within its
    /// window.
    #[test_group("slow")]
    #[test]
    fn an_unreachable_target_fails_a_floor_run() {
        for mode in [JOIN, FloorMode::ClusterBootstrap] {
            let message = failure(&UNREACHABLE, || {
                fuzz_floor_audit::<P>(input(mode, N4F0C4, 2, 1, Partition::Connected))
            });
            assert!(
                message.starts_with("simplex: no progress within"),
                "{message}"
            );
        }
    }
}
