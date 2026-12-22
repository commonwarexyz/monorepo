//! The run of the new target, its report and the triage switch.
//!
//! The run is the old target's Standard run of the scenario with three changes:
//! every honest engine is built by [`spawn_engine`] with the values of the plan;
//! scenarios with an active network fault follow the unified three-phase GST
//! lifecycle in safety-only mode (lead-in on the baseline topology, fault phase
//! until GST, heal back to the baseline topology, then a bounded recovery wait),
//! while fault-free scenarios end once every non-withheld honest engine has
//! finalized the required containers or after [`MAX_SLEEP_DURATION`], whichever
//! comes first, and neither end fails the run; the quiet-run check (a check of
//! progress) is not made. Every other safety check of the old target runs, with
//! the plan's elector and view retention where they depend on a knob.

use super::{
    input::FuzzInput,
    probe::{
        self, CHECKS, Channel, Direction, EngineRecord, EngineValues, Observation, Plant, Recorder,
        RetentionRecord, TranscriptBuilder,
    },
    table::{EngineKnobs, Knob, KnobPlan, LEADER_ORDER_SEED, LeaderOrder, Skip},
};
use crate::{
    BASE_APP_LATENCY, BlockCut, FaultSchedule, POST_HEAL_SAFETY_TAIL, SLOW_CERTIFIERS,
    SLOW_CERTIFY_LATENCY, install_block_filter, invariants, slow_pair, spawn_disrupter_with_relay,
};
use commonware_actor::{Feedback, Unreliable};
use commonware_consensus::{
    Handoff, IndexSubscription, Monitor,
    simplex::{
        ForwardPolicy, SkipBudget, SkipPolicy,
        elector::{Config as ElectorConfig, Elector as _, RoundRobin},
        types::{Activity, Nullify},
    },
    types::{Epoch, Participant, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, EPOCH, EngineSettings, FuzzInput as Scenario,
    HarnessReporter, MAX_SLEEP_DURATION, PAGE_CACHE_SIZE, PAGE_SIZE, PublicKeyOf, ReporterWiring,
    block_relay, bounded_fuzz_runtime_config, continuation, default_link, fuzz_runtime_timeout,
    network_faults, progress, setup_baseline_network,
    simplex::Simplex,
    simplex_audit::{Event, RecordedEvent, summaries},
    spawn_filtered_validator_with_settings_in, state_bounds,
    utils::{BaselineTopology, Partition},
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_macros::select;
use commonware_p2p::{CheckedSender, LimitedSender, Recipients, simulated::Oracle};
use commonware_runtime::{
    Clock, IoBuf, IoBufs, Metrics as _, Runner as _, Spawner as _, Supervisor as _, deterministic,
};
use commonware_utils::{
    Array, NonZeroDuration,
    sync::{Mutex, Once},
};
use futures::future::join_all;
use std::{
    cell::RefCell,
    fmt::{self, Write as _},
    io::Write,
    num::NonZeroUsize,
    panic,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, SystemTime},
};

/// The environment variable of the triage switch: with the value `1`, the target
/// runs its input with every knob at its default.
pub const TRIAGE_ENV: &str = "CONSENSUS_FUZZ_KNOBS_DEFAULTS";

/// The view of the nullify that [`Plant::FarVote`] adds.
const FAR_VOTE_VIEW: u64 = 1_000_000;

/// The elector of a run: the round-robin rotation in `order`, with the term length
/// and the views ahead of the scenario. With [`LeaderOrder::Participants`] it is
/// the elector of the old target.
pub(crate) fn plan_elector(
    order: LeaderOrder,
    term_length: TermLength,
    lookahead: ViewDelta,
) -> RoundRobin {
    let rotation = match order {
        LeaderOrder::Participants => RoundRobin::default(),
        LeaderOrder::Shuffled => RoundRobin::shuffled(LEADER_ORDER_SEED),
    };
    if term_length.get() == 1 {
        rotation
    } else {
        rotation.with_term(
            term_length,
            // The old target's stall timeout: drawn per input there, the
            // default in a knob run, which arms none.
            NonZeroDuration::new_panic(commonware_consensus_fuzz_core::simplex::stall_timeout()),
            lookahead,
        )
    }
}

/// The leader of each of the first `participants.len()` terms as `elector` elects
/// them, as participant indices.
pub(crate) fn first_leaders<P: Simplex>(
    elector: &RoundRobin,
    participants: &[PublicKeyOf<P>],
    term_length: TermLength,
) -> Vec<u32> {
    let set = participants
        .try_into()
        .expect("participant keys are unique");
    let built = <RoundRobin as ElectorConfig<P::Scheme>>::build(elector.clone(), &set);
    (0..participants.len() as u64)
        .map(|term| {
            let view = View::new(term * term_length.get() + 1);
            built.elect(Round::new(Epoch::new(EPOCH), view), ()).get()
        })
        .collect()
}

const fn forwarding_name(forwarding: ForwardPolicy) -> &'static str {
    match forwarding {
        ForwardPolicy::Disabled => "disabled",
        ForwardPolicy::SilentVoters => "silent_voters",
        ForwardPolicy::SilentLeader => "silent_leader",
    }
}

/// The engine settings for `knobs`, with every other setting of the old target
/// except the replay buffer.
fn settings(knobs: &EngineKnobs, replay_buffer: NonZeroUsize) -> EngineSettings {
    EngineSettings {
        timeout_retry: knobs.timeout_retry,
        fetch_timeout: NonZeroDuration::new(knobs.fetch_timeout)
            .expect("every fetch timeout of the table is above zero"),
        fetch_retry_delay: knobs.fetch_retry_delay,
        view_retention: ViewDelta::new(knobs.view_retention),
        skip: match knobs.skip {
            Skip::Disabled => SkipPolicy::Disabled,
            Skip::Enabled { timeout, budget } => SkipPolicy::Enabled {
                timeout,
                budget: budget.map_or(SkipBudget::Participants, SkipBudget::Fixed),
            },
        },
        replay_buffer,
        track_historical_votes: knobs.track_historical_votes,
        ..EngineSettings::default()
    }
}

/// The plan part of the values of an engine, read back from what it was handed.
const fn handed_knobs(
    settings: &EngineSettings,
    leader_timeout: Duration,
    certification_timeout: Duration,
    leader_order: LeaderOrder,
) -> EngineKnobs {
    EngineKnobs {
        leader_timeout,
        certification_timeout,
        timeout_retry: settings.timeout_retry,
        skip: match settings.skip {
            SkipPolicy::Disabled => Skip::Disabled,
            SkipPolicy::Enabled { timeout, budget } => Skip::Enabled {
                timeout,
                budget: match budget {
                    SkipBudget::Participants => None,
                    SkipBudget::Fixed(budget) => Some(budget),
                },
            },
        },
        fetch_timeout: settings.fetch_timeout.get(),
        fetch_retry_delay: settings.fetch_retry_delay,
        view_retention: settings.view_retention.get(),
        track_historical_votes: settings.track_historical_votes,
        leader_order,
    }
}

/// What one honest engine is built from, besides its keys and its channels.
pub(crate) struct EngineSpec<EC> {
    /// The plan part of the values.
    pub knobs: EngineKnobs,
    /// The elector, built by [`plan_elector`] from `knobs.leader_order`.
    pub elector: EC,
    /// The leaders that `elector` elects, for the record (see [`first_leaders`]).
    pub leaders: Vec<u32>,
    pub term_length: TermLength,
    pub lookahead: ViewDelta,
    pub replay_buffer: NonZeroUsize,
    pub mailbox_size: NonZeroUsize,
    pub forwarding: ForwardPolicy,
    pub certify: CertifyChoice,
    pub handoff: Handoff<()>,
    pub wiring: ReporterWiring,
}

/// Builds and starts one honest engine: the one function through which every
/// engine of a knob run gets its values. Returns the engine's reporter and the
/// values handed to the engine.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_engine<P, EC, R, VS, VR, CS, CR, XS, XR>(
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
    spec: EngineSpec<EC>,
    pending: (VS, VR),
    recovered: (CS, CR),
    resolver: (XS, XR),
) -> (R, EngineValues)
where
    P: Simplex,
    EC: ElectorConfig<P::Scheme>,
    R: HarnessReporter<P, EC, block_relay::Mailbox<PublicKeyOf<P>>>,
    VS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    VR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    CS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    CR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    XS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
    XR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
{
    let handed = settings(&spec.knobs, spec.replay_buffer);
    let values = EngineValues {
        knobs: handed_knobs(
            &handed,
            spec.knobs.leader_timeout,
            spec.knobs.certification_timeout,
            spec.knobs.leader_order,
        ),
        term_length: spec.term_length.get(),
        lookahead: spec.lookahead.get(),
        leaders: spec.leaders,
        mailbox_size: spec.mailbox_size.get(),
        forwarding: forwarding_name(spec.forwarding),
        replay_buffer: handed.replay_buffer.get(),
        write_buffer: handed.write_buffer.get(),
        page_size: PAGE_SIZE.get(),
        page_cache_size: PAGE_CACHE_SIZE.get(),
        epoch: EPOCH,
        participants: participants.len(),
        floor: "genesis",
        strategy: "sequential",
        certify: format!("{:?}", spec.certify),
        handoff: format!("{:?}", spec.handoff),
        reporting: format!("{:?}", spec.wiring),
    };
    let reporter = spawn_filtered_validator_with_settings_in::<P, EC, R, _, _, _, _, _, _>(
        validator.to_string(),
        context,
        oracle,
        participants,
        scheme,
        validator,
        spec.elector,
        relay,
        spec.knobs.leader_timeout,
        spec.knobs.certification_timeout,
        spec.mailbox_size,
        spec.forwarding,
        pending,
        recovered,
        resolver,
        spec.certify,
        spec.handoff,
        spec.wiring,
        handed,
    );
    (reporter, values)
}

/// The honest engines of an old-target run that [`old_target_run`] builds with
/// given values (see `run_standard_once` in the crate root).
pub(crate) struct OldTargetEngines<P: Simplex> {
    knobs: EngineKnobs,
    elector: fn(LeaderOrder, TermLength, ViewDelta) -> P::Elector,
}

impl<P: Simplex> OldTargetEngines<P> {
    /// Whether every value is the default, as the old target's engines have.
    pub(crate) fn at_defaults(&self) -> bool {
        self.knobs == KnobPlan::of(&[]).values.engine()
    }

    /// The elector of every engine and of the checks.
    pub(crate) fn elector(&self, term_length: TermLength, lookahead: ViewDelta) -> P::Elector {
        (self.elector)(self.knobs.leader_order, term_length, lookahead)
    }

    /// Builds one honest engine as the old target does, with these values.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn<VS, VR, CS, CR, XS, XR>(
        &self,
        context: deterministic::Context,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        relay: Arc<block_relay::Relay<PublicKeyOf<P>>>,
        input: &Scenario,
        term_length: TermLength,
        pending: (VS, VR),
        recovered: (CS, CR),
        resolver: (XS, XR),
    ) -> Recorder<P>
    where
        VS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        VR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        CS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        CR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
        XS: commonware_p2p::Sender<Name = PublicKeyOf<P>>,
        XR: commonware_p2p::Receiver<Name = PublicKeyOf<P>>,
    {
        let spec = EngineSpec {
            knobs: self.knobs,
            elector: self.elector(term_length, input.optimistic_views),
            leaders: Vec::new(),
            term_length,
            lookahead: input.optimistic_views,
            replay_buffer: EngineSettings::default().replay_buffer,
            mailbox_size: input.mailbox_size,
            forwarding: input.forwarding,
            certify: input.certify,
            handoff: input.handoff,
            wiring: input.reporting,
        };
        spawn_engine::<P, _, Recorder<P>, _, _, _, _, _, _>(
            context,
            oracle,
            participants,
            scheme,
            validator,
            relay,
            spec,
            pending,
            recovered,
            resolver,
        )
        .0
    }
}

/// The run of the old target (`exp_simplex_cert_mock`) for one of its inputs, with
/// `values` handed to every honest engine instead of the plan part of the old
/// target's engine values. Returns the auditor state of the runtime at the end of
/// the run. The old target is this call with `KnobPlan::of(&[]).values.engine()`.
///
/// The run waits for progress and makes the checks as the old target does; the
/// checks that need the leader of a view use the elector of `values`.
pub fn old_target_run<P: Simplex<Elector = RoundRobin>>(
    input: Scenario,
    values: EngineKnobs,
) -> String {
    let engines = OldTargetEngines::<P> {
        knobs: values,
        elector: plan_elector,
    };
    crate::run_standard_once_with::<P>(input, false, true, false, None, None, Some(engines))
        .map(|audit| audit.auditor_state)
        .unwrap_or_default()
}

/// The transcript of a run, shared by its wrappers; `None` when the run records none.
type Sink = Option<Arc<Mutex<TranscriptBuilder>>>;

/// The participant index of `key`.
fn index_of<K: Array>(participants: &[K], key: &K) -> u32 {
    participants
        .iter()
        .position(|participant| participant == key)
        .map_or(u32::MAX, |index| {
            u32::try_from(index).expect("participant index fits u32")
        })
}

/// Where a wrapper records: the transcript, the engine and the channel.
#[derive(Clone)]
struct Tap<K> {
    sink: Sink,
    engine: u32,
    channel: Channel,
    participants: Arc<[K]>,
}

impl<K: Array> Tap<K> {
    fn record<'a>(
        &self,
        direction: Direction,
        peers: &[K],
        payload: impl IntoIterator<Item = &'a [u8]> + Clone,
    ) {
        let Some(sink) = &self.sink else {
            return;
        };
        let peers: Vec<u32> = peers
            .iter()
            .map(|peer| index_of(&self.participants, peer))
            .collect();
        sink.lock()
            .push(direction, self.engine, self.channel, &peers, payload);
    }
}

/// A sender that records every message it sends and passes the call on unchanged.
#[derive(Clone)]
struct TapSender<S: LimitedSender> {
    inner: S,
    tap: Tap<S::Name>,
}

impl<S: LimitedSender> LimitedSender for TapSender<S> {
    type Name = S::Name;
    type Checked<'a>
        = TapChecked<S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let tap = self.tap.clone();
        self.inner
            .check(recipients)
            .map(|inner| TapChecked { inner, tap })
    }
}

struct TapChecked<C: CheckedSender> {
    inner: C,
    tap: Tap<C::Name>,
}

impl<C: CheckedSender> CheckedSender for TapChecked<C> {
    type Name = C::Name;

    fn recipients(&self) -> Vec<Self::Name> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        if self.tap.sink.is_none() {
            return self.inner.send(message, priority);
        }
        let message: IoBufs = message.into();
        let chunks: Vec<&[u8]> = (0..message.chunk_count())
            .filter_map(|index| message.chunk_at(index))
            .collect();
        self.tap.record(
            Direction::Send,
            &self.inner.recipients(),
            chunks.iter().copied(),
        );
        self.inner.send(message, priority)
    }
}

/// A receiver that records every message it receives and passes it on unchanged.
struct TapReceiver<R: commonware_p2p::Receiver> {
    inner: R,
    tap: Tap<R::Name>,
}

impl<R: commonware_p2p::Receiver> fmt::Debug for TapReceiver<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TapReceiver").finish()
    }
}

impl<R: commonware_p2p::Receiver> commonware_p2p::Receiver for TapReceiver<R> {
    type Error = R::Error;
    type Name = R::Name;

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }

    async fn recv(&mut self) -> Result<commonware_p2p::Message<Self::Name>, Self::Error> {
        let (sender, payload): (Self::Name, IoBuf) = self.inner.recv().await?;
        self.tap.record(
            Direction::Receive,
            std::slice::from_ref(&sender),
            [payload.as_ref()],
        );
        Ok((sender, payload))
    }
}

/// Wraps one channel pair of an honest engine.
fn tap_pair<S, R>(
    (sender, receiver): (S, R),
    sink: &Sink,
    engine: u32,
    channel: Channel,
    participants: &Arc<[S::Name]>,
) -> (TapSender<S>, TapReceiver<R>)
where
    S: LimitedSender,
    R: commonware_p2p::Receiver<Name = S::Name>,
{
    let tap = Tap {
        sink: sink.clone(),
        engine,
        channel,
        participants: participants.clone(),
    };
    (
        TapSender {
            inner: sender,
            tap: tap.clone(),
        },
        TapReceiver {
            inner: receiver,
            tap,
        },
    )
}

/// The planted faults of a run, sorted by kind.
struct Plants<P: Simplex> {
    extra_value: bool,
    engine_defaults: Vec<usize>,
    engine_lookahead: Vec<usize>,
    default_retention: bool,
    default_order: bool,
    isolate: bool,
    progress_check: bool,
    edit_records: Vec<probe::EditRecords<P>>,
    edit_states: Vec<probe::EditStates>,
    far_vote: Vec<usize>,
    duplicate_votes: Vec<usize>,
}

impl<P: Simplex> Plants<P> {
    fn new(plants: Vec<Plant<P>>) -> Self {
        let mut sorted = Self {
            extra_value: false,
            engine_defaults: Vec::new(),
            engine_lookahead: Vec::new(),
            default_retention: false,
            default_order: false,
            isolate: false,
            progress_check: false,
            edit_records: Vec::new(),
            edit_states: Vec::new(),
            far_vote: Vec::new(),
            duplicate_votes: Vec::new(),
        };
        for plant in plants {
            match plant {
                Plant::ExtraValue => sorted.extra_value = true,
                Plant::EngineDefaults(i) => sorted.engine_defaults.push(i),
                Plant::EngineLookahead(i) => sorted.engine_lookahead.push(i),
                Plant::DefaultRetention => sorted.default_retention = true,
                Plant::DefaultOrder => sorted.default_order = true,
                Plant::Isolate => sorted.isolate = true,
                Plant::ProgressCheck => sorted.progress_check = true,
                Plant::EditRecords(edit) => sorted.edit_records.push(edit),
                Plant::EditStates(edit) => sorted.edit_states.push(edit),
                Plant::FarVote(i) => sorted.far_vote.push(i),
                Plant::DuplicateVotes(i) => sorted.duplicate_votes.push(i),
            }
        }
        sorted
    }
}

/// How far a run goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Build and start every honest engine, then stop.
    Start,
    /// The whole run and the checks.
    Whole,
}

/// The vote history of one engine with the planted faults on it.
fn planted_history<P: Simplex>(
    mut events: Vec<RecordedEvent<P::Scheme, Sha256Digest>>,
    me: Participant,
    schemes: &[P::Scheme],
    far_vote: bool,
    duplicate: bool,
) -> Vec<RecordedEvent<P::Scheme, Sha256Digest>> {
    if duplicate {
        let again: Vec<_> = events
            .iter()
            .filter(|recorded| {
                !state_bounds::peer_votes(std::slice::from_ref(*recorded), me).is_empty()
            })
            .cloned()
            .collect();
        events.extend(again);
    }
    if far_vote {
        let signer = (0..schemes.len())
            .find(|&peer| peer as u32 != me.get())
            .expect("a cluster has a peer");
        let round = Round::new(Epoch::new(EPOCH), View::new(FAR_VOTE_VIEW));
        let vote = Nullify::sign::<Sha256Digest>(&schemes[signer], round)
            .expect("every participant can sign");
        events.push(RecordedEvent {
            sequence: events.len() as u64,
            generation: 0,
            event: Event::Activity {
                valid: true,
                activity: Activity::Nullify(vote),
            },
        });
    }
    events
}

/// Records that the check call `name` returned.
fn returned(name: &'static str) {
    debug_assert!(CHECKS.contains(&name));
    probe::note(|observation| observation.checks_returned.push(name));
}

/// Runtime timeout for a knob run: at least [`fuzz_runtime_timeout`] and, when
/// the run has a [`FaultSchedule`], at least its latest GST plus the bounded
/// post-heal wait ([`MAX_SLEEP_DURATION`]) and [`progress::DEADLINE_MARGIN`].
fn knobs_runtime_timeout(required_containers: u64, schedule: Option<&FaultSchedule>) -> Duration {
    let floor = fuzz_runtime_timeout(required_containers, 0);
    match schedule {
        Some(schedule) => {
            let needed = schedule.latest_gst() + MAX_SLEEP_DURATION + progress::DEADLINE_MARGIN;
            floor.max(needed)
        }
        None => floor,
    }
}

/// Target view and optional skipped participant for [`wait_knobs_tail`]:
/// under `DropRecipient`, raises the target above the withheld view and skips
/// the withheld participant so the remaining honest engines can exit early.
fn knobs_tail_wait<K>(
    target: u64,
    block_filter: BlockFilterChoice,
    participants: &[K],
) -> (u64, Option<&K>) {
    match block_filter {
        BlockFilterChoice::DropRecipient { view, target_idx } => (
            target.max(view.get().saturating_add(2)),
            participants.get(target_idx as usize),
        ),
        BlockFilterChoice::None => (target, None),
    }
}

/// Bounded safety-only wait at the end of a knob run: waits until every
/// non-withheld honest reporter has finalized `target` (raised above any
/// withheld view for `DropRecipient`) or `cap` expires, whichever comes first.
/// Neither end fails the run; unfinished finalizers are aborted when `cap`
/// expires.
async fn wait_knobs_tail<K, R>(
    context: &deterministic::Context,
    target: u64,
    cap: Duration,
    block_filter: BlockFilterChoice,
    participants: &[K],
    reporters: &mut [(K, R)],
) where
    K: Array,
    R: Monitor<Index = View>,
{
    let (wait_target, withheld_target) = knobs_tail_wait(target, block_filter, participants);
    let mut finalizers = Vec::new();
    for (validator, reporter) in reporters.iter_mut() {
        if withheld_target == Some(validator) {
            continue;
        }
        let (mut latest, mut monitor): (View, IndexSubscription<View>) = reporter.subscribe().await;
        finalizers.push(
            context
                .child("finalizer")
                .with_attribute("public_key", validator)
                .spawn(move |_| async move {
                    while latest.get() < wait_target {
                        latest = monitor.recv().await.expect("event missing");
                    }
                }),
        );
    }
    if finalizers.is_empty() {
        context.sleep(cap).await;
        return;
    }
    let reached = select! {
        _ = join_all(finalizers.iter_mut()) => true,
        _ = context.sleep(cap) => false,
    };
    if !reached {
        for handle in finalizers {
            handle.abort();
        }
    }
}

/// The knob run of `input` with `plants`. Fills the record of the run as it goes and
/// returns it.
fn execute<P>(input: FuzzInput, plants: Vec<Plant<P>>, stage: Stage, record: bool) -> Observation
where
    P: Simplex<Elector = RoundRobin>,
{
    probe::begin();
    let FuzzInput {
        plan,
        scenario: mut input,
    } = input;
    let mut plants = Plants::new(plants);
    let schedule = crate::fault_schedule(&input, false);
    // What the Disrupter adds to its strategy, drawn per input.
    let _disrupter = commonware_consensus_fuzz_core::disrupter::arm(
        input.runtime_tape(),
        P::effective_term_length(input.term_length),
    );
    let cfg = bounded_fuzz_runtime_config(input.runtime_tape(), input.required_containers, 0)
        .with_timeout(Some(knobs_runtime_timeout(
            input.required_containers,
            schedule.as_ref(),
        )));
    let executor = deterministic::Runner::new(cfg);
    executor.start(move |mut context| async move {
        if matches!(input.partition, Partition::Adaptive(_)) {
            input.partition = Partition::Adaptive(network_faults(
                input.strategy,
                input.required_containers,
                &mut context,
            ));
        }
        let baseline = if plants.isolate {
            BaselineTopology::from_edges([])
        } else {
            BaselineTopology::full_mesh(input.configuration.n as usize, &default_link())
        };
        let (oracle, participants, schemes, mut registrations) =
            setup_baseline_network::<P>(&mut context, input.configuration, &baseline).await;

        let healed = Arc::new(AtomicBool::new(false));
        let cut = (!input.partition.is_connected()).then(BlockCut::default);
        let relay = Arc::new(block_relay::Relay::new());
        relay.set_certify_requires_block(matches!(
            input.block_filter,
            BlockFilterChoice::DropRecipient { .. }
        ));
        install_block_filter::<P>(
            &relay,
            &participants,
            input.block_filter,
            cut.clone(),
            healed.clone(),
        );
        let config = input.configuration;
        let term_length = P::effective_term_length(input.term_length);
        if slow_pair(&input, false) {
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

        for i in 0..config.faults as usize {
            let validator = participants[i].clone();
            let channels = registrations.remove(&validator).unwrap();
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

        let sink: Sink = record.then(|| Arc::new(Mutex::new(TranscriptBuilder::default())));
        let peers: Arc<[PublicKeyOf<P>]> = participants.clone().into();
        let started = context.current();
        let mut reporters = Vec::new();
        let mut honest_schemes = Vec::new();
        for i in (config.faults as usize)..(config.n as usize) {
            let validator = participants[i].clone();
            let (pending, recovered, resolver) = registrations.remove(&validator).unwrap();
            let engine = u32::try_from(i).expect("participant index fits u32");
            let pending = tap_pair(pending, &sink, engine, Channel::Vote, &peers);
            let recovered = tap_pair(recovered, &sink, engine, Channel::Certificate, &peers);
            let resolver = tap_pair(resolver, &sink, engine, Channel::Resolver, &peers);
            let knobs = if plants.engine_defaults.contains(&i) {
                KnobPlan::of(&[]).values.engine()
            } else {
                plan.values.engine()
            };
            let lookahead = if plants.engine_lookahead.contains(&i) {
                ViewDelta::new(input.optimistic_views.get() + 1)
            } else {
                input.optimistic_views
            };
            let replay_buffer = if plants.extra_value {
                EngineSettings::default()
                    .replay_buffer
                    .checked_mul(NonZeroUsize::new(2).expect("two is not zero"))
                    .expect("twice the replay buffer fits usize")
            } else {
                EngineSettings::default().replay_buffer
            };
            let elector = plan_elector(knobs.leader_order, term_length, lookahead);
            let spec = EngineSpec {
                knobs,
                leaders: first_leaders::<P>(&elector, &participants, term_length),
                elector,
                term_length,
                lookahead,
                replay_buffer,
                mailbox_size: input.mailbox_size,
                forwarding: input.forwarding,
                certify: input.certify,
                handoff: input.handoff,
                wiring: input.reporting,
            };
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            let (reporter, values) = spawn_engine::<P, _, Recorder<P>, _, _, _, _, _, _>(
                ctx,
                &oracle,
                &participants,
                schemes[i].clone(),
                validator.clone(),
                relay.clone(),
                spec,
                pending,
                recovered,
                resolver,
            );
            probe::note(|observation| observation.engines.push(EngineRecord { index: i, values }));
            reporters.push((validator, reporter));
            honest_schemes.push(schemes[i].clone());
        }
        if stage == Stage::Start {
            return;
        }

        let (target, cap) = if let Some(schedule) = schedule.as_ref() {
            let phase = crate::start_fault_phase::<P, _>(
                &context,
                schedule,
                &mut input,
                &oracle,
                &participants,
                &baseline,
                cut.as_ref(),
                &mut reporters,
            )
            .await;
            let heal = crate::end_fault_phase(
                &context,
                phase,
                &oracle,
                &participants,
                &baseline,
                &healed,
                false,
                input.required_containers,
                &mut reporters,
            )
            .await;
            let cap = if config.is_valid() {
                MAX_SLEEP_DURATION
            } else {
                POST_HEAL_SAFETY_TAIL
            };
            (heal.target, cap)
        } else {
            (input.required_containers, MAX_SLEEP_DURATION)
        };
        wait_knobs_tail(
            &context,
            target,
            cap,
            input.block_filter,
            &participants,
            &mut reporters,
        )
        .await;

        let ended_at = context
            .current()
            .duration_since(started)
            .expect("simulated time moves forward");
        if let Some(sink) = &sink {
            let transcript = std::mem::take(&mut *sink.lock()).finish();
            probe::note(|observation| observation.transcript = Some(transcript));
        }
        if plants.progress_check {
            let stalled: Vec<usize> = reporters
                .iter()
                .filter(|(_, reporter)| {
                    reporter.recording().inner().finalizations.lock().is_empty()
                })
                .map(|(validator, _)| index_of(&participants, validator) as usize)
                .collect();
            assert!(
                stalled.is_empty(),
                "no progress: honest engines {stalled:?} finalized no block"
            );
        }
        for edit in plants.edit_records.drain(..) {
            let mut recorders: Vec<Recorder<P>> = reporters
                .iter()
                .map(|(_, reporter)| reporter.clone())
                .collect();
            edit(&mut recorders, &honest_schemes);
        }

        let order = if plants.default_order {
            LeaderOrder::Participants
        } else {
            plan.values.leader_order
        };
        let checks_elector = plan_elector(order, term_length, input.optimistic_views);
        let leaders = first_leaders::<P>(&checks_elector, &participants, term_length);
        let finalized = reporters
            .iter()
            .map(|(_, reporter)| reporter.recording().inner().finalizations.lock().len())
            .collect();
        let nullified = reporters
            .iter()
            .map(|(_, reporter)| reporter.recording().inner().nullifications.lock().len())
            .collect();
        let auditor = context.auditor().state();
        probe::note(|observation| {
            observation.ended_at = Some(ended_at);
            observation.finalized = finalized;
            observation.nullified = nullified;
            observation.leaders = Some(leaders);
            observation.auditor = Some(auditor);
        });

        if config.is_valid() {
            let recordings: Vec<_> = reporters
                .iter()
                .map(|(_, reporter)| reporter.recording().clone())
                .collect();
            let reporter_only = summaries(&recordings);
            // Part of the record's first check call.
            invariants::check_engines_running(&invariants::returned_engines(&recordings));
            invariants::check_no_invalid_certificates(&recordings);
            returned("check_no_invalid_certificates");
            invariants::check_no_invalid_reports_if_no_faults(config.faults, &reporter_only);
            returned("check_no_invalid_reports_if_no_faults");
            invariants::check_recorded_vote_invariants(
                config.faults as usize,
                checks_elector,
                Epoch::new(EPOCH),
                term_length,
                input.optimistic_views,
                input.handoff,
                &recordings,
            );
            returned("check_recorded_vote_invariants");
            // The history checks and the certificate-state checks are one call
            // of the record: "check" returns once both have.
            invariants::check_history(term_length, &recordings);
            let mut states = invariants::extract(reporter_only, config.n as usize);
            for edit in plants.edit_states.drain(..) {
                edit(&mut states);
            }
            invariants::check::<P>(config, term_length, input.optimistic_views, states);
            returned("check");
            crate::check_honest_blocks(
                &oracle,
                &participants,
                &(0..config.faults as usize).collect(),
            )
            .await;
        }

        let retention = if plants.default_retention {
            KnobPlan::of(&[]).values.view_retention
        } else {
            plan.values.view_retention
        };
        let metrics = context.encode();
        for (validator, reporter) in &reporters {
            let recorder = reporter.recording();
            let me = recorder.me().expect("an honest engine signs");
            let index = index_of(&participants, validator) as usize;
            let events = planted_history::<P>(
                recorder.audit().events(),
                me,
                &schemes,
                plants.far_vote.contains(&index),
                plants.duplicate_votes.contains(&index),
            );
            let measured = state_bounds::check_with_retention(
                &metrics,
                &state_bounds::Node::public_key(validator),
                &events,
                me,
                term_length,
                input.optimistic_views,
                config.can_finalize(),
                ViewDelta::new(retention),
            );
            probe::note(|observation| {
                observation.retention.push(RetentionRecord {
                    view_retention: retention,
                    limit: measured.retained,
                })
            });
        }
        returned("check_state_bounds");
    });
    probe::last_observation().expect("the run started its record")
}

/// Whether the triage switch is set: [`TRIAGE_ENV`] is `1`.
fn triage_requested() -> bool {
    std::env::var_os(TRIAGE_ENV).is_some_and(|value| value == "1")
}

/// One scenario value of the report: its debug text with no whitespace.
fn compact(value: impl fmt::Debug) -> String {
    format!("{value:?}")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The report of `input`: four lines, each ended by a newline.
///
/// 1. `knobs input: tape=<the schedule in lowercase hex>`
/// 2. `changed: <the names of the knobs that hold their alternative, in table
///    order, separated by spaces>`, or `changed: none`
/// 3. `knobs:` and, for each knob in table order, ` <name>=<value>`
/// 4. `scenario:` and, for each field of the scenario, ` <field>=<value>`: the
///    debug text of the value with no whitespace, and `raw_bytes` in lowercase hex
pub fn describe(input: &FuzzInput) -> String {
    let plan = &input.plan;
    let scenario = &input.scenario;
    let mut text = format!("knobs input: tape={}\n", hex(&scenario.raw_bytes));
    let changed = plan.changed();
    if changed.is_empty() {
        text.push_str("changed: none\n");
    } else {
        let names: Vec<&str> = changed.iter().map(|knob| knob.name()).collect();
        let _ = writeln!(text, "changed: {}", names.join(" "));
    }
    text.push_str("knobs:");
    for knob in Knob::ALL {
        let _ = write!(text, " {}={}", knob.name(), plan.value(knob));
    }
    text.push('\n');
    let fields = [
        ("raw_bytes", hex(&scenario.raw_bytes)),
        ("required_containers", compact(scenario.required_containers)),
        ("term_length", compact(scenario.term_length)),
        ("optimistic_views", compact(scenario.optimistic_views)),
        ("slow_certifiers", compact(scenario.slow_certifiers)),
        ("handoff", compact(scenario.handoff)),
        ("degraded_network", compact(scenario.degraded_network)),
        ("configuration", compact(scenario.configuration)),
        ("partition", compact(&scenario.partition)),
        ("strategy", compact(scenario.strategy)),
        ("mailbox_size", compact(scenario.mailbox_size)),
        ("forwarding", compact(scenario.forwarding)),
        ("certify", compact(scenario.certify)),
        ("block_filter", compact(scenario.block_filter)),
        ("reporting", compact(scenario.reporting)),
    ];
    text.push_str("scenario:");
    for (field, value) in fields {
        let _ = write!(text, " {field}={value}");
    }
    text.push('\n');
    text
}

thread_local! {
    /// The report that the panic hook prints when the current run of [`fuzz`] fails.
    static OWED: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Installs (once per process) a panic hook that prints the report a failing run
/// of [`fuzz`] owes, then calls the previous hook.
fn install_report_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if let Some(report) = OWED.with(|owed| owed.borrow_mut().take()) {
                let mut out = std::io::stdout();
                let _ = out.write_all(report.as_bytes());
                let _ = out.flush();
            }
            previous(info);
        }));
    });
}

/// The entry of the target. It applies the triage switch, then makes the run with
/// no planted fault and no transcript. A run whose plan holds every default (a
/// triage re-run) writes its report to the standard output when it starts; any
/// other run writes it only when it fails, before the failure ends the process.
///
/// In a fuzzing build (`cfg(fuzzing)`), a run that returns leaves no record:
/// [`last_observation`](super::last_observation) then gives `None`, so the run frees
/// what it allocates. In any other build the record stays, as after every run.
pub fn fuzz<P: Simplex<Elector = RoundRobin>>(input: FuzzInput) {
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    let input = if triage_requested() {
        input.with_default_plan()
    } else {
        input
    };
    install_report_hook();
    let report = describe(&input);
    if input.plan.is_default() {
        let mut out = std::io::stdout();
        let _ = out.write_all(report.as_bytes());
        let _ = out.flush();
    } else {
        OWED.with(|owed| *owed.borrow_mut() = Some(report));
    }
    execute::<P>(input, Vec::new(), Stage::Whole, false);
    OWED.with(|owed| owed.borrow_mut().take());
    #[cfg(fuzzing)]
    probe::clear();
}

/// The whole run of `input` with `plants`, recording the transcript. Writes nothing.
/// With no planted fault it differs from the run of [`fuzz`] only in the transcript,
/// which changes no draw, no timer and no check.
pub fn run_planted<P: Simplex<Elector = RoundRobin>>(
    input: FuzzInput,
    plants: Vec<Plant<P>>,
) -> Observation {
    execute::<P>(input, plants, Stage::Whole, true)
}

/// [`run_planted`] with the report of `input` written to `out`: when the run starts
/// if the plan holds every default, otherwise only when the run panics (then the
/// panic goes on).
pub fn run_reported<P: Simplex<Elector = RoundRobin>>(
    input: FuzzInput,
    plants: Vec<Plant<P>>,
    out: &mut impl Write,
) -> Observation {
    let report = describe(&input);
    let early = input.plan.is_default();
    if early {
        out.write_all(report.as_bytes()).expect("write the report");
    }
    match panic::catch_unwind(panic::AssertUnwindSafe(|| run_planted(input, plants))) {
        Ok(observation) => observation,
        Err(payload) => {
            if !early {
                out.write_all(report.as_bytes()).expect("write the report");
            }
            panic::resume_unwind(payload)
        }
    }
}

/// Builds and starts every honest engine of `input`, then stops: no run time and no
/// checks. An engine that refuses its values panics here.
pub fn start_only<P: Simplex<Elector = RoundRobin>>(input: FuzzInput) -> Observation {
    execute::<P>(input, Vec::new(), Stage::Start, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knobs::{baseline_scenario, decode};
    use commonware_consensus_fuzz_core::{
        N4F0C4, N4F3C1, SimplexCertificateMock, fault_log, types::Finalization, utils::SetPartition,
    };
    use commonware_utils::test_rng;
    use rand::{Rng as _, RngExt as _};

    type P = SimplexCertificateMock;

    fn random_inputs(count: usize) -> Vec<Vec<u8>> {
        let mut rng = test_rng();
        (0..count)
            .map(|_| {
                let mut data = vec![0u8; 2 + rng.random_range(0..64usize)];
                rng.fill_bytes(&mut data);
                data
            })
            .collect()
    }

    fn baseline(plan: KnobPlan) -> FuzzInput {
        FuzzInput {
            plan,
            scenario: baseline_scenario(Vec::new()),
        }
    }

    #[test]
    fn old_target_run_at_every_default_is_the_old_target() {
        let defaults = KnobPlan::of(&[]).values.engine();
        for data in random_inputs(12) {
            let scenario = decode(&data).scenario;
            let old =
                crate::run_standard_once::<P>(scenario.clone(), false, true, false, None, None)
                    .expect("valid configuration")
                    .auditor_state;
            assert_eq!(old_target_run::<P>(scenario, defaults), old, "{data:?}");
        }
    }

    #[test]
    fn old_target_run_sees_an_engine_value() {
        let scenario = baseline_scenario(Vec::new());
        let defaults = old_target_run::<P>(scenario.clone(), KnobPlan::of(&[]).values.engine());
        let changed = old_target_run::<P>(
            scenario,
            KnobPlan::of(&[Knob::LeaderTimeout]).values.engine(),
        );
        assert_ne!(defaults, changed);
    }

    #[test]
    fn baseline_finalizes_at_every_default() {
        let observation = run_planted::<P>(baseline(KnobPlan::of(&[])), Vec::new());
        assert!(!observation.finalized.is_empty());
        assert!(
            observation.finalized.iter().all(|&f| f > 0),
            "{observation:?}"
        );
        assert_eq!(observation.checks_returned, CHECKS);
        let ended_at = observation.ended_at.expect("the run reached the checks");
        assert!(ended_at < MAX_SLEEP_DURATION, "{ended_at:?}");
    }

    #[test]
    fn same_input_same_run_and_transcript_changes_nothing() {
        for data in random_inputs(4) {
            let a = run_planted::<P>(decode(&data), Vec::new());
            let b = run_planted::<P>(decode(&data), Vec::new());
            assert_eq!(a, b);
            assert!(a.transcript.is_some_and(|t| t.entries > 0));
            let plain = execute::<P>(decode(&data), Vec::new(), Stage::Whole, false);
            assert_eq!(plain.transcript, None);
            assert_eq!(plain.auditor, a.auditor);
        }
    }

    #[test]
    fn engines_get_the_plan() {
        for knob in Knob::ALL {
            let plan = KnobPlan::of(&[knob]);
            let observation = start_only::<P>(baseline(plan));
            assert_eq!(observation.engines.len(), 3);
            for engine in &observation.engines {
                assert_eq!(engine.values.knobs, plan.values.engine(), "{knob}");
            }
            assert_eq!(observation.ended_at, None);
            assert!(observation.checks_returned.is_empty());
        }
        let all = start_only::<P>(baseline(KnobPlan::of(&Knob::ALL)));
        let default = start_only::<P>(baseline(KnobPlan::of(&[])));
        let names = all.engines[0].values.diff(&default.engines[0].values);
        for name in [
            "leader_timeout",
            "certification_timeout",
            "timeout_retry",
            "skip",
            "fetch_timeout",
            "fetch_retry_delay",
            "view_retention",
            "track_historical_votes",
            "leader_order",
            "leaders",
        ] {
            assert!(names.contains(&name), "{name} in {names:?}");
        }
    }

    #[test]
    fn shuffled_order_differs_in_the_old_cluster() {
        let observation = start_only::<P>(baseline(KnobPlan::of(&[Knob::LeaderOrder])));
        let default = start_only::<P>(baseline(KnobPlan::of(&[])));
        let shuffled = &observation.engines[0].values.leaders;
        let default = &default.engines[0].values.leaders;
        assert!(
            shuffled.iter().zip(default).all(|(a, b)| a != b),
            "{shuffled:?} against {default:?}"
        );
    }

    #[test]
    fn engine_plants_change_one_engine() {
        let plan = KnobPlan::of(&[Knob::TimeoutRetry]);
        let observation = start_only_planted(
            baseline(plan),
            vec![Plant::EngineDefaults(2), Plant::EngineLookahead(3)],
        );
        let [one, two, three] = &observation.engines[..] else {
            panic!("three honest engines");
        };
        // The skip timeout follows the timeout retry.
        assert_eq!(two.values.diff(&one.values), ["timeout_retry", "skip"]);
        assert_eq!(three.values.diff(&one.values), ["lookahead"]);
        let extra = start_only_planted(baseline(plan), vec![Plant::ExtraValue]);
        assert_eq!(extra.engines[0].values.diff(&one.values), ["replay_buffer"]);
    }

    fn start_only_planted(input: FuzzInput, plants: Vec<Plant<P>>) -> Observation {
        execute::<P>(input, plants, Stage::Start, false)
    }

    fn panic_text(run: impl FnOnce() -> Observation) -> String {
        let payload = panic::catch_unwind(panic::AssertUnwindSafe(run)).expect_err("run fails");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_string())
            })
            .unwrap_or_default()
    }

    #[test]
    fn progress_plants() {
        let isolated = run_planted::<P>(baseline(KnobPlan::of(&[])), vec![Plant::Isolate]);
        assert!(isolated.finalized.iter().all(|&f| f == 0));
        assert_eq!(isolated.checks_returned, CHECKS);
        assert_eq!(isolated.ended_at, Some(MAX_SLEEP_DURATION));
        let text = panic_text(|| {
            run_planted::<P>(
                baseline(KnobPlan::of(&[])),
                vec![Plant::Isolate, Plant::ProgressCheck],
            )
        });
        assert!(text.starts_with("no progress"), "{text}");
    }

    #[test]
    fn vote_history_plants() {
        let text =
            panic_text(|| run_planted::<P>(baseline(KnobPlan::of(&[])), vec![Plant::FarVote(1)]));
        assert!(text.starts_with("C6-I1"), "{text}");
        let text = panic_text(|| {
            run_planted::<P>(baseline(KnobPlan::of(&[])), vec![Plant::DuplicateVotes(2)])
        });
        assert!(text.starts_with("C6-I2"), "{text}");
    }

    #[test]
    fn retention_and_order_follow_the_plan() {
        let plan = KnobPlan::of(&[Knob::ViewRetention, Knob::LeaderOrder]);
        let run = run_planted::<P>(baseline(plan), Vec::new());
        assert!(run.retention.iter().all(|r| r.view_retention == 1));
        assert_eq!(run.leaders.as_ref(), Some(&run.engines[0].values.leaders));
        let weak = run_planted::<P>(baseline(plan), vec![Plant::DefaultRetention]);
        assert!(weak.retention.iter().all(|r| r.view_retention == 10));
        let text = panic_text(|| run_planted::<P>(baseline(plan), vec![Plant::DefaultOrder]));
        assert!(text.contains("leader"), "{text}");
        let wrong = last_observation_or_panic();
        assert_ne!(wrong.leaders, run.leaders);
        assert_eq!(
            wrong.checks_returned,
            [
                "check_no_invalid_certificates",
                "check_no_invalid_reports_if_no_faults"
            ]
        );
    }

    #[test]
    fn edit_plants_reach_the_checks() {
        let text = panic_text(|| {
            run_planted::<P>(
                baseline(KnobPlan::of(&[])),
                vec![Plant::EditStates(Box::new(|states| {
                    let (_, _, finalizations) = &mut states[0];
                    if let Some(finalization) = finalizations.values_mut().next() {
                        finalization.payload = [0xaa; 32].into();
                    }
                }))],
            )
        });
        assert!(!text.is_empty());
        let observation = last_observation_or_panic();
        assert_eq!(
            observation.checks_returned,
            [
                "check_no_invalid_certificates",
                "check_no_invalid_reports_if_no_faults",
                "check_recorded_vote_invariants"
            ]
        );
    }

    fn last_observation_or_panic() -> Observation {
        probe::last_observation().expect("a run happened")
    }

    #[test]
    fn report_has_four_lines() {
        let input = decode(&[1, 2, 3]);
        let text = describe(&input);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(text.ends_with('\n'));
        assert_eq!(lines[0], "knobs input: tape=010203");
        assert!(lines[1].starts_with("changed: "));
        assert_eq!(lines[2].split(' ').count(), 1 + Knob::ALL.len());
        assert!(lines[3].starts_with("scenario: raw_bytes=010203 "));
        let rerun = describe(&input.with_default_plan());
        assert!(rerun.lines().nth(1) == Some("changed: none"));
    }

    #[test]
    fn reported_run_writes_at_start_only_for_default_plans() {
        let mut out = Vec::new();
        run_reported::<P>(
            baseline(KnobPlan::of(&[Knob::SkipPolicy])),
            Vec::new(),
            &mut out,
        );
        assert!(out.is_empty());
        run_reported::<P>(baseline(KnobPlan::of(&[])), Vec::new(), &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            describe(&baseline(KnobPlan::of(&[])))
        );
        let mut out = Vec::new();
        let plan = KnobPlan::of(&[Knob::SkipPolicy]);
        let _ = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            run_reported::<P>(baseline(plan), vec![Plant::FarVote(1)], &mut out)
        }));
        assert_eq!(String::from_utf8(out).unwrap(), describe(&baseline(plan)));
    }

    /// Every plan with one or two alternatives, and the plan with all of them.
    fn mixed_plans() -> Vec<KnobPlan> {
        let mut plans = vec![KnobPlan::of(&Knob::ALL)];
        for (i, &a) in Knob::ALL.iter().enumerate() {
            plans.push(KnobPlan::of(&[a]));
            for &b in &Knob::ALL[i + 1..] {
                plans.push(KnobPlan::of(&[a, b]));
            }
        }
        plans
    }

    /// The old target's engine values that are not knobs, taken from the old
    /// target itself: the literals of its engine builder, the pre-existing core
    /// constants and the fields of the scenario.
    fn assert_old_target_values(values: &EngineValues, scenario: &Scenario) {
        const OLD_BUFFER: usize = 1024 * 1024;
        assert_eq!(values.replay_buffer, OLD_BUFFER, "replay_buffer");
        assert_eq!(values.write_buffer, OLD_BUFFER, "write_buffer");
        assert_eq!(values.page_size, PAGE_SIZE.get(), "page_size");
        assert_eq!(
            values.page_cache_size,
            PAGE_CACHE_SIZE.get(),
            "page_cache_size"
        );
        assert_eq!(values.epoch, EPOCH, "epoch");
        assert_eq!(
            values.participants, scenario.configuration.n as usize,
            "participants"
        );
        assert_eq!(values.floor, "genesis", "floor");
        assert_eq!(values.strategy, "sequential", "strategy");
        assert_eq!(
            values.term_length,
            P::effective_term_length(scenario.term_length).get(),
            "term_length"
        );
        assert_eq!(
            values.lookahead,
            scenario.optimistic_views.get(),
            "lookahead"
        );
        assert_eq!(
            values.mailbox_size,
            scenario.mailbox_size.get(),
            "mailbox_size"
        );
        let forwarding = match scenario.forwarding {
            ForwardPolicy::Disabled => "disabled",
            ForwardPolicy::SilentVoters => "silent_voters",
            ForwardPolicy::SilentLeader => "silent_leader",
        };
        assert_eq!(values.forwarding, forwarding, "forwarding");
        assert_eq!(values.certify, format!("{:?}", scenario.certify), "certify");
        assert_eq!(values.handoff, format!("{:?}", scenario.handoff), "handoff");
        assert_eq!(
            values.reporting,
            format!("{:?}", scenario.reporting),
            "reporting"
        );
    }

    #[test]
    fn non_knob_values_are_the_old_target_values_under_every_mixed_plan() {
        let mut scenarios = vec![baseline_scenario(Vec::new())];
        scenarios.extend(random_inputs(3).iter().map(|data| decode(data).scenario));
        for scenario in &scenarios {
            for plan in mixed_plans() {
                let input = FuzzInput {
                    plan,
                    scenario: scenario.clone(),
                };
                let observation = start_only::<P>(input);
                assert!(!observation.engines.is_empty());
                for engine in &observation.engines {
                    assert_eq!(engine.values.knobs, plan.values.engine());
                    assert_old_target_values(&engine.values, scenario);
                }
            }
        }
        let extra = execute::<P>(
            baseline(KnobPlan::of(&Knob::ALL)),
            vec![Plant::ExtraValue],
            Stage::Start,
            false,
        );
        let fault = panic::catch_unwind(|| {
            assert_old_target_values(&extra.engines[0].values, &baseline_scenario(Vec::new()))
        });
        assert!(fault.is_err(), "the extra value must fail the oracle");
    }

    #[test]
    fn every_check_runs_and_bites_under_mixed_plans() {
        for plan in mixed_plans() {
            let run = run_planted::<P>(baseline(plan), Vec::new());
            assert_eq!(run.checks_returned, CHECKS, "{:?}", plan.changed());
        }
        let all = KnobPlan::of(&Knob::ALL);
        let pair = KnobPlan::of(&[Knob::LeaderTimeout, Knob::LeaderOrder]);
        for plan in [all, pair] {
            let text = panic_text(|| run_planted::<P>(baseline(plan), vec![Plant::FarVote(1)]));
            assert!(text.starts_with("C6-I1"), "{text}");
            let text =
                panic_text(|| run_planted::<P>(baseline(plan), vec![Plant::DuplicateVotes(1)]));
            assert!(text.starts_with("C6-I2"), "{text}");
            let text = panic_text(|| run_planted::<P>(baseline(plan), vec![Plant::DefaultOrder]));
            assert!(text.contains("leader"), "{text}");
            let conflicting = Plant::EditStates(Box::new(|states| {
                for (state, byte) in states.iter_mut().zip([0x11u8, 0x22]) {
                    state.2.insert(
                        50,
                        Finalization {
                            payload: [byte; 32].into(),
                            parent: 49,
                            signature_count: Some(3),
                        },
                    );
                }
            }));
            let text = panic_text(|| run_planted::<P>(baseline(plan), vec![conflicting]));
            assert!(text.contains("finalized digest mismatch"), "{text}");
            crate::invariants::install_certificate_probe(true);
            let text = panic_text(|| run_planted::<P>(baseline(plan), Vec::new()));
            let calls = crate::invariants::take_certificate_probe().expect("probe installed");
            assert!(!calls.is_empty());
            assert!(text.contains("invalid certificates"), "{text}");
        }
    }

    /// Set in the child process of [`campaign_failure_writes_the_report`]: `fail`
    /// plants the certificate check, `pass` plants nothing.
    const CHILD_ENV: &str = "KNOBS_RUNNER_TEST_CHILD";

    /// The child side of [`campaign_failure_writes_the_report`]: one campaign run
    /// through [`fuzz`]. Does nothing outside that child process.
    #[test]
    #[ignore = "run in a child process by campaign_failure_writes_the_report"]
    fn campaign_child() {
        let Some(mode) = std::env::var_os(CHILD_ENV) else {
            return;
        };
        if mode == "fail" {
            crate::invariants::install_certificate_probe(true);
        }
        fuzz::<P>(baseline(KnobPlan::of(&[
            Knob::SkipPolicy,
            Knob::FetchTimeout,
        ])));
    }

    fn campaign_child_output(mode: &str, triage: bool) -> std::process::Output {
        let mut command = std::process::Command::new(std::env::current_exe().expect("test binary"));
        command
            .args([
                "knobs::runner::tests::campaign_child",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, mode)
            .env_remove(TRIAGE_ENV);
        if triage {
            command.env(TRIAGE_ENV, "1");
        }
        command.output().expect("run the child")
    }

    #[test]
    fn campaign_failure_writes_the_report() {
        let input = baseline(KnobPlan::of(&[Knob::SkipPolicy, Knob::FetchTimeout]));
        let report = describe(&input);

        let failed = campaign_child_output("fail", false);
        let stdout = String::from_utf8_lossy(&failed.stdout);
        let stderr = String::from_utf8_lossy(&failed.stderr);
        assert!(!failed.status.success(), "the planted run must fail");
        assert!(stdout.contains(&report), "no report in: {stdout}");
        assert!(
            stdout.contains("invalid certificates") || stderr.contains("invalid certificates"),
            "wrong failure: {stderr}"
        );

        let passed = campaign_child_output("pass", false);
        assert!(passed.status.success());
        assert!(!String::from_utf8_lossy(&passed.stdout).contains("knobs input:"));

        let triage = campaign_child_output("pass", true);
        assert!(triage.status.success());
        let defaults = describe(&input.with_default_plan());
        assert!(String::from_utf8_lossy(&triage.stdout).contains(&defaults));
    }

    fn fault_summary_of<T>(run: impl FnOnce() -> T) -> (T, fault_log::Summary) {
        let _armed = fault_log::arm();
        let result = run();
        let summary = fault_log::take().expect("fault summary was armed");
        (result, summary)
    }

    fn with_lead_in<R>(blocks: u64, run: impl FnOnce() -> R) -> R {
        struct Restore(Option<u64>);
        impl Drop for Restore {
            fn drop(&mut self) {
                crate::tests::LEAD_IN.set(self.0);
            }
        }
        let _restore = Restore(crate::tests::LEAD_IN.replace(Some(blocks)));
        run()
    }

    fn heal_event(summary: &fault_log::Summary) -> (Duration, Vec<u64>) {
        summary
            .events
            .iter()
            .find_map(|event| match event {
                fault_log::Event::Heal { at, views, .. } => Some((*at, views.clone())),
                _ => None,
            })
            .expect("summary contains a Heal event")
    }

    #[test]
    fn knobs_runtime_timeout_covers_worst_case_gst_and_tail() {
        let worst = FaultSchedule {
            lead_in_blocks: crate::MAX_LEAD_IN_BLOCKS,
            lead_in_timeout: crate::LEAD_IN_TIMEOUT,
            fault_duration: crate::SIMPLEX_GST_MAX,
        };
        let needed = worst.latest_gst() + MAX_SLEEP_DURATION + progress::DEADLINE_MARGIN;
        let timeout = knobs_runtime_timeout(1, Some(&worst));
        assert!(
            needed <= timeout,
            "worst-case GST budget {needed:?} must fit within runtime timeout {timeout:?}"
        );
        let oversized = FaultSchedule {
            lead_in_blocks: 1,
            lead_in_timeout: Duration::from_secs(500),
            fault_duration: Duration::from_secs(100),
        };
        let oversized_needed =
            oversized.latest_gst() + MAX_SLEEP_DURATION + progress::DEADLINE_MARGIN;
        assert_eq!(knobs_runtime_timeout(1, Some(&oversized)), oversized_needed);
        assert_eq!(knobs_runtime_timeout(1, None), fuzz_runtime_timeout(1, 0));
    }

    #[test]
    fn knobs_tail_wait_skips_withheld_recipient_and_raises_target() {
        let participants = [10u32, 20, 30, 40];
        assert_eq!(
            knobs_tail_wait(5, BlockFilterChoice::None, &participants),
            (5, None)
        );
        assert_eq!(
            knobs_tail_wait(
                5,
                BlockFilterChoice::DropRecipient {
                    view: View::new(10),
                    target_idx: 2,
                },
                &participants,
            ),
            (12, Some(&30))
        );
        assert_eq!(
            knobs_tail_wait(
                10,
                BlockFilterChoice::DropRecipient {
                    view: View::new(2),
                    target_idx: 1,
                },
                &participants,
            ),
            (10, Some(&20))
        );
        assert_eq!(
            knobs_tail_wait(
                5,
                BlockFilterChoice::DropRecipient {
                    view: View::new(u64::MAX),
                    target_idx: 99,
                },
                &participants,
            ),
            (u64::MAX, None)
        );
    }

    #[test]
    fn static_partition_heals_at_gst_under_alternative_knobs() {
        let mut scenario = baseline_scenario(Vec::new());
        scenario.partition = Partition::Static(SetPartition::n4(5));
        let schedule =
            crate::fault_schedule(&scenario, false).expect("static cut has a fault schedule");
        assert_eq!(schedule.lead_in_blocks, 0);
        let input = FuzzInput {
            plan: KnobPlan::of(&[Knob::ViewRetention]),
            scenario,
        };
        let (observation, summary) = fault_summary_of(|| run_planted::<P>(input, Vec::new()));
        assert_eq!(summary.cuts, 1, "{summary:?}");
        assert_eq!(summary.heals, 1, "{summary:?}");
        let (healed_at, pre_heal_views) = heal_event(&summary);
        assert!(
            healed_at >= schedule.fault_duration,
            "healed at {healed_at:?} before fault_duration {:?}",
            schedule.fault_duration
        );
        assert!(
            pre_heal_views.iter().all(|&v| v == 0),
            "expected no pre-heal finalizations under 2-vs-2 cut: {pre_heal_views:?}"
        );
        assert_eq!(observation.finalized.len(), 3);
        assert_eq!(observation.checks_returned, CHECKS);
        assert!(!observation.retention.is_empty());
        assert!(
            observation.retention.iter().all(|r| r.view_retention == 1),
            "{:?}",
            observation.retention
        );
    }

    #[test]
    fn degraded_all_honest_cluster_heals_at_gst() {
        let mut scenario = baseline_scenario(Vec::new());
        scenario.configuration = N4F0C4;
        scenario.degraded_network = true;
        assert!(scenario.degraded_links_active());
        let schedule = crate::fault_schedule(&scenario, false)
            .expect("degraded all-honest scenario has a fault schedule");
        let input = FuzzInput {
            plan: KnobPlan::of(&[Knob::FetchTimeout]),
            scenario,
        };
        let (observation, summary) = fault_summary_of(|| run_planted::<P>(input, Vec::new()));
        assert_eq!(summary.heals, 1, "{summary:?}");
        let (healed_at, _) = heal_event(&summary);
        assert!(
            healed_at >= schedule.fault_duration,
            "healed at {healed_at:?} before fault_duration {:?}",
            schedule.fault_duration
        );
        assert_eq!(observation.engines.len(), 4);
        assert_eq!(observation.checks_returned, CHECKS);
    }

    #[test]
    fn aggressive_timer_plan_heals_and_runs_every_safety_check() {
        let mut scenario = baseline_scenario(Vec::new());
        scenario.partition = Partition::Static(SetPartition::n4(5));
        let input = FuzzInput {
            plan: KnobPlan::of(&[Knob::LeaderTimeout, Knob::CertificationGap]),
            scenario,
        };
        let (observation, summary) = fault_summary_of(|| run_planted::<P>(input, Vec::new()));
        assert_eq!(summary.cuts, 1, "{summary:?}");
        assert_eq!(summary.heals, 1, "{summary:?}");
        assert_eq!(observation.checks_returned, CHECKS);
    }

    #[test]
    fn plant_isolate_stays_isolated_across_gst() {
        let mut scenario = baseline_scenario(Vec::new());
        scenario.partition = Partition::Static(SetPartition::n4(5));
        let input = FuzzInput {
            plan: KnobPlan::of(&[Knob::FetchTimeout]),
            scenario,
        };
        let (isolated, summary) =
            fault_summary_of(|| run_planted::<P>(input.clone(), vec![Plant::Isolate]));
        assert_eq!(summary.heals, 1, "{summary:?}");
        assert!(isolated.finalized.iter().all(|&f| f == 0), "{isolated:?}");
        assert_eq!(isolated.checks_returned, CHECKS);

        let text =
            panic_text(|| run_planted::<P>(input, vec![Plant::Isolate, Plant::ProgressCheck]));
        assert!(text.starts_with("no progress"), "{text}");
    }

    #[test]
    fn fault_free_baseline_has_no_gst_transition() {
        let input = baseline(KnobPlan::of(&[Knob::LeaderTimeout]));
        assert_eq!(crate::fault_schedule(&input.scenario, false), None);
        let (observation, summary) = fault_summary_of(|| run_planted::<P>(input, Vec::new()));
        assert_eq!(summary.cuts, 0, "{summary:?}");
        assert_eq!(summary.heals, 0, "{summary:?}");
        assert_eq!(observation.checks_returned, CHECKS);
    }

    #[test]
    fn invalid_configuration_heals_with_short_safety_tail() {
        let mut scenario = baseline_scenario(Vec::new());
        scenario.configuration = N4F3C1;
        scenario.partition = Partition::Static(SetPartition::n4(5));
        assert!(!scenario.configuration.is_valid());
        let input = FuzzInput {
            plan: KnobPlan::of(&[Knob::ViewRetention]),
            scenario,
        };
        let (observation, summary) = fault_summary_of(|| run_planted::<P>(input, Vec::new()));
        assert_eq!(summary.cuts, 1, "{summary:?}");
        assert_eq!(summary.heals, 1, "{summary:?}");
        let (healed_at, _) = heal_event(&summary);
        let ended_at = observation.ended_at.expect("the run reached the checks");
        assert!(
            ended_at <= healed_at + POST_HEAL_SAFETY_TAIL + Duration::from_secs(1),
            "healed at {healed_at:?}, ended at {ended_at:?}"
        );
        assert_eq!(observation.checks_returned, ["check_state_bounds"]);
    }

    #[test]
    fn phased_knobs_runs_are_reproducible() {
        let plan = KnobPlan::of(&[Knob::ViewRetention]);
        let static_cut = {
            let mut scenario = baseline_scenario(vec![0x11, 0x22, 0x33]);
            scenario.partition = Partition::Static(SetPartition::n4(5));
            FuzzInput { plan, scenario }
        };
        let adaptive_cut = {
            let mut scenario = baseline_scenario(vec![0x44, 0x55, 0x66]);
            scenario.partition = Partition::Adaptive(Vec::new());
            FuzzInput { plan, scenario }
        };
        let degraded = {
            let mut scenario = baseline_scenario(vec![0x77, 0x88, 0x99]);
            scenario.degraded_network = true;
            FuzzInput { plan, scenario }
        };
        let drop_with_cut = {
            let mut scenario = baseline_scenario(vec![0xaa, 0xbb, 0xcc]);
            scenario.partition = Partition::Static(SetPartition::n4(5));
            scenario.block_filter = BlockFilterChoice::DropRecipient {
                view: View::new(1),
                target_idx: 1,
            };
            FuzzInput { plan, scenario }
        };

        for lead_in in [0, 2] {
            with_lead_in(lead_in, || {
                for (label, input) in [
                    ("static cut", &static_cut),
                    ("adaptive cut", &adaptive_cut),
                    ("degraded", &degraded),
                    ("drop recipient + cut", &drop_with_cut),
                ] {
                    let schedule = crate::fault_schedule(&input.scenario, false)
                        .expect("faulted scenario has a schedule");
                    assert_eq!(schedule.lead_in_blocks, lead_in, "{label}");
                    let a = run_planted::<P>(input.clone(), Vec::new());
                    let b = run_planted::<P>(input.clone(), Vec::new());
                    assert_eq!(a, b, "{label} lead_in={lead_in}");
                    assert!(
                        a.transcript.is_some_and(|t| t.entries > 0),
                        "{label} lead_in={lead_in}"
                    );
                }
            });
        }
    }
}
