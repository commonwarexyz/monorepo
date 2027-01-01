//! Application and Marshal adapters plus validator, network, engine, and
//! liveness setup for the end-to-end Twins backend.

use super::{
    super::{
        ENGINE_CERTIFICATE, ENGINE_RESOLVER, ENGINE_VOTE, MAX_REQUIRED,
        app::{
            AlwaysAcceptBlockBuilderApp, ApplicationChoice, BlockContextRegistry, DeliveryReporter,
            FaultyConfig, NodeRole, SelectedBlockBuilderApp,
        },
        cache_pressure::{Pressure, PressureBuffer},
        channel_cut,
        finalized_log::{FinalizedLog, LoggedBlocks, LoggedCertificates},
        hetero::PhaseVerifyDelay,
        invariants::Liveness,
        knobs,
        processed_tap::{ProcessedTap, TappedContext},
        runner::{heal_mode, report_unmeasured},
    },
    B, Ctx, PublicKeyOf, SchemeOf,
};
use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_consensus::{
    Automaton, Block, CertifiableAutomaton, CertifiableBlock, Handoff, Relay, Reporter,
    simplex::{
        Engine, Floor, Plan, config,
        elector::Config as ElectorConfig,
        marshal::{
            Config, Start, Update,
            core::{Actor, Buffer, Mailbox},
            mocks::{
                application::Application,
                harness::{BLOCKS_PER_EPOCH, LINK, PAGE_CACHE_SIZE, PAGE_SIZE, TEST_QUOTA},
            },
            resolver::{handler, p2p as resolver},
            standard::{Deferred, Inline, Standard},
        },
        types::{Activity, Context as SimplexContext, Finalization},
    },
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    EngineSettings, NetworkChannels,
    channel_cut::Channel as CutChannel,
    clog,
    continuation::{MAX_MESSAGE, MarshalChannel, ReplicaTap, marshal_gate, tap_blocker},
    gray_failure, ingress,
    knobs::KnobPlan,
    late_timers::{self, LateTimerContext},
    network::{WedgeChannel, WedgeNode, WedgeReceiver},
    progress::{self, Phase, Watch},
    reach, rollback,
    simplex::Simplex,
    sizes, slow, state_bounds,
    storage_io::{self, StorageFaultContext},
    storage_latency::StorageLatencyContext,
    yielding_sync::YieldingSyncContext,
};
use commonware_cryptography::{
    Digest, Digested, Hasher as _, Sha256,
    certificate::{ConstantProvider, UnboundedCodec as _},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::{
    Blocker, Receiver, Sender,
    simulated::{Config as NetworkConfig, Network as SimulatedNetwork, Oracle},
};
use commonware_parallel::Sequential;
use commonware_resolver::TargetedResolver;
use commonware_runtime::{
    Clock, Handle, Metrics as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_storage::archive::immutable;
use commonware_utils::{Array, NZU8, NZU32, NZU64, NZUsize, NonZeroDuration, channel::oneshot};
use std::{
    fmt::{self, Write as _},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};

pub const DEFAULT_MAX_PENDING_ACKS: NonZeroUsize = NZUsize!(64);
/// Digests each peer's deque of an honest replica's buffered engine holds; a block
/// stays cached while some peer's deque holds it.
pub(crate) const DEQUE_SIZE: usize = 10;
pub(crate) const POLL: Duration = Duration::from_millis(50);
/// Marshal Twins' budget includes its scripted prefix and slower links.
const MARSHAL_TWINS_LIVENESS_WINDOW: Duration = Duration::from_secs(360);
const LEADER_TIMEOUT_MILLIS: u64 = 1_000;
const CERTIFICATION_TIMEOUT_MILLIS: u64 = 2_000;
const ATTACK_TIMING_MARGIN_MILLIS: u64 = 250;
const LEADER_TIMEOUT: Duration = Duration::from_millis(LEADER_TIMEOUT_MILLIS);
const CERTIFICATION_TIMEOUT: Duration = Duration::from_millis(CERTIFICATION_TIMEOUT_MILLIS);
/// How long a simplex engine of this stack waits for a fetch answer.
pub(crate) const FETCH_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a simplex engine of this stack waits before it retries a fetch.
pub(crate) const FETCH_RETRY_DELAY: Duration = Duration::from_millis(100);

// An engine under the default knobs runs at the timers of this stack.
const _: () = {
    let knobs = KnobPlan::DEFAULT;
    assert!(knobs.leader_timeout().as_millis() == LEADER_TIMEOUT.as_millis());
    assert!(knobs.certification_timeout().as_millis() == CERTIFICATION_TIMEOUT.as_millis());
    assert!(knobs.fetch_timeout().as_millis() == FETCH_TIMEOUT.as_millis());
    assert!(knobs.fetch_retry_delay().as_millis() == FETCH_RETRY_DELAY.as_millis());
};
// The slow validator must time out in the precursor view, then finish early
// enough to vote for the good header in the attack view.
pub(crate) const ATTACK_SLOW_VERIFY_DELAY: Duration =
    Duration::from_millis(CERTIFICATION_TIMEOUT_MILLIS + ATTACK_TIMING_MARGIN_MILLIS);
// The victim must remain uncertified while the attack-view header is checked.
pub(crate) const ATTACK_VICTIM_VERIFY_DELAY: Duration = Duration::from_millis(
    CERTIFICATION_TIMEOUT_MILLIS + LEADER_TIMEOUT_MILLIS + ATTACK_TIMING_MARGIN_MILLIS,
);

pub trait TwinsBlockBuilder<P: Simplex>:
    commonware_consensus::Application<
        deterministic::Context,
        Verifier = SchemeOf<P>,
        Context = Ctx<P>,
        Block = B<P>,
        Input = (),
    > + Reporter<Activity = Update<B<P>>>
{
    /// An honest node's application; `handoff` is the decision every handoff
    /// candidate is answered under.
    fn create(
        choice: ApplicationChoice,
        config: FaultyConfig,
        verification_delay: Option<(View, Duration)>,
        block_contexts: BlockContextRegistry<Ctx<P>>,
        reporter: DeliveryReporter<B<P>>,
        handoff: Handoff<()>,
    ) -> Self;

    /// Walk `depth` ancestors past the parent on every propose and verify.
    fn with_ancestry_depth(self, depth: u8) -> Self;

    /// Sleep `phase_delay` before verifying, while it is not lifted.
    fn with_phase_delay(self, phase_delay: Option<PhaseVerifyDelay>) -> Self;

    fn rejects(choice: ApplicationChoice, config: FaultyConfig, context: &Ctx<P>) -> bool;

    /// Whether this application, selected by `choice` and configured by
    /// `config`, rejects every block it verifies at `round`.
    fn rejects_round(choice: ApplicationChoice, config: FaultyConfig, round: Round) -> bool;
}

impl<P: Simplex> TwinsBlockBuilder<P> for AlwaysAcceptBlockBuilderApp<Ctx<P>, SchemeOf<P>> {
    fn create(
        _choice: ApplicationChoice,
        _config: FaultyConfig,
        verification_delay: Option<(View, Duration)>,
        block_contexts: BlockContextRegistry<Ctx<P>>,
        reporter: DeliveryReporter<B<P>>,
        handoff: Handoff<()>,
    ) -> Self {
        Self::new(NodeRole::Honest, handoff, verification_delay)
            .with_block_contexts(block_contexts)
            .with_reporter(reporter)
    }

    fn with_ancestry_depth(self, depth: u8) -> Self {
        Self::with_ancestry_depth(self, depth)
    }

    fn with_phase_delay(self, phase_delay: Option<PhaseVerifyDelay>) -> Self {
        Self::with_phase_delay(self, phase_delay)
    }

    fn rejects(_choice: ApplicationChoice, _config: FaultyConfig, _context: &Ctx<P>) -> bool {
        false
    }

    fn rejects_round(_choice: ApplicationChoice, _config: FaultyConfig, _round: Round) -> bool {
        false
    }
}

impl<P: Simplex> TwinsBlockBuilder<P> for SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>> {
    fn create(
        choice: ApplicationChoice,
        config: FaultyConfig,
        verification_delay: Option<(View, Duration)>,
        block_contexts: BlockContextRegistry<Ctx<P>>,
        reporter: DeliveryReporter<B<P>>,
        handoff: Handoff<()>,
    ) -> Self {
        Self::new(
            NodeRole::Honest,
            choice,
            config,
            verification_delay,
            handoff,
        )
        .with_block_contexts(block_contexts)
        .with_reporter(reporter)
    }

    fn with_ancestry_depth(self, depth: u8) -> Self {
        Self::with_ancestry_depth(self, depth)
    }

    fn with_phase_delay(self, phase_delay: Option<PhaseVerifyDelay>) -> Self {
        Self::with_phase_delay(self, phase_delay)
    }

    fn rejects(choice: ApplicationChoice, config: FaultyConfig, context: &Ctx<P>) -> bool {
        Self::rejects(choice, config, context)
    }

    fn rejects_round(choice: ApplicationChoice, config: FaultyConfig, round: Round) -> bool {
        choice.rejects(config, &round)
    }
}

/// Instantiates the standard marshal wrapper used as the Simplex automaton, relay, and
/// reporter.
pub trait TwinsMarshal<P: Simplex, A: TwinsBlockBuilder<P>> {
    type Wrapper: CertifiableAutomaton<Context = Ctx<P>, Digest = Sha256Digest>
        + Relay<Digest = Sha256Digest, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>
        + Reporter<Activity = Activity<SchemeOf<P>, Sha256Digest>>;

    fn create(
        choice: MarshalChoice,
        context: &deterministic::Context,
        application: A,
        mailbox: Mailbox<SchemeOf<P>, Standard<B<P>>>,
    ) -> Self::Wrapper;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MarshalChoice {
    Deferred,
    Inline,
}

impl fmt::Display for MarshalChoice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deferred => formatter.write_str("deferred"),
            Self::Inline => formatter.write_str("inline"),
        }
    }
}

pub struct DeferredMarshal;

impl<P: Simplex, A: TwinsBlockBuilder<P>> TwinsMarshal<P, A> for DeferredMarshal {
    type Wrapper = Deferred<deterministic::Context, SchemeOf<P>, A, B<P>, FixedEpocher>;

    fn create(
        _choice: MarshalChoice,
        context: &deterministic::Context,
        application: A,
        mailbox: Mailbox<SchemeOf<P>, Standard<B<P>>>,
    ) -> Self::Wrapper {
        Deferred::new(
            context.child("deferred"),
            application,
            mailbox,
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        )
    }
}

pub struct InlineMarshal;

impl<P: Simplex, A: TwinsBlockBuilder<P>> TwinsMarshal<P, A> for InlineMarshal {
    type Wrapper = Inline<deterministic::Context, SchemeOf<P>, A, B<P>, FixedEpocher>;

    fn create(
        _choice: MarshalChoice,
        context: &deterministic::Context,
        application: A,
        mailbox: Mailbox<SchemeOf<P>, Standard<B<P>>>,
    ) -> Self::Wrapper {
        Inline::new(
            context.child("inline"),
            application,
            mailbox,
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        )
    }
}

pub(crate) struct SelectedMarshal;

pub(crate) enum SelectedMarshalWrapper<P: Simplex, A: TwinsBlockBuilder<P>> {
    Deferred(Deferred<deterministic::Context, SchemeOf<P>, A, B<P>, FixedEpocher>),
    Inline(Inline<deterministic::Context, SchemeOf<P>, A, B<P>, FixedEpocher>),
}

impl<P: Simplex, A: TwinsBlockBuilder<P>> Clone for SelectedMarshalWrapper<P, A> {
    fn clone(&self) -> Self {
        match self {
            Self::Deferred(wrapper) => Self::Deferred(wrapper.clone()),
            Self::Inline(wrapper) => Self::Inline(wrapper.clone()),
        }
    }
}

impl<P: Simplex, A: TwinsBlockBuilder<P>> Automaton for SelectedMarshalWrapper<P, A> {
    type Context = Ctx<P>;
    type Digest = Sha256Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        match self {
            Self::Deferred(wrapper) => wrapper.propose(context).await,
            Self::Inline(wrapper) => wrapper.propose(context).await,
        }
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        digest: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        match self {
            Self::Deferred(wrapper) => wrapper.verify(context, digest).await,
            Self::Inline(wrapper) => wrapper.verify(context, digest).await,
        }
    }
}

impl<P: Simplex, A: TwinsBlockBuilder<P>> CertifiableAutomaton for SelectedMarshalWrapper<P, A> {
    async fn prepare(
        &mut self,
        context: Self::Context,
    ) -> oneshot::Receiver<Handoff<Self::Digest>> {
        match self {
            Self::Deferred(wrapper) => wrapper.prepare(context).await,
            Self::Inline(wrapper) => wrapper.prepare(context).await,
        }
    }

    async fn certify(&mut self, round: Round, digest: Self::Digest) -> oneshot::Receiver<bool> {
        match self {
            Self::Deferred(wrapper) => wrapper.certify(round, digest).await,
            Self::Inline(wrapper) => wrapper.certify(round, digest).await,
        }
    }
}

impl<P: Simplex, A: TwinsBlockBuilder<P>> Relay for SelectedMarshalWrapper<P, A> {
    type Digest = Sha256Digest;
    type Name = PublicKeyOf<P>;
    type Plan = Plan<PublicKeyOf<P>>;

    fn broadcast(&mut self, digest: Self::Digest, plan: Self::Plan) -> Feedback {
        match self {
            Self::Deferred(wrapper) => wrapper.broadcast(digest, plan),
            Self::Inline(wrapper) => wrapper.broadcast(digest, plan),
        }
    }
}

impl<P: Simplex, A: TwinsBlockBuilder<P>> Reporter for SelectedMarshalWrapper<P, A> {
    type Activity = Activity<SchemeOf<P>, Sha256Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match self {
            Self::Deferred(wrapper) => wrapper.report(activity),
            Self::Inline(wrapper) => wrapper.report(activity),
        }
    }
}

impl<P: Simplex, A: TwinsBlockBuilder<P>> TwinsMarshal<P, A> for SelectedMarshal {
    type Wrapper = SelectedMarshalWrapper<P, A>;

    fn create(
        choice: MarshalChoice,
        context: &deterministic::Context,
        application: A,
        mailbox: Mailbox<SchemeOf<P>, Standard<B<P>>>,
    ) -> Self::Wrapper {
        match choice {
            MarshalChoice::Deferred => Self::Wrapper::Deferred(Deferred::new(
                context.child("deferred"),
                application,
                mailbox,
                FixedEpocher::new(BLOCKS_PER_EPOCH),
            )),
            MarshalChoice::Inline => Self::Wrapper::Inline(Inline::new(
                context.child("inline"),
                application,
                mailbox,
                FixedEpocher::new(BLOCKS_PER_EPOCH),
            )),
        }
    }
}

/// The runtime of every storage-owning part of a node: its durability operations
/// wait [`commonware_consensus_fuzz_core::yielding_sync::turns`] turns, zero
/// outside a crash run, and the crash
/// victim's fail as its storage plan says ([`storage_io::wrap_context`]).
type StorageContext =
    StorageFaultContext<StorageLatencyContext<YieldingSyncContext<deterministic::Context>>>;
/// The runtime of the marshal actor: a [`StorageContext`] whose
/// processed-height gauge a [`ProcessedTap`] keeps.
type ActorContext = StorageFaultContext<
    StorageLatencyContext<YieldingSyncContext<TappedContext<deterministic::Context>>>,
>;
/// The marshal's finalization store, recording its writes into a
/// [`FinalizedLog`].
type Finalizations<P> = LoggedCertificates<
    immutable::Archive<StorageContext, Sha256Digest, Finalization<SchemeOf<P>, Sha256Digest>>,
>;
/// The marshal's finalized-block store, recording its writes into a
/// [`FinalizedLog`].
type FinalizedBlocks<P> = LoggedBlocks<immutable::Archive<StorageContext, Sha256Digest, Arc<B<P>>>>;
type MarshalActor<P> = Actor<
    ActorContext,
    Standard<B<P>>,
    ConstantProvider<SchemeOf<P>, Epoch>,
    Finalizations<P>,
    FinalizedBlocks<P>,
    FixedEpocher,
    Sequential,
>;
type MarshalResolver<P> = (
    handler::Receiver<Sha256Digest>,
    resolver::Mailbox<Sha256Digest, PublicKeyOf<P>>,
);

pub struct Validator<P: Simplex> {
    pub mailbox: Mailbox<SchemeOf<P>, Standard<B<P>>>,
    pub application: Application<B<P>>,
    actor: Option<MarshalActor<P>>,
    pub buffer: buffered::Mailbox<PublicKeyOf<P>, B<P>>,
    /// Delivery plan of this replica's block buffer; it has no plan unless a
    /// block-dissemination leader publishes one.
    pub(crate) pressure: Pressure<P>,
    resolver: Option<MarshalResolver<P>>,
    /// The height the marshal dispatches first, as it recovered its storage: one
    /// above its processed height, or 0 when it has processed nothing.
    pub(crate) dispatch_from: Height,
    /// The processed height its actor records, also after the actor ends.
    pub(crate) processed: ProcessedTap,
    /// The task of its block buffer's broadcast engine.
    pub(crate) broadcast: Handle<()>,
}

impl<P: Simplex> Validator<P> {
    /// Starts the marshal actor; returns its task.
    pub(crate) fn start(&mut self, reporter: impl Reporter<Activity = Update<B<P>>>) -> Handle<()> {
        let actor = self
            .actor
            .take()
            .expect("marshal actor must be started exactly once");
        let resolver = self
            .resolver
            .take()
            .expect("marshal resolver must be installed before actor startup");
        actor.start(
            reporter,
            PressureBuffer::new(self.buffer.clone(), self.pressure.clone()),
            resolver,
        )
    }

    /// Removes the installed resolver so a caller can wrap it (for example in an
    /// observing adapter) before starting the actor with [`Self::start_with_buffer`].
    pub fn take_resolver(&mut self) -> MarshalResolver<P> {
        self.resolver
            .take()
            .expect("marshal resolver must be installed before actor startup")
    }

    /// Starts the actor with a caller-supplied resolver (for example one wrapping
    /// the real resolver taken via [`Self::take_resolver`]) and broadcast buffer
    /// (for example a recording wrapper around the real buffer), so a scenario can
    /// observe the fetches and blocks the marshal issues. The `handler::Receiver`
    /// half of the resolver tuple must be the one the real resolver engine feeds.
    pub fn start_with_buffer<R, Buf>(
        &mut self,
        reporter: impl Reporter<Activity = Update<B<P>>>,
        resolver: (handler::Receiver<Sha256Digest>, R),
        buffer: Buf,
    ) where
        R: TargetedResolver<
                Key = handler::Key<Sha256Digest>,
                Subscriber = handler::Annotation,
                Name = PublicKeyOf<P>,
            >,
        Buf: Buffer<Standard<B<P>>, Name = PublicKeyOf<P>>,
    {
        let actor = self
            .actor
            .take()
            .expect("marshal actor must be started exactly once");
        actor.start(reporter, buffer, resolver);
    }
}

pub fn genesis_block<P: Simplex>(leader: PublicKeyOf<P>) -> B<P> {
    let parent = Sha256::hash(&[b""]);
    let context = Ctx::<P> {
        round: Round::new(Epoch::zero(), View::zero()),
        leader,
        parent: (View::zero(), parent),
    };
    B::<P>::new::<Sha256>(context, parent, Height::zero(), 0)
}

pub async fn setup_network<P: Simplex>(
    context: deterministic::Context,
    participants: Vec<PublicKeyOf<P>>,
) -> Oracle<PublicKeyOf<P>, deterministic::Context> {
    let clogs = clog::armed().then(|| context.child("clogs"));
    ingress::forget_arrivals();
    channel_cut::attach(&context, &participants);
    let (network, oracle) = SimulatedNetwork::new_with_peers(
        context,
        NetworkConfig {
            max_size: MAX_MESSAGE,
            // The Twins scenario owns connectivity; protocol-level blocking
            // must not rewrite its topology.
            max_peers_per_set: NZUsize!(participants.len()),
            disconnect_on_block: false,
            tracked_peer_sets: NZUsize!(1),
        },
        participants.clone(),
    )
    .await;
    network.start();
    if let Some(clogs) = &clogs {
        clog::attach(clogs, &participants);
    }
    gray_failure::attach::<PublicKeyOf<P>>();
    rollback::attach::<PublicKeyOf<P>>();
    slow::attach(&slow::MARSHAL_CLASSES);
    oracle
}

/// Links every directed pair of `participants` with [`LINK`], through
/// [`slow::link`].
pub(crate) async fn setup_network_links<P: Simplex>(
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
) {
    for (sender_idx, sender) in participants.iter().enumerate() {
        for (receiver_idx, receiver) in participants.iter().enumerate() {
            if sender == receiver {
                continue;
            }
            let _ = oracle
                .add_link(
                    sender.clone(),
                    receiver.clone(),
                    slow::link(sender_idx, receiver_idx, &LINK),
                )
                .await;
        }
    }
}

/// `resolver` overrides the marshal backfill resolver: `None` registers the
/// backfill channel and builds the standard P2P resolver here; `Some` uses a
/// caller-built pair (the caller has already registered the backfill channel,
/// and the wedge does not apply to it). The marshal's finalized stores record
/// their writes into `log`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn setup_validator<P: Simplex>(
    context: deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    validator: PublicKeyOf<P>,
    provider: ConstantProvider<SchemeOf<P>, Epoch>,
    start: Start<SchemeOf<P>, Sha256Digest, Digested<B<P>>>,
    resolver: Option<MarshalResolver<P>>,
    max_pending_acks: NonZeroUsize,
    wedge: Option<WedgeNode<SchemeOf<P>, Sha256Digest>>,
    log: &FinalizedLog,
) -> Validator<P> {
    setup_validator_tapped::<P>(
        context,
        oracle,
        validator,
        provider,
        start,
        resolver,
        max_pending_acks,
        wedge,
        None,
        None,
        Duration::ZERO,
        log,
        None,
    )
    .await
}

/// Acknowledges the deliveries of `application` on a child of `context`: each one
/// at once with a zero `ack_delay`, otherwise as a slow application that
/// acknowledges one pending delivery per `ack_delay`.
pub(crate) fn spawn_acknowledger<Bk: Block>(
    context: &deterministic::Context,
    application: &Application<Bk>,
    ack_delay: Duration,
) {
    let acknowledger = application.clone();
    // A restarted node's sink still holds what the crash left unacknowledged.
    #[cfg(test)]
    let gate = super::super::storage_io::seams::take_ack_gate()
        .map(|gate| (gate, application.pending_ack_heights().len()));
    context
        .child("acknowledger")
        .spawn(move |context| async move {
            #[cfg(test)]
            if let Some((gate, stale)) = gate {
                use super::super::storage_io::seams;
                let _ = gate.first.await;
                seams::note_held(acknowledger.pending_ack_heights().len(), stale);
                for _ in 0..stale {
                    seams::note_taken(acknowledger.acknowledged().await);
                }
                let height = acknowledger.acknowledged().await;
                gate.fail.arm(height);
                seams::note_taken(height);
                let _ = gate.rest.await;
                loop {
                    seams::note_taken(acknowledger.acknowledged().await);
                }
            }
            if ack_delay.is_zero() {
                loop {
                    acknowledger.acknowledged().await;
                }
            }
            loop {
                if acknowledger.pending_ack_heights().is_empty() {
                    context.sleep(POLL).await;
                    continue;
                }
                context.sleep(ack_delay).await;
                acknowledger.acknowledge_next();
            }
        });
}

/// [setup_validator] with the backfill and broadcast receivers behind honest replica
/// `tap`'s marshal gate (below the wedge) and the backfill resolver's blocker recorded
/// by it. Without a tap the wrappers only forward. A caller-built `resolver` is used
/// as given. A restart passes the node's `application`, so that its sink keeps every
/// delivery; without one the node gets a new sink. With a zero `ack_delay` the sink
/// acknowledges each delivery at once; otherwise it is a slow application that
/// acknowledges one pending delivery per `ack_delay`. The marshal's finalized
/// stores record their writes into `log`. Its stores are under `prefix`, else
/// under the validator's own Marshal prefix.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn setup_validator_tapped<P: Simplex>(
    context: deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    validator: PublicKeyOf<P>,
    provider: ConstantProvider<SchemeOf<P>, Epoch>,
    start: Start<SchemeOf<P>, Sha256Digest, Digested<B<P>>>,
    resolver: Option<MarshalResolver<P>>,
    max_pending_acks: NonZeroUsize,
    wedge: Option<WedgeNode<SchemeOf<P>, Sha256Digest>>,
    tap: Option<&Arc<ReplicaTap<P>>>,
    application: Option<Application<B<P>>>,
    ack_delay: Duration,
    log: &FinalizedLog,
    prefix: Option<String>,
) -> Validator<P> {
    let application = application.unwrap_or_else(Application::<B<P>>::manual_ack);
    spawn_acknowledger(&context, &application, ack_delay);
    let config = Config {
        provider: provider.clone(),
        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
        start,
        mailbox_size: sizes::mailbox(NZUsize!(100)),
        view_retention: ViewDelta::new(10),
        max_repair: sizes::max_repair(NZUsize!(10)),
        max_pending_acks,
        block_codec_config: (),
        partition_prefix: prefix
            .unwrap_or_else(|| super::super::storage_io::marshal_prefix(&validator)),
        prunable_items_per_section: sizes::items_per_section(NZU64!(10)),
        replay_buffer: NZUsize!(1024),
        key_write_buffer: NZUsize!(1024),
        value_write_buffer: NZUsize!(1024),
        page_cache: CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE)),
        strategy: Sequential,
    };
    let control = oracle.control(validator.clone());
    let resolver = match resolver {
        Some(resolver) => resolver,
        None => {
            let (backfill_sender, backfill_receiver) =
                control.register(1, TEST_QUOTA).await.unwrap();
            let backfill_receiver = channel_cut::wrap(
                &validator,
                CutChannel::MarshalBackfill,
                clog::wrap(&context, &validator, backfill_receiver),
            );
            let backfill = (
                backfill_sender,
                WedgeReceiver::<SchemeOf<P>, Sha256Digest, B<P>, _>::new(
                    marshal_gate(tap, backfill_receiver, MarshalChannel::Backfill),
                    wedge.clone(),
                    WedgeChannel::MarshalBackfill,
                ),
            );
            let production = knobs::armed().production;
            resolver::init(
                context.child("resolver"),
                knobs::resolver_config(resolver::Config {
                    name: validator.clone(),
                    peer_provider: oracle.manager(),
                    blocker: tap_blocker(tap, oracle.control(validator.clone())),
                    mailbox_size: config.mailbox_size,
                    fetch_timeout: NonZeroDuration::new_panic(production.fetch_timeout()),
                    fetch_retry_delay: production.fetch_retry_delay(),
                    priority_requests: production.priority_requests(),
                    priority_responses: production.priority_responses(),
                }),
                backfill,
            )
        }
    };

    let (broadcast_engine, buffer) = buffered::Engine::new(
        context.child("broadcast"),
        buffered::Config {
            name: validator.clone(),
            mailbox_size: config.mailbox_size,
            deque_size: DEQUE_SIZE,
            priority: false,
            codec_config: (),
            peer_provider: oracle.manager(),
            blocker: tap_blocker(tap, oracle.control(validator.clone())),
            strategy: Sequential,
        },
    );
    let (broadcast_sender, broadcast_receiver) = control.register(2, TEST_QUOTA).await.unwrap();
    let broadcast_receiver = channel_cut::wrap(
        &validator,
        CutChannel::BlockRelay,
        clog::wrap(&context, &validator, broadcast_receiver),
    );
    let (pressure, broadcast_receiver) =
        Pressure::<P>::new(WedgeReceiver::<SchemeOf<P>, Sha256Digest, B<P>, _>::new(
            marshal_gate(tap, broadcast_receiver, MarshalChannel::Broadcast),
            wedge,
            WedgeChannel::MarshalBroadcast,
        ));
    let broadcast = broadcast_engine.start((
        broadcast_sender,
        ingress::counted(&validator, broadcast_receiver),
    ));

    let finalizations_by_height = immutable::Archive::init(
        storage_io::wrap_context(
            context.child("finalizations_by_height"),
            &config.partition_prefix,
        ),
        immutable::Config {
            metadata_partition: format!(
                "{}-finalizations-by-height-metadata",
                config.partition_prefix
            ),
            freezer_table_partition: format!(
                "{}-finalizations-by-height-freezer-table",
                config.partition_prefix
            ),
            freezer_table_initial_size: 64,
            freezer_table_resize_frequency: NZU8!(10),
            freezer_table_resize_chunk_size: NZU32!(10),
            freezer_key_partition: format!(
                "{}-finalizations-by-height-freezer-key",
                config.partition_prefix
            ),
            freezer_key_page_cache: config.page_cache.clone(),
            freezer_value_partition: format!(
                "{}-finalizations-by-height-freezer-value",
                config.partition_prefix
            ),
            freezer_value_target_size: 1024,
            freezer_value_compression: None,
            ordinal_partition: format!(
                "{}-finalizations-by-height-ordinal",
                config.partition_prefix
            ),
            items_per_section: sizes::items_per_section(NZU64!(10)),
            codec_config: SchemeOf::<P>::certificate_codec_config_unbounded(),
            replay_buffer: config.replay_buffer,
            freezer_key_write_buffer: config.key_write_buffer,
            freezer_value_write_buffer: config.value_write_buffer,
            ordinal_write_buffer: config.key_write_buffer,
        },
    )
    .await
    .expect("failed to initialize finalizations by height archive");
    let finalized_blocks = immutable::Archive::init(
        storage_io::wrap_context(context.child("finalized_blocks"), &config.partition_prefix),
        immutable::Config {
            metadata_partition: format!("{}-finalized-blocks-metadata", config.partition_prefix),
            freezer_table_partition: format!(
                "{}-finalized-blocks-freezer-table",
                config.partition_prefix
            ),
            freezer_table_initial_size: 64,
            freezer_table_resize_frequency: NZU8!(10),
            freezer_table_resize_chunk_size: NZU32!(10),
            freezer_key_partition: format!(
                "{}-finalized-blocks-freezer-key",
                config.partition_prefix
            ),
            freezer_key_page_cache: config.page_cache.clone(),
            freezer_value_partition: format!(
                "{}-finalized-blocks-freezer-value",
                config.partition_prefix
            ),
            freezer_value_target_size: 1024,
            freezer_value_compression: None,
            ordinal_partition: format!("{}-finalized-blocks-ordinal", config.partition_prefix),
            items_per_section: sizes::items_per_section(NZU64!(10)),
            codec_config: config.block_codec_config,
            replay_buffer: config.replay_buffer,
            freezer_key_write_buffer: config.key_write_buffer,
            freezer_value_write_buffer: config.value_write_buffer,
            ordinal_write_buffer: config.key_write_buffer,
        },
    )
    .await
    .expect("failed to initialize finalized blocks archive");

    let processed = ProcessedTap::default();
    let (actor, mailbox, floor) = Actor::init(
        storage_io::wrap_context(
            TappedContext::new(context.child("actor"), processed.clone()),
            &config.partition_prefix,
        ),
        log.certificates(finalizations_by_height, provider),
        log.blocks(finalized_blocks),
        config,
    )
    .await;
    Validator {
        mailbox,
        application,
        actor: Some(actor),
        buffer,
        pressure,
        resolver: Some(resolver),
        dispatch_from: floor
            .processed()
            .map_or(Height::zero(), |processed| processed.height().next()),
        processed,
        broadcast,
    }
}

pub async fn register_engine_networks<P: Simplex>(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    validator: PublicKeyOf<P>,
) -> NetworkChannels<PublicKeyOf<P>> {
    let control = oracle.control(validator.clone());
    let wrap = |(sender, receiver)| (sender, clog::wrap(context, &validator, receiver));
    let vote = wrap(control.register(ENGINE_VOTE, TEST_QUOTA).await.unwrap());
    let certificate = wrap(
        control
            .register(ENGINE_CERTIFICATE, TEST_QUOTA)
            .await
            .unwrap(),
    );
    let resolver = wrap(control.register(ENGINE_RESOLVER, TEST_QUOTA).await.unwrap());
    (vote, certificate, resolver)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn start_engine<P: Simplex, EC, A, R>(
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    validator: PublicKeyOf<P>,
    scheme: SchemeOf<P>,
    elector: EC,
    automaton: A,
    relay: R,
    reporter: impl Reporter<Activity = Activity<SchemeOf<P>, Sha256Digest>>,
    genesis: Sha256Digest,
    partition: String,
    forwarding: commonware_consensus::simplex::ForwardPolicy,
    vote: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
) where
    EC: ElectorConfig<SchemeOf<P>>,
    A: CertifiableAutomaton<Context = Ctx<P>, Digest = Sha256Digest>,
    R: Relay<Digest = Sha256Digest, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>,
{
    start_engine_with_floor::<P, EC, A, R>(
        context,
        oracle,
        validator,
        scheme,
        elector,
        automaton,
        relay,
        reporter,
        Floor::Genesis(genesis),
        partition,
        forwarding,
        vote,
        certificate,
        resolver,
    );
}

/// Like [`start_engine`], but starts the Simplex engine from an explicit floor.
///
/// A [`Floor::Finalized`] floor lets a cluster begin consensus above a
/// prefabricated finalization instead of genesis, so a scripted marshal prefix
/// can drive nodes to an interesting state before the engine takes over.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_engine_with_floor<P: Simplex, EC, A, R>(
    context: deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    validator: PublicKeyOf<P>,
    scheme: SchemeOf<P>,
    elector: EC,
    automaton: A,
    relay: R,
    reporter: impl Reporter<Activity = Activity<SchemeOf<P>, Sha256Digest>>,
    floor: Floor<SchemeOf<P>, Sha256Digest>,
    partition: String,
    forwarding: commonware_consensus::simplex::ForwardPolicy,
    vote: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
) where
    EC: ElectorConfig<SchemeOf<P>>,
    A: CertifiableAutomaton<Context = Ctx<P>, Digest = Sha256Digest>,
    R: Relay<Digest = Sha256Digest, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>,
{
    drop(start_engine_with::<P, EC, A, R, _>(
        context,
        oracle.control(validator),
        scheme,
        elector,
        automaton,
        relay,
        reporter,
        floor,
        partition,
        forwarding,
        &KnobPlan::DEFAULT,
        vote,
        certificate,
        resolver,
    ));
}

/// Like [`start_engine_with_floor`], with the engine's `blocker`, and its
/// timers, view retention, skip policy and vote tracking from `knobs`;
/// returns the engine's task. Inside a [`late_timers::scope`] the engine's
/// timers take the delays of the scope's controller.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_engine_with<P: Simplex, EC, A, R, X>(
    context: deterministic::Context,
    blocker: X,
    scheme: SchemeOf<P>,
    elector: EC,
    automaton: A,
    relay: R,
    reporter: impl Reporter<Activity = Activity<SchemeOf<P>, Sha256Digest>>,
    floor: Floor<SchemeOf<P>, Sha256Digest>,
    partition: String,
    forwarding: commonware_consensus::simplex::ForwardPolicy,
    knobs: &KnobPlan,
    vote: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
) -> Handle<()>
where
    EC: ElectorConfig<SchemeOf<P>>,
    A: CertifiableAutomaton<Context = Ctx<P>, Digest = Sha256Digest>,
    R: Relay<Digest = Sha256Digest, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>,
    X: Blocker<Name = PublicKeyOf<P>>,
{
    let settings = EngineSettings::from_knobs(knobs);
    let engine = Engine::new(
        LateTimerContext::new(
            storage_io::wrap_context(context.child("engine"), &partition),
            late_timers::current(),
        ),
        config::Config {
            blocker,
            scheme,
            elector,
            automaton,
            relay,
            reporter,
            partition,
            mailbox_size: sizes::mailbox(NZUsize!(1024)),
            epoch: Epoch::zero(),
            floor,
            leader_timeout: knobs::leader_timeout(NonZeroDuration::new_panic(
                knobs.leader_timeout(),
            )),
            certification_timeout: knobs.certification_timeout(),
            timeout_retry: NonZeroDuration::new_panic(settings.timeout_retry),
            fetch_timeout: settings.fetch_timeout,
            fetch_retry_delay: settings.fetch_retry_delay,
            view_retention: settings.view_retention,
            skip: settings.skip,
            views_per_section: settings.views_per_section,
            replay_buffer: settings.replay_buffer,
            write_buffer: settings.write_buffer,
            page_cache: CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE)),
            strategy: Sequential,
            forward: forwarding,
            track_historical_votes: settings.track_historical_votes,
        },
    );
    engine.start(vote, certificate, resolver)
}

/// The progress of an honest node in a Twins wait: its blocks past the prefix
/// and the highest height it has delivered.
fn post_prefix_progress<B, D, K>(application: &Application<B>, prefix_end: View) -> (usize, u64)
where
    B: CertifiableBlock<Context = SimplexContext<D, K>>,
    D: Digest,
    K: Array,
{
    let blocks = application.blocks();
    let trailing = blocks
        .values()
        .filter(|block| block.context().round.view() > prefix_end)
        .count();
    let highest = blocks.keys().next_back().map_or(0, |height| height.get());
    (trailing, highest)
}

/// Where a Twins wait stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PostPrefix {
    /// Some honest node is not done yet.
    Waiting,
    /// Every honest node is done.
    Reached,
    /// Every honest node is done at the epoch ceiling without a block past the
    /// prefix, so the run measured no post-prefix progress.
    Unmeasured,
}

/// Where a Twins wait under `liveness` stands for the honest nodes' `(blocks
/// past the prefix, highest delivered height)` in `progress`. A node is done
/// once it has `required` blocks past the prefix. Under `Liveness::Checked`
/// with `required <= MAX_REQUIRED`, a node is also done once it has delivered
/// height [`MAX_REQUIRED`], the epoch's last: marshal then only re-proposes that
/// block, so no later block can be delivered. Such a wait in which every node
/// is done at the ceiling with no block past the prefix is unmeasured. A larger
/// target is never capped, so it stays an impossible-target control.
pub(crate) fn post_prefix(
    progress: &[(usize, u64)],
    required: usize,
    liveness: Liveness,
) -> PostPrefix {
    let capped = liveness == Liveness::Checked && required as u64 <= MAX_REQUIRED;
    let saturated = |highest: u64| capped && highest >= MAX_REQUIRED;
    if !progress
        .iter()
        .all(|&(trailing, highest)| trailing >= required || saturated(highest))
    {
        return PostPrefix::Waiting;
    }
    if !progress.is_empty()
        && progress
            .iter()
            .all(|&(trailing, highest)| trailing == 0 && saturated(highest))
    {
        return PostPrefix::Unmeasured;
    }
    PostPrefix::Reached
}

/// Waits for every honest node to deliver `required` blocks past the prefix,
/// within [`MARSHAL_TWINS_LIVENESS_WINDOW`], or under `Liveness::SafetyOnly`
/// within [`progress::SAFETY_TAIL_WINDOW`] ([`progress::effective_window`]); a
/// window that closes short is a failure only under `Liveness::Checked`. A
/// checked wait counts a node at the epoch
/// ceiling as done, and reports one that ends with every node there and no
/// block past the prefix as unmeasured (see [`post_prefix`]). The failure
/// ([`progress::conclude`]) gives each honest node's blocks past the prefix at
/// the start of the wait, the target and now, then the heights each has not
/// acknowledged, its voter's current view and the stack.
pub(crate) async fn wait_for_liveness<B, D, K>(
    context: &deterministic::Context,
    honest: &[(usize, Application<B>)],
    prefix_end: View,
    required: usize,
    stack: Arc<str>,
    liveness: Liveness,
) where
    B: CertifiableBlock<Context = SimplexContext<D, K>>,
    D: Digest,
    K: Array,
{
    let past = |node: usize| {
        honest
            .iter()
            .find(|(idx, _)| *idx == node)
            .map_or(0, |(_, application)| {
                post_prefix_progress(application, prefix_end).0 as u64
            })
    };
    let watches: Vec<Watch> = honest
        .iter()
        .map(|(idx, _)| Watch {
            node: *idx,
            baseline: past(*idx),
            target: required as u64,
        })
        .collect();
    let mode = heal_mode(liveness);
    let phase = Phase {
        failure: "marshal Twins mutator made no post-prefix progress",
        name: "post-prefix",
        since: context.current(),
        window: progress::effective_window(
            mode,
            MARSHAL_TWINS_LIVENESS_WINDOW,
            progress::SAFETY_TAIL_WINDOW,
        ),
        mode,
    };
    let now = || {
        honest
            .iter()
            .map(|(_, application)| post_prefix_progress(application, prefix_end))
            .collect::<Vec<_>>()
    };
    let outcome = select! {
        _ = context.sleep(phase.window) => PostPrefix::Waiting,
        outcome = async {
            loop {
                let outcome = post_prefix(&now(), required, liveness);
                if outcome != PostPrefix::Waiting {
                    return outcome;
                }
                context.sleep(POLL).await;
            }
        } => outcome,
    };
    if liveness == Liveness::SafetyOnly {
        reach::record(reach::labels::oracle::LIVENESS_SAFETY_ONLY);
    }
    if outcome == PostPrefix::Unmeasured {
        let saturated: Vec<(usize, u64)> = honest
            .iter()
            .zip(now())
            .map(|((idx, _), (_, highest))| (*idx, highest))
            .collect();
        report_unmeasured(&saturated);
    }
    let reached = outcome != PostPrefix::Waiting;
    progress::conclude(&phase, &watches, reached, past, |_| {
        Some(stall_state(
            context,
            honest,
            state_bounds::Node::index,
            &stack,
        ))
    });
    if liveness == Liveness::Checked && outcome != PostPrefix::Unmeasured {
        reach::record(reach::labels::oracle::LIVENESS_CHECKED);
    }
}

/// The run's state that a failure message of a marshal progress wait gives
/// after its nodes: the heights each node of `honest` has not acknowledged, the
/// current view of its voter (whose engine metrics carry `engine(node)`), and
/// the run's stack label.
pub(crate) fn stall_state<B: Block>(
    context: &deterministic::Context,
    honest: &[(usize, Application<B>)],
    engine: impl Fn(usize) -> state_bounds::Node,
    stack: &str,
) -> String {
    stall_state_of(context.encode(), honest, engine, stack)
}

/// [`stall_state`] over `metrics`, the current metrics of the run.
pub(crate) fn stall_state_of<B: Block>(
    metrics: String,
    honest: &[(usize, Application<B>)],
    engine: impl Fn(usize) -> state_bounds::Node,
    stack: &str,
) -> String {
    let mut pending = String::new();
    let mut voter = String::new();
    for (index, (idx, application)) in honest.iter().enumerate() {
        let space = if index == 0 { "" } else { " " };
        let heights: Vec<u64> = application
            .pending_ack_heights()
            .iter()
            .map(|height| height.get())
            .collect();
        let _ = write!(pending, "{space}node{idx}={heights:?}");
        let view = state_bounds::find_gauge(&metrics, state_bounds::CURRENT_VIEW, &engine(*idx))
            .map_or_else(|| "?".to_owned(), |view| view.to_string());
        let _ = write!(voter, "{space}node{idx}={view}");
    }
    let cut = channel_cut::armed();
    let cut = if cut.is_active() {
        format!(" {cut}")
    } else {
        String::new()
    };
    format!(" pending_acks={{{pending}}} current_view={{{voter}}} stack={{{stack}}}{cut}")
}

/// The stack labels the end-to-end runs on this thread built, for tests.
#[cfg(test)]
pub(crate) mod labels {
    use std::cell::RefCell;

    thread_local! {
        static LABELS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn record(label: &str) {
        LABELS.with(|labels| labels.borrow_mut().push(label.to_owned()));
    }

    /// Takes the labels recorded on this thread so far.
    pub(crate) fn take() -> Vec<String> {
        LABELS.with(|labels| std::mem::take(&mut *labels.borrow_mut()))
    }
}
