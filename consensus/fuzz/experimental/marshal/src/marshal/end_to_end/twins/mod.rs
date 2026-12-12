//! End-to-end Simplex Twins mutators over standard and coding marshal.
//!
//! The compromised identity runs one full Simplex engine plus a Byzantine
//! secondary with the same signing key. Their vote, certificate, and resolver
//! channels are split by the shared Twins helpers. Every correct engine and the
//! compromised primary use a real marshal/application data path. Standard
//! selects an Inline or Deferred wrapper and uses the general Disrupter;
//! coding uses Marshaled directly and a Commitment-typed double-voter.
//!
//! The general standard campaign may hold one honest node back and start it
//! from a floor once the cluster has finalized the anchor, so marshal syncs
//! from a finalization instead of genesis.
//!
//! Under a trusted continuation (see `trusted`) the honest replicas run
//! behind the runner's engine gates, elector, automaton and reporter (standard)
//! or finalization (coding) recorders and marshal reads; no blocker or marshal
//! channel is tapped. The twin pair starts at the release, and no node is held
//! back for a floor.

mod coding;
mod layout;
mod observer;
pub mod stack;

use super::{
    app::{
        AlwaysAcceptBlockBuilderApp, ApplicationChoice, BlockContextRegistry, DeliveryReporter,
        FaultTable, FaultyConfig, NodeRole, SelectedBlockBuilderApp,
    },
    input::{FloorStart, MarshalMode, MarshalTwinsInput},
    invariants::{self, CertificationAgreementInvariant, HeaderMismatchInvariant, Liveness},
    ring::{NoWorkload, StandardTwinsWorkload},
    trusted::StandardReads,
};
pub use coding::fuzz_marshal_coding_twins;
pub(super) use coding::{run_coding_twins, run_coding_twins_workload};
use commonware_consensus::{
    simplex::{
        Floor,
        marshal::{
            Start,
            mocks::{
                application::Application,
                block::{Block as MockBlock, ready},
                harness::{LINK, NUM_VALIDATORS},
            },
        },
        mocks::twins,
        types::Context as SimplexContext,
    },
    types::{Epoch, Height, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    NAMESPACE, NetworkChannels, SimplexCertificateMock, TwinsBackend, TwinsCase, TwinsDisrupter,
    TwinsElector, TwinsSetup, TwinsTopology,
    continuation::{
        Channel, Hook, ReplicaTap, Role, gate, tap_automaton, tap_elector, tap_reporter,
    },
    run_twins_with_backend_and_hook,
    simplex::Simplex,
    strategy::StrategyChoice,
    workloads::FloorCopy,
};
use commonware_cryptography::{
    Digestible, certificate::ConstantProvider, sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::{
    Receiver, Sender,
    simulated::{Link, Oracle, SplitOrigin},
};
use commonware_runtime::{Clock as _, Handle, Runner, Supervisor as _, deterministic};
use commonware_utils::{FuzzRng, NZUsize, SystemTimeExt as _, sync::Mutex};
use layout::{AttackLayout, attack_layout};
pub(crate) use observer::{ObservedMarshal, RefusedBlocks, VerifiedHook};
use stack::{
    ATTACK_SLOW_VERIFY_DELAY, ATTACK_VICTIM_VERIFY_DELAY, DEFAULT_MAX_PENDING_ACKS,
    DeferredMarshal, InlineMarshal, MarshalChoice, POLL, SelectedMarshal, TwinsBlockBuilder,
    TwinsMarshal, Validator, genesis_block, register_engine_networks, setup_network,
    setup_network_links, setup_validator, start_engine_with, start_engine_with_floor,
    wait_for_liveness,
};
use std::{
    collections::HashMap,
    fmt,
    num::NonZeroUsize,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Opt-in ground-truth probe for header-context mismatches.
static VERIFY_PROBE: LazyLock<bool> =
    LazyLock::new(|| std::env::var("MARSHAL_TWINS_PROBE").is_ok());
static SKIPPED_CASES: AtomicUsize = AtomicUsize::new(0);
static EXECUTED_CASES: AtomicUsize = AtomicUsize::new(0);

const MAX_CASES: usize = 64;
const ATTACK_MAX_CASES: usize = 2048;
const CASE_REPORT_INTERVAL: usize = 1024;
const DEEP_PENDING_ACKS: NonZeroUsize = NZUsize!(8);
/// Simulated time the cluster gets to finalize a floor anchor before the
/// held-back node joins from genesis instead.
const FLOOR_START_DEADLINE: Duration = Duration::from_secs(60);

fn pending_ack_invariant_limit(max_pending_acks: NonZeroUsize) -> Option<NonZeroUsize> {
    (max_pending_acks <= DEEP_PENDING_ACKS).then_some(max_pending_acks)
}

fn record_case_outcome(was_executed: bool, stack: &str) {
    let counter = if was_executed {
        &EXECUTED_CASES
    } else {
        &SKIPPED_CASES
    };
    counter.fetch_add(1, Ordering::Relaxed);
    let executed = EXECUTED_CASES.load(Ordering::Relaxed);
    let skipped = SKIPPED_CASES.load(Ordering::Relaxed);
    let total = executed.saturating_add(skipped);
    if (was_executed || skipped != 1) && !total.is_multiple_of(CASE_REPORT_INTERVAL) {
        return;
    }
    eprintln!(
        "[marshal-twins] case coverage: executed={executed} skipped={skipped} \
         skip_ratio={:.2}% stack={stack}",
        (skipped as f64 / total.max(1) as f64) * 100.0,
    );
}

struct MarshalTwinsInputDebug<'a>(&'a MarshalTwinsInput);

impl fmt::Debug for MarshalTwinsInputDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let input = self.0;
        f.debug_struct("MarshalTwinsInput")
            .field("marshal", &input.marshal)
            .field("raw_bytes_len", &input.raw_bytes.len())
            .field("rounds", &input.rounds)
            .field("case_selector", &input.case_selector)
            .field("sustained", &input.sustained)
            .field("strategy", &input.strategy)
            .field("trailing_blocks", &input.trailing_blocks)
            .field("forwarding", &input.forwarding)
            .field("floor", &input.floor)
            .field("term_length", &input.term_length)
            .field("optimistic_views", &input.optimistic_views)
            .field("handoff", &input.handoff)
            .field("fault_table", &input.fault_table)
            .field("fault_scope", &input.fault_scope)
            .finish()
    }
}

pub type SchemeOf<P> = <P as Simplex>::Scheme;
pub type PublicKeyOf<P> =
    <<P as Simplex>::Scheme as commonware_cryptography::certificate::Verifier>::PublicKey;
pub type Ctx<P> = SimplexContext<Sha256Digest, PublicKeyOf<P>>;
pub type B<P> = MockBlock<Sha256Digest, Ctx<P>>;
type PrimaryApp<P> = AlwaysAcceptBlockBuilderApp<Ctx<P>, SchemeOf<P>>;

/// The second instance of the Byzantine identity in a Twins run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SecondInstance {
    /// The basic target's own: the core disrupter in the standard run, the
    /// double voter in the coding run. It builds no block.
    Disrupter,
    /// A second engine over the identity's one marshal, with a storage
    /// partition of its own and an application like the first instance's.
    Engine,
}
type BackendMarker<P, A, M> = std::marker::PhantomData<fn() -> (P, A, M)>;

#[derive(Clone, Copy)]
enum CasePolicy {
    General,
    AttackLayout,
}

#[derive(Clone, Copy)]
struct StackSelection {
    application: ApplicationChoice,
    marshal: MarshalChoice,
    max_pending_acks: NonZeroUsize,
    ancestry_depth: u8,
}

struct MarshalTwinsBackend<P: Simplex, A: TwinsBlockBuilder<P>, M, W = NoWorkload> {
    input: MarshalTwinsInput,
    probe_input: Arc<str>,
    app_config: FaultyConfig,
    application_choice: ApplicationChoice,
    marshal_choice: MarshalChoice,
    stack_label: Arc<str>,
    case_policy: CasePolicy,
    max_pending_acks: NonZeroUsize,
    ancestry_depth: u8,
    floor: Option<FloorStart>,
    /// The honest node that joined from a floor, with its anchor height.
    floor_node: Option<(usize, Height)>,
    /// The workload the run takes; [NoWorkload] leaves the run as it is.
    workload: W,
    /// The second instance of the Byzantine identity.
    second: SecondInstance,
    _marker: BackendMarker<P, A, M>,
}

/// An honest node held back until the cluster finalizes its floor anchor.
struct PendingFloorNode<P: Simplex> {
    context: deterministic::Context,
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    idx: usize,
    verification_delay: Option<(View, Duration)>,
    elector: TwinsElector<P>,
    channels: NetworkChannels<PublicKeyOf<P>>,
    height: Height,
}

struct MarshalTwinsState<P: Simplex> {
    oracle: Oracle<PublicKeyOf<P>, deterministic::Context>,
    validators: Vec<Validator<P>>,
    honest: Vec<(usize, Application<B<P>>)>,
    primaries: Vec<(usize, Application<B<P>>)>,
    pending_floor: Option<PendingFloorNode<P>>,
    /// The honest node started from a floor, with its anchor height.
    floor_node: Option<(usize, Height)>,
    certification_agreement: CertificationAgreementInvariant,
    block_contexts: BlockContextRegistry<Ctx<P>>,
    genesis: Sha256Digest,
    /// A trusted continuation's taps, by participant; empty without one.
    taps: Vec<Option<Arc<ReplicaTap<P>>>>,
    /// The primary engine's task, kept only under a continuation.
    actors: Vec<(Role, Handle<()>)>,
}

impl<P, A, M, W> MarshalTwinsBackend<P, A, M, W>
where
    P: Simplex,
    A: TwinsBlockBuilder<P>,
    W: StandardTwinsWorkload<P, A>,
{
    #[allow(clippy::too_many_arguments)]
    fn new(
        input: MarshalTwinsInput,
        probe_input: Arc<str>,
        case_policy: CasePolicy,
        selection: StackSelection,
        stack_label: Arc<str>,
        entropy: Vec<u8>,
        workload: W,
        second: SecondInstance,
    ) -> Self {
        let fault_injection_rounds = if matches!(case_policy, CasePolicy::AttackLayout) {
            input.rounds.max(4)
        } else {
            input.rounds
        };
        let mut rng = FuzzRng::new(entropy);
        let app_config = match input.fault_table {
            FaultTable::Sampled => {
                FaultyConfig::new(&mut rng, fault_injection_rounds, input.term_length)
            }
            FaultTable::RejectTermEnds => {
                FaultyConfig::rejecting_term_ends(fault_injection_rounds, input.term_length)
            }
        };
        // Attack layouts time their verification delays around a full cluster.
        let floor = if matches!(case_policy, CasePolicy::AttackLayout) {
            None
        } else {
            input.floor
        };
        Self {
            input,
            probe_input,
            app_config,
            application_choice: selection.application,
            marshal_choice: selection.marshal,
            stack_label,
            case_policy,
            max_pending_acks: selection.max_pending_acks,
            ancestry_depth: selection.ancestry_depth,
            floor,
            floor_node: None,
            workload,
            second,
            _marker: std::marker::PhantomData,
        }
    }

    fn uses_attack_layout(&self) -> bool {
        matches!(self.case_policy, CasePolicy::AttackLayout)
    }

    fn pending_ack_invariant_limit(&self) -> Option<NonZeroUsize> {
        pending_ack_invariant_limit(self.max_pending_acks)
    }

    fn report_empty_case(&self, reason: &str) {
        record_case_outcome(false, &self.stack_label);
        if *VERIFY_PROBE {
            panic!(
                "marshal Twins generated no eligible case: reason={reason} policy={} \
                 strategy={:?} stack={} input={}",
                if self.uses_attack_layout() {
                    "attack-layout"
                } else {
                    "general"
                },
                self.input.strategy,
                self.stack_label,
                self.probe_input,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_honest(
        &self,
        context: deterministic::Context,
        state: &mut MarshalTwinsState<P>,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        elector: TwinsElector<P>,
        verification_delay: Option<(View, Duration)>,
        floor: Floor<SchemeOf<P>, Sha256Digest>,
        channels: NetworkChannels<PublicKeyOf<P>>,
        floor_copy: Option<FloorCopy<Sha256Digest>>,
    ) where
        M: TwinsMarshal<P, A>,
    {
        let tap = state.taps.get(idx).cloned().flatten();
        let tap = tap.as_ref();
        if let Some(tap) = tap {
            tap.set_reads(Arc::new(StandardReads::<P>::new(
                state.validators[idx].mailbox.clone(),
            )));
        }
        let application = A::create(
            self.application_choice,
            self.app_config,
            verification_delay,
            state.block_contexts.clone(),
            DeliveryReporter::new(
                idx,
                state.validators[idx].application.clone(),
                self.pending_ack_invariant_limit(),
                self.stack_label.clone(),
            ),
            self.input.handoff,
        )
        .with_ancestry_depth(self.ancestry_depth);
        let application = self.workload.honest(
            idx,
            state.genesis,
            floor_copy,
            &state.block_contexts,
            application,
        );
        let builder = <M as TwinsMarshal<P, A>>::create(
            self.marshal_choice,
            &context,
            application.clone(),
            state.validators[idx].mailbox.clone(),
        );
        state.validators[idx].start(application);
        state
            .honest
            .push((idx, state.validators[idx].application.clone()));
        let observed: ObservedMarshal<P, <M as TwinsMarshal<P, A>>::Wrapper> = ObservedMarshal {
            validator: idx,
            probe_input: self.probe_input.clone(),
            context: Arc::new(Mutex::new(context.child("automaton_invariants"))),
            inner: builder.clone(),
            certification_agreement: state.certification_agreement.clone(),
            header_mismatch: HeaderMismatchInvariant::new(
                self.application_choice,
                self.app_config,
                A::rejects,
                state.block_contexts.clone(),
                self.marshal_choice,
                self.stack_label.clone(),
            ),
            verified: self.workload.verified(),
            refused_blocks: self.workload.refused_blocks(),
        };
        let automaton = tap_automaton(tap, observed, &context);
        let ((vote_sender, vote_receiver), (certificate_sender, certificate_receiver), resolver) =
            channels;
        let (resolver_sender, resolver_receiver) = resolver;
        start_engine_with_floor::<P, _, _, _>(
            context.child("honest"),
            oracle,
            validator,
            scheme,
            tap_elector(tap, elector),
            automaton,
            builder.clone(),
            tap_reporter(tap, builder),
            floor,
            format!("marshal-twins-honest-{idx}"),
            self.input.forwarding,
            (vote_sender, gate(tap, vote_receiver, Channel::Vote)),
            (
                certificate_sender,
                gate(tap, certificate_receiver, Channel::Certificate),
            ),
            (
                resolver_sender,
                gate(tap, resolver_receiver, Channel::Resolver),
            ),
        );
    }

    /// Starts the held-back node once another honest node has finalized its
    /// anchor height: marshal from `Start::Floor` and the engine from the same
    /// finalization. Past the deadline, the node starts from genesis instead so
    /// the liveness verdict keeps its usual meaning.
    async fn start_floor_node(
        &mut self,
        context: &deterministic::Context,
        state: &mut MarshalTwinsState<P>,
        pending: PendingFloorNode<P>,
    ) where
        M: TwinsMarshal<P, A>,
    {
        let references = state
            .honest
            .iter()
            .map(|(idx, _)| state.validators[*idx].mailbox.clone())
            .collect::<Vec<_>>();
        // A workload's node also waits, within the same deadline, for the floor
        // copy of the finalized block.
        let waits_for_copy = self.workload.waits_for_floor_copy();
        let workload = &self.workload;
        let anchor = select! {
            anchor = async {
                loop {
                    for mailbox in &references {
                        if let Some(finalization) = mailbox.get_finalization(pending.height).await {
                            if !waits_for_copy {
                                return (finalization, None);
                            }
                            if let Some(copy) = workload.floor_copy(finalization.proposal.payload) {
                                return (finalization, Some(copy));
                            }
                        }
                    }
                    context.sleep(POLL).await;
                }
            } => Some(anchor),
            _ = context.sleep(FLOOR_START_DEADLINE) => None,
        };
        let floor_copy = anchor.as_ref().and_then(|(_, copy)| *copy);
        let floor = match anchor.map(|(finalization, _)| finalization) {
            Some(finalization) => {
                // The genesis-configured actor is replaced on the same partition,
                // so the floor actor recovers only the stored genesis block.
                drop(state.validators.remove(pending.idx));
                let mut oracle = state.oracle.clone();
                let validator = setup_validator::<P>(
                    pending.context.child("marshal"),
                    &mut oracle,
                    pending.validator.clone(),
                    ConstantProvider::new(pending.scheme.clone()),
                    Start::Floor(finalization.clone()),
                    None,
                    self.max_pending_acks,
                    None,
                )
                .await;
                state.validators.insert(pending.idx, validator);
                state.floor_node = Some((pending.idx, pending.height));
                self.floor_node = state.floor_node;
                Floor::Finalized(finalization)
            }
            None => Floor::Genesis(state.genesis),
        };
        if *VERIFY_PROBE {
            eprintln!(
                "[marshal-twins] floor node: index={} height={} anchored={} stack={}",
                pending.idx,
                pending.height,
                state.floor_node.is_some(),
                self.stack_label,
            );
        }
        let oracle = state.oracle.clone();
        self.start_honest(
            pending.context,
            state,
            &oracle,
            pending.scheme,
            pending.validator,
            pending.idx,
            pending.elector,
            pending.verification_delay,
            floor,
            pending.channels,
            floor_copy,
        );
    }
}

impl<P, A, M, W> TwinsBackend<P> for MarshalTwinsBackend<P, A, M, W>
where
    P: Simplex,
    A: TwinsBlockBuilder<P>,
    W: StandardTwinsWorkload<P, A> + Send + Sync + 'static,
    M: TwinsMarshal<P, A> + TwinsMarshal<P, W::Primary>,
{
    type State = MarshalTwinsState<P>;
    type Case = Option<AttackLayout>;
    type Digest = Sha256Digest;

    async fn setup(&mut self, context: &mut deterministic::Context) -> TwinsSetup<P, Self::State> {
        let (participants, schemes) = P::setup(context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        setup_network_links::<P>(&mut oracle, &participants).await;
        let genesis_block = genesis_block::<P>(participants[0].clone());
        let genesis = genesis_block.digest();
        let block_contexts = BlockContextRegistry::default();
        block_contexts.record(genesis, genesis_block.context.clone());
        let mut validators = Vec::with_capacity(participants.len());
        let mut registrations = HashMap::with_capacity(participants.len());
        for (idx, validator) in participants.iter().enumerate() {
            let setup = setup_validator::<P>(
                context
                    .child("validator")
                    .with_attribute("index", idx)
                    .child("marshal"),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[idx].clone()),
                Start::Genesis(ready(genesis_block.clone())),
                None,
                self.max_pending_acks,
                None,
            )
            .await;
            let networks = register_engine_networks::<P>(&oracle, validator.clone()).await;
            validators.push(setup);
            registrations.insert(validator.clone(), networks);
        }
        let state = MarshalTwinsState {
            oracle: oracle.clone(),
            validators,
            honest: Vec::with_capacity(NUM_VALIDATORS as usize - 1),
            primaries: Vec::new(),
            pending_floor: None,
            floor_node: None,
            certification_agreement: CertificationAgreementInvariant::new(
                self.stack_label.clone(),
                self.marshal_choice,
                self.input.term_length,
            ),
            block_contexts,
            genesis,
            taps: Vec::new(),
            actors: Vec::new(),
        };
        TwinsSetup {
            oracle,
            participants,
            schemes,
            registrations,
            state,
        }
    }

    fn term_length(&self) -> TermLength {
        self.input.term_length
    }

    fn optimistic_views(&self) -> ViewDelta {
        self.input.optimistic_views
    }

    fn framework(&mut self, _rng: &mut FuzzRng, participants: usize) -> twins::Framework {
        let uses_attack_layout = self.uses_attack_layout();
        twins::Framework {
            participants,
            faults: 1,
            rounds: if uses_attack_layout {
                self.input.rounds.max(4).into()
            } else {
                self.input.rounds.into()
            },
            mode: if uses_attack_layout || !self.input.sustained {
                twins::Mode::Sampled
            } else {
                twins::Mode::Sustained
            },
            max_cases: if uses_attack_layout {
                ATTACK_MAX_CASES
            } else {
                MAX_CASES
            },
        }
    }

    fn select_case(
        &mut self,
        rng: &mut FuzzRng,
        participants: &[PublicKeyOf<P>],
        cases: Vec<twins::Case>,
    ) -> Option<TwinsCase<Self::Case>> {
        let (case, attack) = if self.uses_attack_layout() {
            let term_length = self.input.term_length;
            let eligible = |cases: Vec<twins::Case>| {
                cases
                    .into_iter()
                    .filter_map(|case| {
                        let byzantine = *case.compromised.first()?;
                        attack_layout::<P>(&case.scenario, participants, byzantine, term_length)
                            .map(|layout| (case, layout))
                    })
                    .collect::<Vec<_>>()
            };
            let mut attack_cases = eligible(cases);
            if attack_cases.is_empty() {
                let framework = self.framework(rng, participants.len());
                attack_cases = eligible(twins::cases(rng, framework));
            }
            let count = attack_cases.len();
            if count == 0 {
                self.report_empty_case(
                    "neither generated scenario sample contains an AttackLayout",
                );
                return None;
            }
            let (case, layout) = attack_cases
                .into_iter()
                .nth(usize::from(self.input.case_selector) % count)
                .expect("selected AttackLayout case must exist");
            (case, Some(layout))
        } else {
            if cases.is_empty() {
                self.report_empty_case("no generated Twins case");
                return None;
            }
            let count = cases.len();
            let case = cases
                .into_iter()
                .nth(usize::from(self.input.case_selector) % count)
                .expect("selected general case must exist");
            (case, None)
        };
        record_case_outcome(true, &self.stack_label);
        if *VERIFY_PROBE && let Some(layout) = attack {
            eprintln!(
                "[marshal-twins] attack layout: precursor={} attack={} victim={} slow={} fast={} \
                 slow_delay_ms={} victim_delay_ms={} stack={}",
                layout.precursor_view,
                layout.attack_view,
                layout.victim,
                layout.slow,
                layout.fast,
                ATTACK_SLOW_VERIFY_DELAY.as_millis(),
                ATTACK_VICTIM_VERIFY_DELAY.as_millis(),
                self.stack_label,
            );
        }
        Some(TwinsCase {
            scenario: case.scenario,
            compromised: case.compromised,
            data: attack,
        })
    }

    fn spawn_primary(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        _participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        vote: (
            impl Sender<PublicKey = PublicKeyOf<P>>,
            impl Receiver<PublicKey = PublicKeyOf<P>>,
        ),
        certificate: (
            impl Sender<PublicKey = PublicKeyOf<P>>,
            impl Receiver<PublicKey = PublicKeyOf<P>>,
        ),
        resolver: (
            impl Sender<PublicKey = PublicKeyOf<P>>,
            impl Receiver<PublicKey = PublicKeyOf<P>>,
        ),
    ) {
        let primary_application = AlwaysAcceptBlockBuilderApp::<Ctx<P>, SchemeOf<P>>::new(
            NodeRole::Compromised,
            self.input.handoff,
            None,
        )
        .with_ancestry_depth(self.ancestry_depth)
        .with_block_contexts(state.block_contexts.clone())
        .with_reporter(DeliveryReporter::new(
            idx,
            state.validators[idx].application.clone(),
            self.pending_ack_invariant_limit(),
            self.stack_label.clone(),
        ));
        let primary_application = self.workload.primary(
            idx,
            SplitOrigin::Primary,
            state.genesis,
            &state.block_contexts,
            primary_application,
        );
        let primary_builder = <M as TwinsMarshal<P, W::Primary>>::create(
            self.marshal_choice,
            &context,
            primary_application.clone(),
            state.validators[idx].mailbox.clone(),
        );
        state.validators[idx].start(primary_application);
        state
            .primaries
            .push((idx, state.validators[idx].application.clone()));
        let engine = start_engine_with::<P, _, _, _, _>(
            context,
            oracle.control(validator),
            scheme,
            topology.elector.clone(),
            primary_builder.clone(),
            primary_builder.clone(),
            primary_builder,
            Floor::Genesis(state.genesis),
            "marshal-twins-primary".into(),
            self.input.forwarding,
            vote,
            certificate,
            resolver,
        );
        if !state.taps.is_empty() {
            state.actors.push((Role::Primary, engine));
        }
    }

    fn disrupter(&self) -> Option<TwinsDisrupter> {
        match self.second {
            SecondInstance::Disrupter => Some(TwinsDisrupter {
                strategy: self.input.strategy,
                required_containers: self.input.rounds.into(),
                epoch: Epoch::zero(),
            }),
            SecondInstance::Engine => None,
        }
    }

    fn spawn_secondary(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        _participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        vote: (
            impl Sender<PublicKey = PublicKeyOf<P>>,
            impl Receiver<PublicKey = PublicKeyOf<P>>,
        ),
        certificate: (
            impl Sender<PublicKey = PublicKeyOf<P>>,
            impl Receiver<PublicKey = PublicKeyOf<P>>,
        ),
        resolver: (
            impl Sender<PublicKey = PublicKeyOf<P>>,
            impl Receiver<PublicKey = PublicKeyOf<P>>,
        ),
    ) {
        // Only a second engine gets here: the core runs the disrupter itself.
        // The identity's marshal actor already runs with the first instance's
        // application, so this engine only adds a wrapper over its mailbox.
        let application = AlwaysAcceptBlockBuilderApp::<Ctx<P>, SchemeOf<P>>::new(
            NodeRole::Compromised,
            self.input.handoff,
            None,
        )
        .with_ancestry_depth(self.ancestry_depth)
        .with_block_contexts(state.block_contexts.clone());
        let application = self.workload.primary(
            idx,
            SplitOrigin::Secondary,
            state.genesis,
            &state.block_contexts,
            application,
        );
        let builder = <M as TwinsMarshal<P, W::Primary>>::create(
            self.marshal_choice,
            &context,
            application,
            state.validators[idx].mailbox.clone(),
        );
        let engine = start_engine_with::<P, _, _, _, _>(
            context,
            oracle.control(validator),
            scheme,
            topology.elector.clone(),
            builder.clone(),
            builder.clone(),
            builder,
            Floor::Genesis(state.genesis),
            "marshal-twins-secondary".into(),
            self.input.forwarding,
            vote,
            certificate,
            resolver,
        );
        if !state.taps.is_empty() {
            state.actors.push((Role::Secondary, engine));
        }
    }

    fn spawn_honest(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        _participants: &Arc<[PublicKeyOf<P>]>,
        scheme: P::Scheme,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        channels: NetworkChannels<PublicKeyOf<P>>,
    ) {
        let verification_delay = match topology.data {
            Some(layout) if layout.slow == idx => {
                Some((layout.precursor_view, ATTACK_SLOW_VERIFY_DELAY))
            }
            Some(layout) if layout.victim == idx => {
                Some((layout.precursor_view, ATTACK_VICTIM_VERIFY_DELAY))
            }
            _ => None,
        };
        let slot = state.honest.len() + usize::from(state.pending_floor.is_some());
        if let Some(floor) = self.floor
            && usize::from(floor.slot) == slot
        {
            state.pending_floor = Some(PendingFloorNode {
                context,
                scheme,
                validator,
                idx,
                verification_delay,
                elector: topology.elector.clone(),
                channels,
                height: Height::new(floor.height.into()),
            });
            return;
        }
        self.start_honest(
            context,
            state,
            oracle,
            scheme,
            validator,
            idx,
            topology.elector.clone(),
            verification_delay,
            Floor::Genesis(state.genesis),
            channels,
            None,
        );
    }

    async fn observe_liveness(
        &mut self,
        context: &deterministic::Context,
        state: &mut Self::State,
        prefix_end: View,
    ) {
        if let Some(pending) = state.pending_floor.take() {
            self.start_floor_node(context, state, pending).await;
        }
        wait_for_liveness(
            context,
            &state.honest,
            prefix_end,
            self.input.trailing_blocks.into(),
            self.stack_label.clone(),
            Liveness::sampled(
                self.input.handoff,
                self.input.optimistic_views,
                self.input.term_length,
            ),
            self.workload.excused(),
        )
        .await;
    }

    fn check_invariants(
        &mut self,
        _context: &deterministic::Context,
        state: &mut Self::State,
        _topology: &TwinsTopology<P, Self::Case>,
    ) {
        self.workload.check_end();
        // The compromised primary's application accepts everything.
        for (idx, application) in &state.primaries {
            invariants::check_local_blocks(
                *idx,
                application,
                state.genesis,
                Height::zero(),
                &[],
                &|_| false,
                &self.stack_label,
            );
        }
        // Inline verifies under the consensus context, never the one a delivered
        // block embeds, so only Deferred's deliveries answer for the
        // application's verdict on the embedded context.
        let rejects = |context: &Ctx<P>| {
            self.marshal_choice == MarshalChoice::Deferred
                && A::rejects(self.application_choice, self.app_config, context)
        };
        for (idx, application) in &state.honest {
            let floor = match state.floor_node {
                Some((node, height)) if node == *idx => height,
                _ => Height::zero(),
            };
            invariants::check_local_blocks(
                *idx,
                application,
                state.genesis,
                floor,
                &[],
                &rejects,
                &self.stack_label,
            );
        }
        invariants::agreement(&state.honest, &self.stack_label);
    }

    fn install_taps(
        &mut self,
        state: &mut Self::State,
        taps: Vec<Option<Arc<ReplicaTap<P>>>>,
    ) -> bool {
        // A held-back floor node would start only in the liveness wait, which a
        // continuation skips: every honest node starts from genesis.
        self.floor = None;
        state.taps = taps;
        true
    }

    fn take_actors(&mut self, state: &mut Self::State) -> Vec<(Role, Handle<()>)> {
        std::mem::take(&mut state.actors)
    }

    fn link(&self) -> Link {
        LINK
    }

    fn epoch(&self) -> Epoch {
        Epoch::zero()
    }
}

/// Crypto: `SimplexCertificateMock`. Marshal: standard, wrapper from the
/// input's `marshal` field. Cluster: `N4F1C3` Twins, general campaign. Liveness: checked under
/// the pinned extensions, else safety only. App: from fuzz input
/// (always-accept or faulty).
pub fn fuzz_marshal_standard_twins(input: MarshalTwinsInput) {
    let _ = run_standard_twins(input, None);
}

/// Runs one [fuzz_marshal_standard_twins] case, with a continuation's `hook` if any;
/// returns what [fuzz_marshal_twins_with] returns.
pub(super) fn run_standard_twins(
    input: MarshalTwinsInput,
    hook: Option<Hook<SimplexCertificateMock>>,
) -> TwinsRun {
    run_standard_twins_workload::<
        SelectedBlockBuilderApp<Ctx<SimplexCertificateMock>, SchemeOf<SimplexCertificateMock>>,
        _,
    >(input, hook, NoWorkload, SecondInstance::Disrupter)
}

/// [run_standard_twins] with the honest application `A` and the workload
/// `workload`; with [NoWorkload] and the basic application it is
/// [run_standard_twins].
pub(crate) fn run_standard_twins_workload<A, W>(
    input: MarshalTwinsInput,
    hook: Option<Hook<SimplexCertificateMock>>,
    workload: W,
    second: SecondInstance,
) -> TwinsRun
where
    A: TwinsBlockBuilder<SimplexCertificateMock>,
    W: StandardTwinsWorkload<SimplexCertificateMock, A> + Send + Sync + 'static,
    SelectedMarshal: TwinsMarshal<SimplexCertificateMock, W::Primary>,
{
    let Some(marshal) = input.marshal.standard() else {
        panic!(
            "harness bug: standard Twins run given marshal mode {:?}",
            input.marshal
        );
    };
    let (selection, entropy) = select_general_stack(&input.raw_bytes, marshal);
    fuzz_marshal_twins_workload::<SimplexCertificateMock, A, SelectedMarshal, W>(
        input,
        CasePolicy::General,
        selection,
        entropy,
        hook,
        workload,
        second,
    )
}

/// Crypto: `SimplexCertificateMock`. Marshal: standard, deferred. Cluster:
/// `N4F1C3` Twins, `SplitHeader` strategy. Liveness: checked under the pinned
/// extensions, else safety only. App: fixed always-accept.
pub fn fuzz_marshal_standard_deferred_cert_mock_twins_split_header(mut input: MarshalTwinsInput) {
    input.marshal = MarshalMode::StandardDeferred;
    let _ = run_split_header_twins::<DeferredMarshal>(input, MarshalChoice::Deferred, None);
}

/// Crypto: `SimplexCertificateMock`. Marshal: standard, inline. Cluster:
/// `N4F1C3` Twins, `SplitHeader` strategy. Liveness: checked under the pinned
/// extensions, else safety only. App: fixed always-accept.
/// Inline certification structurally returns true, so this target covers the
/// verify-side split-header invariant, not certification poisoning.
pub fn fuzz_marshal_standard_inline_cert_mock_twins_split_header(mut input: MarshalTwinsInput) {
    input.marshal = MarshalMode::StandardInline;
    let _ = run_split_header_twins::<InlineMarshal>(input, MarshalChoice::Inline, None);
}

/// The forced field of the split-header bases: the `SplitHeader` strategy over the
/// input's rounds.
pub(super) fn force_split_header(input: &mut MarshalTwinsInput) {
    input.strategy = StrategyChoice::SplitHeader {
        fault_rounds: input.rounds.into(),
        fault_rounds_bound: input.rounds.into(),
    };
}

/// Runs one split-header Twins case with the `marshal` wrapper `M`, with a
/// continuation's `hook` if any; returns what [fuzz_marshal_twins_with] returns.
/// The input's `marshal` field must name the same wrapper.
pub(super) fn run_split_header_twins<M>(
    mut input: MarshalTwinsInput,
    marshal: MarshalChoice,
    hook: Option<Hook<SimplexCertificateMock>>,
) -> TwinsRun
where
    M: TwinsMarshal<SimplexCertificateMock, PrimaryApp<SimplexCertificateMock>>,
{
    assert_eq!(
        input.marshal,
        MarshalMode::from(marshal),
        "harness bug: split-header Twins run over the {marshal} wrapper given another marshal mode",
    );
    force_split_header(&mut input);
    let entropy = input.raw_bytes.clone();
    fuzz_marshal_twins_with::<SimplexCertificateMock, PrimaryApp<SimplexCertificateMock>, M>(
        input,
        CasePolicy::AttackLayout,
        StackSelection {
            application: ApplicationChoice::AlwaysAccept,
            marshal,
            max_pending_acks: NZUsize!(2),
            ancestry_depth: 0,
        },
        entropy,
        hook,
    )
}

/// Decodes the stack selector byte of the general standard Twins tape: bit 0
/// application, bits 2-3 acknowledgement depth, bits 4-5 ancestry depth; bit 1
/// is unused (the input's `marshal` field gives the wrapper). The remaining
/// bytes stay scenario/runtime entropy.
fn select_general_stack(raw_bytes: &[u8], marshal: MarshalChoice) -> (StackSelection, Vec<u8>) {
    let Some((&selector, entropy)) = raw_bytes.split_last() else {
        return (
            StackSelection {
                application: ApplicationChoice::AlwaysAccept,
                marshal,
                max_pending_acks: NZUsize!(2),
                ancestry_depth: 0,
            },
            vec![0],
        );
    };
    let application = ApplicationChoice::from_selector(selector);
    let max_pending_acks = match (selector >> 2) & 0b11 {
        0 => NZUsize!(1),
        1 => NZUsize!(2),
        2 => DEEP_PENDING_ACKS,
        _ => DEFAULT_MAX_PENDING_ACKS,
    };
    let ancestry_depth = (selector >> 4) & 0b11;
    let entropy = if entropy.is_empty() {
        vec![0]
    } else {
        entropy.to_vec()
    };
    (
        StackSelection {
            application,
            marshal,
            max_pending_acks,
            ancestry_depth,
        },
        entropy,
    )
}

/// The honest node that joined a Twins case from a floor, with its anchor height,
/// if any, the runtime's auditor state, and the simulated time at the end.
pub(super) type TwinsRun = (Option<(usize, Height)>, String, Duration);

/// Runs one Twins case, as a trusted continuation with `hook` (see
/// [run_twins_with_backend_and_hook]).
fn fuzz_marshal_twins_with<P, A, M>(
    input: MarshalTwinsInput,
    case_policy: CasePolicy,
    selection: StackSelection,
    entropy: Vec<u8>,
    hook: Option<Hook<P>>,
) -> TwinsRun
where
    P: Simplex,
    A: TwinsBlockBuilder<P>,
    M: TwinsMarshal<P, A> + TwinsMarshal<P, PrimaryApp<P>>,
{
    fuzz_marshal_twins_workload::<P, A, M, NoWorkload>(
        input,
        case_policy,
        selection,
        entropy,
        hook,
        NoWorkload,
        SecondInstance::Disrupter,
    )
}

/// [fuzz_marshal_twins_with] that runs `workload`.
fn fuzz_marshal_twins_workload<P, A, M, W>(
    input: MarshalTwinsInput,
    case_policy: CasePolicy,
    selection: StackSelection,
    entropy: Vec<u8>,
    hook: Option<Hook<P>>,
    workload: W,
    second: SecondInstance,
) -> TwinsRun
where
    P: Simplex,
    A: TwinsBlockBuilder<P>,
    W: StandardTwinsWorkload<P, A> + Send + Sync + 'static,
    M: TwinsMarshal<P, A> + TwinsMarshal<P, W::Primary>,
{
    let stack_label: Arc<str> = format!(
        "application={} marshal={} max_pending_acks={} ancestry_depth={}",
        selection.application,
        selection.marshal,
        selection.max_pending_acks,
        selection.ancestry_depth,
    )
    .into();
    #[cfg(test)]
    stack::labels::record(&stack_label);
    if *VERIFY_PROBE {
        eprintln!("[marshal-twins] selected stack: {stack_label}");
    }
    let probe_input: Arc<str> = format!("{:?}", MarshalTwinsInputDebug(&input)).into();
    let rng = FuzzRng::new(entropy.clone());
    let cfg = deterministic::Config::new().with_rng(rng);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|mut context| async move {
        let scenario_entropy = entropy.clone();
        let mut backend = MarshalTwinsBackend::<P, A, M, W>::new(
            input,
            probe_input,
            case_policy,
            selection,
            stack_label,
            entropy,
            workload,
            second,
        );
        run_twins_with_backend_and_hook::<P, _>(&mut context, &mut backend, scenario_entropy, hook)
            .await;
        (
            backend.floor_node,
            context.auditor().state(),
            context.current().epoch(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        assert_adversary_acted, assert_reached,
        marshal::end_to_end::{
            coding_stack::FaultScope,
            invariants::{REJECTED_PARENT_VOTE, REJECTED_VIEW_OFFER},
        },
        prepare_event,
    };
    use commonware_consensus::Handoff;
    use commonware_consensus_fuzz_core::{HANDOFF_DECISIONS, byzantine::TWIN_SECONDARY, reach};
    use commonware_utils::NZU32;

    /// The pinned extensions: single-view terms, no lookahead, `Wait`.
    fn pinned() -> MarshalTwinsInput {
        MarshalTwinsInput {
            marshal: MarshalMode::StandardDeferred,
            raw_bytes: Vec::new(),
            rounds: 1,
            case_selector: 0,
            sustained: false,
            strategy: StrategyChoice::AnyScope,
            trailing_blocks: 1,
            forwarding: commonware_consensus::simplex::ForwardPolicy::Disabled,
            floor: None,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            handoff: Handoff::Wait,
            fault_table: FaultTable::Sampled,
            fault_scope: FaultScope::Term,
        }
    }

    #[test]
    fn general_stack_samples_tight_and_deep_ack_windows() {
        let deferred = MarshalChoice::Deferred;
        assert_eq!(
            select_general_stack(&[0], deferred).0.max_pending_acks,
            NZUsize!(1)
        );
        assert_eq!(
            select_general_stack(&[0b100], deferred).0.max_pending_acks,
            NZUsize!(2),
        );
        assert_eq!(
            select_general_stack(&[0b1000], deferred).0.max_pending_acks,
            NZUsize!(8),
        );
        assert_eq!(
            select_general_stack(&[0b1100], deferred).0.max_pending_acks,
            DEFAULT_MAX_PENDING_ACKS,
        );
    }

    #[test]
    fn general_stack_samples_ancestry_depth() {
        let deferred = MarshalChoice::Deferred;
        assert_eq!(select_general_stack(&[0], deferred).0.ancestry_depth, 0);
        assert_eq!(
            select_general_stack(&[0b1_0000], deferred).0.ancestry_depth,
            1
        );
        assert_eq!(
            select_general_stack(&[0b11_0000], deferred)
                .0
                .ancestry_depth,
            3
        );
        assert_eq!(
            select_general_stack(&[0b11_0000], deferred)
                .0
                .max_pending_acks,
            NZUsize!(1)
        );
    }

    #[test]
    fn pending_ack_oracle_is_armed_only_for_reachable_windows() {
        assert_eq!(
            pending_ack_invariant_limit(DEEP_PENDING_ACKS),
            Some(DEEP_PENDING_ACKS)
        );
        assert_eq!(pending_ack_invariant_limit(DEFAULT_MAX_PENDING_ACKS), None);
    }

    #[test]
    fn probe_input_elides_raw_entropy() {
        let input = MarshalTwinsInput {
            raw_bytes: vec![0xAB; 1024],
            ..pinned()
        };

        let rendered = format!("{:?}", MarshalTwinsInputDebug(&input));
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171, 171"));
    }

    #[test]
    fn standard_twins_floor_node_joins_from_floor() {
        let input = MarshalTwinsInput {
            // Selector byte 0b11_0000: always-accept, deferred, one pending
            // ack, ancestry depth 3.
            raw_bytes: vec![0, 0b11_0000],
            strategy: StrategyChoice::SmallScope {
                fault_rounds: 1,
                fault_rounds_bound: 1,
            },
            trailing_blocks: 2,
            floor: Some(FloorStart { slot: 1, height: 3 }),
            ..pinned()
        };
        let (selection, entropy) = select_general_stack(&input.raw_bytes, MarshalChoice::Deferred);
        let mut floor_node = None;
        assert_adversary_acted(&[TWIN_SECONDARY], || {
            floor_node = fuzz_marshal_twins_with::<
                SimplexCertificateMock,
                SelectedBlockBuilderApp<
                    Ctx<SimplexCertificateMock>,
                    SchemeOf<SimplexCertificateMock>,
                >,
                SelectedMarshal,
            >(input, CasePolicy::General, selection, entropy, None)
            .0;
        });
        assert_eq!(
            floor_node.map(|(_, height)| height),
            Some(Height::new(3)),
            "floor node must anchor at the sampled height, not fall back to genesis",
        );
    }

    fn twins_input(rounds: u8) -> MarshalTwinsInput {
        MarshalTwinsInput {
            raw_bytes: vec![0, 0, 0, 0],
            rounds,
            ..pinned()
        }
    }

    #[test]
    fn standard_twins_secondary_acts() {
        assert_adversary_acted(&[TWIN_SECONDARY], || {
            fuzz_marshal_standard_twins(twins_input(2));
        });
    }

    /// The extensions: three-view terms, a lookahead of two and `handoff`.
    fn extended_input(rounds: u8, handoff: Handoff<()>) -> MarshalTwinsInput {
        MarshalTwinsInput {
            term_length: TermLength::new(NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            handoff,
            ..twins_input(rounds)
        }
    }

    /// Every handoff decision reaches an honest node's prepare on stable terms
    /// with a lookahead: on the general Twins under both applications (the
    /// selector byte picks the faulty one, whose own prepare answers), and on
    /// both split-header Twins. Seeds run until a case gives an honest node a
    /// term start over an uncertified parent.
    #[test]
    fn standard_twins_prepare_under_every_decision() {
        /// A target, its rounds and the stack selector byte it runs with.
        type Target = (fn(MarshalTwinsInput), u8, u8);
        let targets: [Target; 4] = [
            (fuzz_marshal_standard_twins, 2, 0),
            (fuzz_marshal_standard_twins, 2, 1),
            (
                fuzz_marshal_standard_deferred_cert_mock_twins_split_header,
                4,
                0,
            ),
            (
                fuzz_marshal_standard_inline_cert_mock_twins_split_header,
                4,
                0,
            ),
        ];
        for handoff in HANDOFF_DECISIONS {
            let event = prepare_event(handoff);
            for (run, rounds, selector) in targets {
                assert_reached(&[event], || {
                    for seed in 0..16u8 {
                        run(MarshalTwinsInput {
                            raw_bytes: vec![seed, 0, 0, selector],
                            ..extended_input(rounds, handoff)
                        });
                        if reach::count(event) > 0 {
                            break;
                        }
                    }
                });
            }
        }
    }

    /// Under the faulty application rejecting term ends and `Vote` on terms of
    /// two and three views, an honest leader votes early over a parent its
    /// application rejects: the block ending the previous term certifies
    /// nowhere, while the term's earlier views certify and leave it without a
    /// nullification. Seeds run until one run reaches it.
    #[test]
    fn faulty_twins_vote_over_a_rejected_term_end() {
        for term in [2u32, 3] {
            assert_reached(&[REJECTED_PARENT_VOTE], || {
                for seed in 0..32u8 {
                    reach::reset();
                    fuzz_marshal_standard_twins(MarshalTwinsInput {
                        raw_bytes: vec![seed, 0, 0, 1],
                        term_length: TermLength::new(NZU32!(term)),
                        fault_table: FaultTable::RejectTermEnds,
                        ..extended_input(4, Handoff::Vote(()))
                    });
                    if reach::count(REJECTED_PARENT_VOTE) > 0 {
                        eprintln!("rejected term end at term length {term}: seed {seed}");
                        break;
                    }
                }
            });
        }
    }

    /// Under the sampled faulty table and `Vote` on stable terms, an honest
    /// leader votes early over a parent in a round its application rejects: the
    /// compromised identity's block, which ended its term uncertified. Few seeds
    /// reach it; seeds run until one run does.
    #[test]
    fn faulty_twins_vote_over_a_rejected_offer() {
        assert_reached(&[REJECTED_PARENT_VOTE], || {
            for seed in 0..64u8 {
                reach::reset();
                fuzz_marshal_standard_twins(MarshalTwinsInput {
                    raw_bytes: vec![seed, 0, 0, 1],
                    ..extended_input(4, Handoff::Vote(()))
                });
                if reach::count(REJECTED_PARENT_VOTE) > 0 {
                    break;
                }
            }
        });
    }

    /// With a faulty application the compromised identity, whose application
    /// accepts everything, proposes in views the honest applications reject.
    /// Seeds run until one such proposal is offered to an honest node.
    #[test]
    fn rejected_view_offers_are_reached() {
        assert_reached(&[REJECTED_VIEW_OFFER], || {
            for seed in 0..64u8 {
                // Selector byte 1: faulty application over the deferred wrapper.
                fuzz_marshal_standard_twins(MarshalTwinsInput {
                    raw_bytes: vec![seed, 1],
                    rounds: 4,
                    ..pinned()
                });
                if reach::count(REJECTED_VIEW_OFFER) > 0 {
                    break;
                }
            }
        });
    }

    /// Each Twins entry builds the stack its input's `marshal` field names: the
    /// general entry reads the field as decoded, and the split-header and coding
    /// entries set their own mode before the run.
    #[test]
    fn twins_entries_run_the_mode_of_their_field() {
        /// An entry, the mode its input carries, its rounds and the label part
        /// its run must show.
        type Entry = (fn(MarshalTwinsInput), MarshalMode, u8, &'static str);
        let entries: [Entry; 6] = [
            (
                fuzz_marshal_standard_twins,
                MarshalMode::StandardDeferred,
                2,
                "marshal=deferred",
            ),
            (
                fuzz_marshal_standard_twins,
                MarshalMode::StandardInline,
                2,
                "marshal=inline",
            ),
            (
                fuzz_marshal_standard_deferred_cert_mock_twins_split_header,
                MarshalMode::StandardInline,
                4,
                "marshal=deferred",
            ),
            (
                fuzz_marshal_standard_inline_cert_mock_twins_split_header,
                MarshalMode::StandardDeferred,
                4,
                "marshal=inline",
            ),
            (
                fuzz_marshal_coding_twins::<SimplexCertificateMock>,
                MarshalMode::StandardDeferred,
                2,
                "marshal=coding",
            ),
            (
                fuzz_marshal_coding_twins::<SimplexCertificateMock>,
                MarshalMode::StandardInline,
                2,
                "marshal=coding",
            ),
        ];
        for (run, marshal, rounds, expected) in entries {
            stack::labels::take();
            run(MarshalTwinsInput {
                marshal,
                ..twins_input(rounds)
            });
            let labels = stack::labels::take();
            assert_eq!(labels.len(), 1, "{marshal:?}: {labels:?}");
            assert!(
                labels[0].contains(expected),
                "{marshal:?}: {expected} not in {labels:?}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "harness bug")]
    fn standard_twins_refuse_the_coding_mode() {
        run_standard_twins(
            MarshalTwinsInput {
                marshal: MarshalMode::Coding,
                ..twins_input(2)
            },
            None,
        );
    }

    #[test]
    #[should_panic(expected = "harness bug")]
    fn split_header_twins_refuse_another_wrapper() {
        run_split_header_twins::<DeferredMarshal>(
            MarshalTwinsInput {
                marshal: MarshalMode::StandardInline,
                ..twins_input(4)
            },
            MarshalChoice::Deferred,
            None,
        );
    }

    #[test]
    fn standard_deferred_split_header_twins_secondary_acts() {
        assert_adversary_acted(&[TWIN_SECONDARY], || {
            fuzz_marshal_standard_deferred_cert_mock_twins_split_header(twins_input(4));
        });
    }

    #[test]
    fn standard_inline_split_header_twins_secondary_acts() {
        assert_adversary_acted(&[TWIN_SECONDARY], || {
            fuzz_marshal_standard_inline_cert_mock_twins_split_header(twins_input(4));
        });
    }
}
