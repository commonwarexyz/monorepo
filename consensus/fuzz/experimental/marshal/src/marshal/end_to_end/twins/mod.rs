//! End-to-end Simplex Twins mutators over standard and coding marshal.
//!
//! The compromised identity runs one full Simplex engine plus a Byzantine
//! secondary with the same signing key. Their vote, certificate, and resolver
//! channels are split by the shared Twins helpers. Every correct engine and the
//! compromised primary use a real marshal/application data path. Standard
//! selects an Inline or Deferred wrapper and uses the general Disrupter;
//! coding uses Marshaled directly and a Commitment-typed double-voter.
//!
//! The general standard and coding campaigns may hold one honest node back and
//! start it from a floor once the cluster has finalized the anchor, so marshal
//! syncs from a finalization instead of genesis.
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
    BLOCKS_PER_EPOCH,
    app::{
        AlwaysAcceptBlockBuilderApp, ApplicationChoice, BlockContextRegistry, DeliveryReporter,
        FaultTable, FaultyConfig, NodeRole, SelectedBlockBuilderApp,
    },
    finalized_log::FinalizedLog,
    input::{FloorStart, MarshalMode, MarshalTwinsInput},
    invariants::{self, CertificationAgreementInvariant, HeaderMismatchInvariant, Liveness},
    modes,
    ring::{NoWorkload, StandardTwinsWorkload},
    trace_oracle::{self, TraceProfile},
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
    types::{Epoch, FixedEpocher, Height, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    NAMESPACE, NetworkChannels, SimplexCertificateMock, TwinsBackend, TwinsCase, TwinsDisrupter,
    TwinsElector, TwinsSetup, TwinsTopology,
    continuation::{
        Channel, Hook, ReplicaTap, Role, gate, tap_automaton, tap_elector, tap_reporter,
    },
    ingress::Sample,
    knobs::KnobPlan,
    reach, run_twins_with_backend_and_hook,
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
use commonware_runtime::{Clock as _, Handle, Supervisor as _, deterministic};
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
    collections::{BTreeSet, HashMap},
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
    <<P as Simplex>::Scheme as commonware_cryptography::certificate::Roster>::Name;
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
    /// The honest nodes at the end of the run, for RD-2 and RF-8.
    honest: Vec<usize>,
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
    /// The finalizations the honest engines reported.
    finalized: invariants::HonestFinalizations,
    /// What every marshal wrote to its finalized stores.
    log: FinalizedLog,
    /// Every finalization read while the floor node waited for its anchor, as
    /// the reading node, the height and the finalized block, judged against
    /// the deliveries at the end of the run.
    floor_reads: BTreeSet<(usize, Height, Sha256Digest)>,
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
            honest: Vec::new(),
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
            invariants::FinalizationTap::new(tap_reporter(tap, builder), state.finalized.clone()),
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
            .map(|(idx, _)| (*idx, state.validators[*idx].mailbox.clone()))
            .collect::<Vec<_>>();
        // A workload's node also waits, within the same deadline, for the floor
        // copy of the finalized block.
        let waits_for_copy = self.workload.waits_for_floor_copy();
        let workload = &self.workload;
        // Invariant: finalization_matches_delivery, judged at the end of the
        // run, when every delivery at the anchor height has happened.
        let reads = &mut state.floor_reads;
        let anchor = select! {
            anchor = async {
                loop {
                    for (idx, mailbox) in &references {
                        if let Some(finalization) = mailbox.get_finalization(pending.height).await {
                            reads.insert((*idx, pending.height, finalization.proposal.payload));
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
                // so the floor actor recovers only the stored genesis block. Its
                // counters go with it, so RD-2 reads them first.
                super::runner::check_ingress(context, "index", &[pending.idx], Sample::Optional);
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
                    &state.log,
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
        let log = FinalizedLog::default();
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
                &log,
            )
            .await;
            let networks = register_engine_networks::<P>(context, &oracle, validator.clone()).await;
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
            finalized: invariants::HonestFinalizations::default(),
            log,
            floor_reads: BTreeSet::new(),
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
            &KnobPlan::DEFAULT,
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
            &KnobPlan::DEFAULT,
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
        reach::record(reach::labels::oracle::SAFETY_MEASURED);
        self.workload.check_end();
        // The compromised primary's engines carry its index too, so RD-2 judges
        // only the honest indices, once the run's auditor state is read.
        self.honest = state.honest.iter().map(|(idx, _)| *idx).collect();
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
        // application's verdict on the embedded context; Inline answers for it
        // by the rounds it finalizes.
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
        invariants::check_finalization_reads(
            &state.honest,
            &state.floor_reads.iter().copied().collect::<Vec<_>>(),
            &self.stack_label,
        );
        invariants::check_finalized_delivery(
            &state.honest,
            &state.finalized,
            &state.log,
            &self.stack_label,
        );
        if self.marshal_choice == MarshalChoice::Inline {
            invariants::check_inline_rejected_rounds(
                &state.finalized,
                &state.log,
                |digest| state.block_contexts.height_of(digest),
                &FixedEpocher::new(BLOCKS_PER_EPOCH),
                |round| A::rejects_round(self.application_choice, self.app_config, round),
                &self.stack_label,
            );
        }
    }

    async fn check_blocks(
        &mut self,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
    ) {
        invariants::check_network_blocks(oracle, participants, |index| {
            self.honest.contains(&index)
        })
        .await;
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
/// input's `marshal` field. Cluster: `N4F1C3` Twins, general campaign. Liveness: checked
/// under every handoff. App: from fuzz input (always-accept or faulty; the
/// faulty one acts only inside the scripted prefix, so it never makes the run
/// safety-only).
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
/// `N4F1C3` Twins, `SplitHeader` strategy. Liveness: as the general campaign.
/// App: fixed always-accept.
pub fn fuzz_marshal_standard_deferred_cert_mock_twins_split_header(mut input: MarshalTwinsInput) {
    input.marshal = MarshalMode::StandardDeferred;
    let _ = run_split_header_twins::<DeferredMarshal>(input, MarshalChoice::Deferred, None);
}

/// Crypto: `SimplexCertificateMock`. Marshal: standard, inline. Cluster:
/// `N4F1C3` Twins, `SplitHeader` strategy. Liveness: as the general campaign.
/// App: fixed always-accept.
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
    // With the fuzz log on, the run prints the counts it reached.
    let _reach = reach::RunLog::start();
    let rng = FuzzRng::new(entropy.clone());
    let cfg = deterministic::Config::new().with_rng(rng);
    // Every run without a continuation takes a size plan.
    let _sizes = hook
        .is_none()
        .then(|| commonware_consensus_fuzz_core::sizes::arm(&input.raw_bytes));
    modes::record_marshal_twins_modes(&input);
    modes::record_armed_faults();
    // A Twins run splits one compromised identity in two, and stays in epoch
    // zero.
    let trace_profile = TraceProfile {
        all_honest: false,
        single_epoch: true,
    };
    let executor = deterministic::Runner::new(cfg);

    trace_oracle::start(trace_profile, executor, |mut context| async move {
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
        // A metrics read is an auditor event, so RD-2 runs after the state is
        // read. A run that selected no case judges no node.
        let state = context.auditor().state();
        if !backend.honest.is_empty() {
            super::runner::check_ingress(&context, "index", &backend.honest, Sample::Required);
        }
        (backend.floor_node, state, context.current().epoch())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::end_to_end::coding_stack::FaultScope;
    use commonware_consensus::Handoff;
    use commonware_macros::test_group;
    use commonware_runtime::Runner as _;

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

    /// A checked post-prefix wait whose stall the workload excuses records
    /// the run as safety-only and not as checked.
    #[test]
    fn an_excused_stall_records_no_checked_liveness() {
        deterministic::Runner::default().start(|context| async move {
            let honest = vec![(1, Application::<B<SimplexCertificateMock>>::manual_ack())];
            let excused = Arc::new(std::sync::atomic::AtomicBool::new(true));
            reach::reset();
            wait_for_liveness(
                &context,
                &honest,
                View::zero(),
                1,
                Arc::from("test"),
                Liveness::Checked,
                Some(excused),
            )
            .await;
            assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 0);
            assert_eq!(reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY), 1);
            reach::reset();
        });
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

    fn twins_input(rounds: u8) -> MarshalTwinsInput {
        MarshalTwinsInput {
            raw_bytes: vec![0, 0, 0, 0],
            rounds,
            ..pinned()
        }
    }

    /// A general Twins input, always-accepting, with a `Stage` handoff,
    /// three-view terms and a lookahead of two.
    fn stage_twins_input(trailing_blocks: u8) -> MarshalTwinsInput {
        MarshalTwinsInput {
            raw_bytes: vec![0, 0b11_0000],
            trailing_blocks,
            term_length: TermLength::new(commonware_utils::NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            handoff: Handoff::Stage(()),
            ..pinned()
        }
    }

    /// A `Stage` Twins run over multi-view terms with lookahead checks
    /// post-prefix progress: more trailing blocks than an epoch holds fail it.
    #[test_group("slow")]
    #[test]
    #[should_panic(expected = "marshal Twins mutator made no post-prefix progress")]
    fn stage_twins_stall_fails_liveness() {
        let unreachable = u8::try_from(super::super::MAX_REQUIRED + 1).expect("an epoch fits u8");
        let _ = run_standard_twins(stage_twins_input(unreachable), None);
    }

    /// A `Stage` Twins run over multi-view terms with lookahead passes.
    #[test]
    fn stage_twins_run_passes() {
        let _ = run_standard_twins(stage_twins_input(1), None);
    }

    /// [`stage_twins_input`] with a `Vote` handoff.
    fn vote_twins_input(trailing_blocks: u8) -> MarshalTwinsInput {
        MarshalTwinsInput {
            handoff: Handoff::Vote(()),
            ..stage_twins_input(trailing_blocks)
        }
    }

    /// A `Vote` Twins run over multi-view terms with lookahead checks
    /// post-prefix progress under the cyclic elector: more trailing blocks
    /// than an epoch holds fail it.
    #[test_group("slow")]
    #[test]
    #[should_panic(expected = "marshal Twins mutator made no post-prefix progress")]
    fn vote_twins_stall_fails_liveness() {
        let unreachable = u8::try_from(super::super::MAX_REQUIRED + 1).expect("an epoch fits u8");
        let _ = run_standard_twins(vote_twins_input(unreachable), None);
    }

    /// A `Vote` Twins run over multi-view terms with lookahead passes and
    /// ends in the same state at the same time when it runs again.
    #[test]
    fn vote_twins_runs_pass_and_repeat() {
        let run = || run_standard_twins(vote_twins_input(1), None);
        assert_eq!(run(), run());
    }

    /// The Twins control of the delivery tie: every honest engine's
    /// finalizations of the first finalized round are recorded as another
    /// block.
    #[test]
    #[should_panic(expected = "Invariant violation: delivered_blocks_are_finalized:")]
    fn twins_misrecorded_finalization_fails_the_delivery_tie() {
        let _planted = super::super::invariants::plant::other_finalization();
        let _ = run_standard_twins(stage_twins_input(1), None);
    }

    /// The Twins control of the walk below each finalization.
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: below the finalization"
    )]
    fn twins_misrecorded_ancestor_fails_the_delivery_tie() {
        let _planted = super::super::invariants::plant::other_ancestor();
        let _ = run_standard_twins(stage_twins_input(1), None);
    }

    /// Planted control of the floor read: the finalization the floor node
    /// starts from is recorded as another block, so the deliveries at its
    /// height no longer match it at the end of the run.
    #[test]
    #[should_panic(expected = "Invariant violation: finalization_matches_delivery:")]
    fn twins_misrecorded_floor_read_fails() {
        let _planted = super::super::invariants::plant::other_read();
        let input = MarshalTwinsInput {
            raw_bytes: vec![0, 0b11_0000],
            strategy: StrategyChoice::SmallScope {
                fault_rounds: 1,
                fault_rounds_bound: 1,
            },
            trailing_blocks: 2,
            floor: Some(super::super::FloorStart { slot: 1, height: 3 }),
            ..pinned()
        };
        let _ = run_standard_twins(input, None);
    }

    /// A checked Twins wait counts a node at the epoch ceiling as done and
    /// reports a wait that ends with every node there and no block past the
    /// prefix as unmeasured; a target past the epoch, or a safety-only wait,
    /// is never capped.
    #[test]
    fn post_prefix_counts_the_epoch_ceiling_as_done() {
        use stack::{PostPrefix, post_prefix};
        let ceiling = super::super::MAX_REQUIRED;
        let checked = Liveness::Checked;
        for (progress, expected) in [
            (vec![(3, 10), (4, 12), (3, ceiling)], PostPrefix::Reached),
            (vec![(2, ceiling), (3, 10)], PostPrefix::Reached),
            (vec![(0, ceiling), (1, ceiling)], PostPrefix::Reached),
            (vec![(0, ceiling), (0, ceiling)], PostPrefix::Unmeasured),
            (vec![(0, ceiling - 1), (3, 10)], PostPrefix::Waiting),
            (vec![(0, ceiling), (2, 15)], PostPrefix::Waiting),
            (Vec::new(), PostPrefix::Reached),
        ] {
            assert_eq!(post_prefix(&progress, 3, checked), expected, "{progress:?}");
        }
        let saturated = [(0, ceiling), (0, ceiling)];
        let impossible = usize::try_from(ceiling + 1).expect("an epoch fits usize");
        assert_eq!(
            post_prefix(&saturated, impossible, checked),
            PostPrefix::Waiting
        );
        assert_eq!(
            post_prefix(&saturated, 3, Liveness::SafetyOnly),
            PostPrefix::Waiting
        );
        assert_eq!(
            post_prefix(&[(3, ceiling), (3, 5)], 3, Liveness::SafetyOnly),
            PostPrefix::Reached
        );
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

    /// A live control of the Inline round check on the standard Twins
    /// runner: with every round counted as one the applications reject, the
    /// blocks the run finalizes below the epoch's last height fail it.
    #[test]
    #[should_panic(expected = "inline_rejected_rounds_finalize_boundaries: round")]
    fn an_inline_twins_run_finalizing_rejected_rounds_fails_the_round_check() {
        let _plant = invariants::plant::rejected_rounds();
        fuzz_marshal_standard_twins(MarshalTwinsInput {
            marshal: MarshalMode::StandardInline,
            ..twins_input(2)
        });
    }

    /// A live control of RF-8 on the standard Twins runner: an honest node
    /// that blocks another honest node fails the end-of-run check.
    #[test]
    #[should_panic(expected = "RF-8 violated")]
    fn a_planted_honest_block_fails_the_standard_twins_run() {
        let _plant = invariants::plant::block(invariants::plant::Peer::Honest);
        fuzz_marshal_standard_twins(twins_input(2));
    }

    /// A live control of RF-8 on the coding Twins runner: an honest node that
    /// blocks another honest node fails the end-of-run check.
    #[test]
    #[should_panic(expected = "RF-8 violated")]
    fn a_planted_honest_block_fails_the_coding_twins_run() {
        let _plant = invariants::plant::block(invariants::plant::Peer::Honest);
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(twins_input(2));
    }

    /// The healthy side of the coding Twins RD-1 and RB-1 controls: the same
    /// run with nothing planted passes.
    #[test]
    fn a_coding_twins_run_passes_its_shard_checks() {
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(twins_input(2));
    }

    /// A live control of RD-1 on the coding Twins runner: a decoded shard an
    /// honest engine dropped at a full mailbox fails the run.
    #[test]
    #[should_panic(expected = "RD-1 violated")]
    fn a_planted_shard_drop_fails_the_coding_twins_run() {
        use super::super::runner::{
            ShardSite,
            seams::{ShardPlant, plant_shard_fault},
        };
        let _plant = plant_shard_fault(ShardPlant::Dropped, ShardSite::End);
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(twins_input(2));
    }

    /// A live control of the RD-1 blind guard on the coding Twins runner: a
    /// run that waited for honest progress and judges no decode sample fails.
    #[test]
    #[should_panic(expected = "RD-1 blind")]
    fn a_coding_twins_run_without_a_decode_sample_fails_rd1_blind() {
        use super::super::runner::{
            ShardSite,
            seams::{ShardPlant, plant_shard_fault},
        };
        let _plant = plant_shard_fault(ShardPlant::NoDecodeSample, ShardSite::End);
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(twins_input(2));
    }

    /// A live control of RB-1 on the coding Twins runner: an honest shard
    /// engine caching more blocks than its record window fails the run.
    #[test]
    #[should_panic(expected = "RB-1 violated")]
    fn a_planted_cache_overflow_fails_the_coding_twins_run() {
        use super::super::runner::{
            ShardSite,
            seams::{ShardPlant, plant_shard_fault},
        };
        let _plant = plant_shard_fault(ShardPlant::OverWindow, ShardSite::End);
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(twins_input(2));
    }

    /// The other side of the Twins RF-8 controls: an honest node that blocks
    /// the compromised identity passes on both Twins runners.
    #[test]
    fn a_planted_block_of_the_compromised_identity_passes_rf8() {
        {
            let _plant = invariants::plant::block(invariants::plant::Peer::Compromised);
            fuzz_marshal_standard_twins(twins_input(2));
        }
        let _plant = invariants::plant::block(invariants::plant::Peer::Compromised);
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(twins_input(2));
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
}
