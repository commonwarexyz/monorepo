//! End-to-end Simplex Twins mutator over coding marshal.
//!
//! Coding uses [`Marshaled`](commonware_consensus::simplex::marshal::coding::Marshaled)
//! directly; the standard marshal's Deferred and Inline wrappers do not
//! participate in this target.
//!
//! As on the general standard campaign, an input's floor holds one honest node
//! back until the cluster has finalized its anchor, then starts its coding
//! marshal from `Start::Floor` and its engine from the same finalization.

use super::{
    super::{
        app::{
            AlwaysAcceptBlockBuilderApp, ApplicationChoice, BlockContextRegistry, FaultTable,
            FaultyConfig, NodeRole, SelectedBlockBuilderApp,
        },
        coding_disrupter::{self, CodingFaults},
        coding_stack::{
            CodingB, CodingCtx, CodingValidator, CommitmentOf, DigestLookups, FaultyProposer,
            ProposalFault, coding_genesis, coding_marshaled, sample_shards_mailbox_size,
            setup_validator_coding, start_engine_coding_with_networks,
            start_engine_coding_with_partition,
        },
        finalized_log::FinalizedLog,
        input::{FloorStart, MarshalMode, MarshalTwinsInput},
        invariants::{self, CertificationAgreementInvariant, HeaderMismatchInvariant, Liveness},
        ring::{CodingTwinsWorkload, NoWorkload},
        trace_oracle::{self, TraceProfile},
        trusted::CodingReads,
    },
    DEEP_PENDING_ACKS, FLOOR_START_DEADLINE, MAX_CASES, MarshalTwinsInputDebug, ObservedMarshal,
    PendingFloorNode, PublicKeyOf, SchemeOf, SecondInstance, TwinsRun, VERIFY_PROBE,
    record_case_outcome,
    stack::{
        DEFAULT_MAX_PENDING_ACKS, POLL, register_engine_networks, setup_network,
        setup_network_links, wait_for_liveness,
    },
};
use commonware_consensus::{
    CertifiableBlock as _,
    simplex::{
        Floor,
        marshal::{
            Start,
            mocks::{
                application::Application,
                harness::{LINK, NUM_VALIDATORS},
            },
        },
        mocks::twins,
        scheme::Scheme as SimplexScheme,
    },
    types::{Epoch, Height, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    NAMESPACE, NetworkChannels, TwinsBackend, TwinsCase, TwinsDisrupter, TwinsElector, TwinsSetup,
    TwinsTopology,
    continuation::{Channel, Hook, ReplicaTap, Role, gate, tap_elector, tap_finalized},
    ingress::Sample,
    knobs::KnobPlan,
    reach, run_twins_with_backend_and_hook,
    simplex::Simplex,
};
use commonware_cryptography::{
    Committable as _, Digestible as _, certificate::ConstantProvider,
    sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::{
    Receiver, Sender,
    simulated::{Link, Oracle, SplitOrigin},
};
use commonware_runtime::{Clock as _, Handle, Supervisor as _, deterministic, reschedule};
use commonware_utils::{FuzzRng, NZUsize, SystemTimeExt as _};
use std::{
    collections::{BTreeSet, HashMap},
    marker::PhantomData,
    num::NonZeroUsize,
    sync::{Arc, atomic::Ordering},
};

type PrimaryApp<P> = AlwaysAcceptBlockBuilderApp<CodingCtx<P>, SchemeOf<P>, CodingB<P>>;
type HonestApp<P> = SelectedBlockBuilderApp<CodingCtx<P>, SchemeOf<P>, CodingB<P>>;

/// Reach event: the held-back honest node started its coding marshal from
/// `Start::Floor` and its engine from the same finalization.
pub(crate) const FLOOR_START: &str = "marshal_coding_twins_floor_start";

/// Stack axes decoded from the reserved selector byte of the coding Twins tape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CodingStackSelection {
    application: ApplicationChoice,
    max_pending_acks: NonZeroUsize,
    /// Ancestors the honest applications walk past the parent.
    ancestry_depth: u8,
    /// Whether honest applications issue digest-keyed marshal lookups.
    digest_lookups: bool,
    /// Header fault of the compromised identity's proposals.
    proposal_fault: Option<ProposalFault>,
}

struct CodingTwinsBackend<P: Simplex, W = NoWorkload> {
    input: MarshalTwinsInput,
    app_config: FaultyConfig,
    selection: CodingStackSelection,
    shards_mailbox_size: NonZeroUsize,
    probe_input: Arc<str>,
    stack_label: Arc<str>,
    /// Views the secondary's sampled faulty views move by: past a trusted
    /// continuation's release, 0 without one.
    view_offset: u64,
    /// The honest node held back for a floor start, by honest spawn order,
    /// and its anchor height.
    floor: Option<FloorStart>,
    /// The node that started from a floor, and its anchor height.
    floor_node: Option<(usize, Height)>,
    /// The workload the run takes; [NoWorkload] leaves the run as it is.
    workload: W,
    /// The second instance of the Byzantine identity.
    second: SecondInstance,
    /// The honest nodes at the end of the run, for RF-8, RD-1, RB-1 and RD-2.
    honest: Vec<usize>,
    /// Whether the run waited for honest progress past the prefix under
    /// checked liveness.
    progress_checked: bool,
    _marker: PhantomData<fn() -> P>,
}

struct CodingTwinsState<P: Simplex> {
    oracle: Oracle<PublicKeyOf<P>, deterministic::Context>,
    validators: Vec<CodingValidator<P>>,
    honest: Vec<(usize, Application<CodingB<P>>)>,
    primaries: Vec<(usize, Application<CodingB<P>>)>,
    pending_floor: Option<PendingFloorNode<P>>,
    /// The honest node started from a floor, with its anchor height.
    floor_node: Option<(usize, Height)>,
    certification_agreement: CertificationAgreementInvariant<CommitmentOf<P>>,
    block_contexts: BlockContextRegistry<CodingCtx<P>>,
    genesis_digest: commonware_cryptography::sha256::Digest,
    genesis_commitment: CommitmentOf<P>,
    /// A trusted continuation's taps, by participant; empty without one.
    taps: Vec<Option<Arc<ReplicaTap<P>>>>,
    /// The twin pair's tasks, by role, kept only under a continuation.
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

impl<P: Simplex, W> CodingTwinsBackend<P, W> {
    fn new(
        mut input: MarshalTwinsInput,
        selection: CodingStackSelection,
        probe_input: Arc<str>,
        stack_label: Arc<str>,
        entropy: Vec<u8>,
        workload: W,
        second: SecondInstance,
    ) -> Self
    where
        W: CodingTwinsWorkload<P>,
    {
        if !workload.holds_floor_node() {
            input.floor = None;
        }
        let mut rng = FuzzRng::new(entropy);
        // The sampled table is drawn either way, so the shard mailbox keeps its sample.
        let sampled = FaultyConfig::new(&mut rng, input.rounds, input.term_length);
        let app_config = match input.fault_table {
            FaultTable::Sampled => sampled,
            FaultTable::RejectTermEnds => {
                FaultyConfig::rejecting_term_ends(input.rounds, input.term_length)
            }
        };
        let shards_mailbox_size = sample_shards_mailbox_size(&mut rng);
        let floor = input.floor;
        Self {
            input,
            app_config,
            selection,
            shards_mailbox_size,
            probe_input,
            stack_label,
            view_offset: 0,
            floor,
            floor_node: None,
            workload,
            second,
            honest: Vec::new(),
            progress_checked: false,
            _marker: PhantomData,
        }
    }

    fn report_empty_case(&self) {
        record_case_outcome(false, &self.stack_label);
        if *VERIFY_PROBE {
            panic!(
                "marshal coding Twins generated no case: strategy={:?} stack={} input={}",
                self.input.strategy, self.stack_label, self.probe_input,
            );
        }
    }

    /// The anchor height of the honest node spawned `slot`-th when it is the
    /// one held back for a floor start.
    fn holds_back(&self, slot: usize) -> Option<Height> {
        self.floor
            .filter(|floor| usize::from(floor.slot) == slot)
            .map(|floor| Height::new(floor.height.into()))
    }

    /// The bound of the delivery reporter's pending-acknowledgement check.
    fn pending_ack_invariant_limit(&self) -> Option<NonZeroUsize> {
        (self.selection.max_pending_acks.get() <= DEEP_PENDING_ACKS.get())
            .then_some(self.selection.max_pending_acks)
    }
}

impl<P, W> CodingTwinsBackend<P, W>
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
    W: CodingTwinsWorkload<P>,
{
    /// Starts honest node `idx` on its coding marshal: its application, the
    /// marshaled wrapper and its Simplex engine from `floor`.
    #[allow(clippy::too_many_arguments)]
    fn start_honest(
        &self,
        context: deterministic::Context,
        state: &mut CodingTwinsState<P>,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        scheme: SchemeOf<P>,
        validator: PublicKeyOf<P>,
        idx: usize,
        elector: TwinsElector<P>,
        floor: Floor<SchemeOf<P>, CommitmentOf<P>>,
        channels: NetworkChannels<PublicKeyOf<P>>,
    ) {
        let tap = state.taps.get(idx).cloned().flatten();
        let tap = tap.as_ref();
        let node = &state.validators[idx];
        if let Some(tap) = tap {
            tap.set_reads(Arc::new(CodingReads::<P>::new(node.mailbox.clone())));
        }
        let application = DigestLookups::<P, _>::new(
            HonestApp::<P>::new(
                NodeRole::Honest,
                self.selection.application,
                self.app_config,
                None,
                self.input.handoff,
            )
            .with_ancestry_depth(self.selection.ancestry_depth)
            .with_block_contexts(state.block_contexts.clone()),
            self.selection.digest_lookups.then(|| node.mailbox.clone()),
        );
        let application = self.workload.honest(
            idx,
            state.genesis_digest,
            &state.block_contexts,
            application,
        );
        let marshaled = coding_marshaled::<P, _>(
            &context,
            ConstantProvider::new(scheme.clone()),
            application,
            node.mailbox.clone(),
            node.shards.clone(),
        );
        let observed = ObservedMarshal {
            validator: idx,
            probe_input: self.probe_input.clone(),
            context: Arc::new(commonware_utils::sync::Mutex::new(
                context.child("automaton_invariants"),
            )),
            inner: marshaled.clone(),
            certification_agreement: state.certification_agreement.clone(),
            header_mismatch: HeaderMismatchInvariant::<P, FaultyConfig, CommitmentOf<P>>::coding(
                self.selection.application,
                self.app_config,
                HonestApp::<P>::rejects,
                state.block_contexts.clone(),
                self.stack_label.clone(),
            ),
            verified: self.workload.verified(),
            refused_blocks: self.workload.refused_blocks(),
        };
        let ((vote_sender, vote_receiver), (certificate_sender, certificate_receiver), resolver) =
            channels;
        let (resolver_sender, resolver_receiver) = resolver;
        drop(start_engine_coding_with_networks::<P, _, _, _, _>(
            context,
            oracle.control(validator.clone()),
            validator,
            scheme,
            tap_elector(tap, elector),
            observed,
            marshaled.clone(),
            invariants::FinalizationTap::new(
                tap_finalized(tap, marshaled),
                state.finalized.clone(),
            ),
            floor,
            self.input.forwarding,
            &KnobPlan::DEFAULT,
            (vote_sender, gate(tap, vote_receiver, Channel::Vote)),
            (
                certificate_sender,
                gate(tap, certificate_receiver, Channel::Certificate),
            ),
            (
                resolver_sender,
                gate(tap, resolver_receiver, Channel::Resolver),
            ),
        ));
        state.honest.push((idx, node.application.clone()));
    }

    /// Starts the held-back node once another honest node has finalized its
    /// anchor height: its coding marshal from `Start::Floor` and its engine
    /// from the same finalization. Past the deadline, the node starts from
    /// genesis instead so the liveness verdict keeps its usual meaning.
    async fn start_floor_node(
        &mut self,
        context: &deterministic::Context,
        state: &mut CodingTwinsState<P>,
        pending: PendingFloorNode<P>,
    ) {
        let references = state
            .honest
            .iter()
            .map(|(idx, _)| (*idx, state.validators[*idx].mailbox.clone()))
            .collect::<Vec<_>>();
        // Invariant: finalization_matches_delivery, judged at the end of the
        // run, when every delivery at the anchor height has happened.
        let reads = &mut state.floor_reads;
        let anchor = select! {
            finalization = async {
                loop {
                    for (idx, mailbox) in &references {
                        if let Some(finalization) = mailbox.get_finalization(pending.height).await {
                            reads.insert((*idx, pending.height, finalization.proposal.payload.block()));
                            return finalization;
                        }
                    }
                    context.sleep(POLL).await;
                }
            } => Some(finalization),
            _ = context.sleep(FLOOR_START_DEADLINE) => None,
        };
        let floor = match anchor {
            Some(finalization) => {
                // The genesis-started marshal actor and shard engine have run
                // since setup and hold the node's partitions. They stop, and
                // the executor drops them in one more pass, before their
                // replacement opens the same partitions from `Start::Floor`.
                // Their metrics go with them, so RD-2, RD-1 and RB-1 judge them
                // first. They may stop before their first decode, so RD-1 here
                // needs no sample.
                super::super::runner::check_ingress(
                    context,
                    "index",
                    &[pending.idx],
                    Sample::Optional,
                );
                super::super::runner::check_labelled_shard_engines(
                    context,
                    "index",
                    &[pending.idx],
                    coding_disrupter::check_no_dropped_shards_so_far,
                    super::super::runner::ShardSite::FloorStart,
                );
                let [actor, shards] = state.validators.remove(pending.idx).tasks;
                actor.abort();
                shards.abort();
                let _ = actor.await;
                let _ = shards.await;
                reschedule().await;
                let mut oracle = state.oracle.clone();
                let workload = &self.workload;
                let validator = setup_validator_coding::<P, _>(
                    pending.context.child("marshal"),
                    &mut oracle,
                    pending.validator.clone(),
                    ConstantProvider::new(pending.scheme.clone()),
                    Start::Floor(finalization.clone()),
                    self.selection.max_pending_acks,
                    self.pending_ack_invariant_limit(),
                    pending.idx,
                    self.stack_label.clone(),
                    self.shards_mailbox_size,
                    None,
                    |reporter| workload.reporter(pending.idx, reporter),
                    &state.log,
                )
                .await;
                state.validators.insert(pending.idx, validator);
                state.floor_node = Some((pending.idx, pending.height));
                self.floor_node = state.floor_node;
                reach::record(FLOOR_START);
                Floor::Finalized(finalization)
            }
            None => Floor::Genesis(state.genesis_commitment),
        };
        if *VERIFY_PROBE {
            eprintln!(
                "[marshal-coding-twins] floor node: index={} height={} anchored={} stack={}",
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
            floor,
            pending.channels,
        );
    }
}

impl<P, W> TwinsBackend<P> for CodingTwinsBackend<P, W>
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
    W: CodingTwinsWorkload<P> + Send + Sync + 'static,
{
    type State = CodingTwinsState<P>;
    type Case = ();
    type Digest = CommitmentOf<P>;

    async fn setup(&mut self, context: &mut deterministic::Context) -> TwinsSetup<P, Self::State> {
        let (participants, schemes) = P::setup(context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        setup_network_links::<P>(&mut oracle, &participants).await;

        let genesis = coding_genesis::<P>(participants[0].clone());
        let genesis_digest = genesis.inner().digest();
        let genesis_commitment = genesis.commitment();
        let block_contexts = BlockContextRegistry::default();
        block_contexts.record(genesis_digest, genesis.inner().context());
        let mut validators = Vec::with_capacity(participants.len());
        let mut registrations = HashMap::with_capacity(participants.len());
        let log = FinalizedLog::default();
        for (idx, validator) in participants.iter().enumerate() {
            let workload = &self.workload;
            let setup = setup_validator_coding::<P, _>(
                context
                    .child("validator")
                    .with_attribute("index", idx)
                    .child("marshal"),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[idx].clone()),
                Start::Genesis(Arc::new(genesis.clone())),
                self.selection.max_pending_acks,
                self.pending_ack_invariant_limit(),
                idx,
                self.stack_label.clone(),
                self.shards_mailbox_size,
                None,
                |reporter| workload.reporter(idx, reporter),
                &log,
            )
            .await;
            let networks = register_engine_networks::<P>(context, &oracle, validator.clone()).await;
            validators.push(setup);
            registrations.insert(validator.clone(), networks);
        }

        TwinsSetup {
            oracle: oracle.clone(),
            participants,
            schemes,
            registrations,
            state: CodingTwinsState {
                oracle,
                validators,
                honest: Vec::with_capacity(NUM_VALIDATORS as usize - 1),
                primaries: Vec::new(),
                pending_floor: None,
                floor_node: None,
                certification_agreement: CertificationAgreementInvariant::coding(
                    self.stack_label.clone(),
                    self.input.term_length,
                ),
                block_contexts,
                genesis_digest,
                genesis_commitment,
                taps: Vec::new(),
                actors: Vec::new(),
                finalized: invariants::HonestFinalizations::default(),
                log,
                floor_reads: BTreeSet::new(),
            },
        }
    }

    fn term_length(&self) -> TermLength {
        self.input.term_length
    }

    fn optimistic_views(&self) -> ViewDelta {
        self.input.optimistic_views
    }

    fn framework(&mut self, _rng: &mut FuzzRng, participants: usize) -> twins::Framework {
        twins::Framework {
            participants,
            faults: 1,
            rounds: self.input.rounds.into(),
            mode: if self.input.sustained {
                twins::Mode::Sustained
            } else {
                twins::Mode::Sampled
            },
            max_cases: MAX_CASES,
        }
    }

    fn select_case(
        &mut self,
        _rng: &mut FuzzRng,
        _participants: &[PublicKeyOf<P>],
        cases: Vec<twins::Case>,
    ) -> Option<TwinsCase<Self::Case>> {
        if cases.is_empty() {
            self.report_empty_case();
            return None;
        }
        let count = cases.len();
        let case = cases
            .into_iter()
            .nth(usize::from(self.input.case_selector) % count)
            .expect("selected coding Twins case must exist");
        record_case_outcome(true, &self.stack_label);
        Some(TwinsCase {
            scenario: case.scenario,
            compromised: case.compromised,
            data: (),
        })
    }

    fn spawn_primary(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        _participants: &Arc<[PublicKeyOf<P>]>,
        scheme: SchemeOf<P>,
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
        let node = &state.validators[idx];
        // The compromised identity's proposals may carry a header fault; the
        // honest applications never wrap.
        let application = FaultyProposer::<P, _>::new(
            PrimaryApp::<P>::new(NodeRole::Compromised, self.input.handoff, None)
                .with_block_contexts(state.block_contexts.clone()),
            self.selection.proposal_fault,
            self.input.fault_scope,
            self.input.term_length,
            state.block_contexts.clone(),
        );
        let application = self.workload.primary(
            idx,
            SplitOrigin::Primary,
            state.genesis_digest,
            &state.block_contexts,
            application,
        );
        let marshaled = coding_marshaled::<P, _>(
            &context,
            ConstantProvider::new(scheme.clone()),
            application,
            node.mailbox.clone(),
            node.shards.clone(),
        );
        let engine = start_engine_coding_with_networks::<P, _, _, _, _>(
            context,
            oracle.control(validator.clone()),
            validator,
            scheme,
            topology.elector.clone(),
            marshaled.clone(),
            marshaled.clone(),
            marshaled,
            Floor::Genesis(state.genesis_commitment),
            self.input.forwarding,
            &KnobPlan::DEFAULT,
            vote,
            certificate,
            resolver,
        );
        if !state.taps.is_empty() {
            state.actors.push((Role::Primary, engine));
        }
        state.primaries.push((idx, node.application.clone()));
    }

    fn disrupter(&self) -> Option<TwinsDisrupter> {
        None
    }

    fn spawn_secondary(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        _participants: &Arc<[PublicKeyOf<P>]>,
        scheme: SchemeOf<P>,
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
        if self.second == SecondInstance::Engine {
            // A second coding engine over the identity's marshal and shard
            // engine, with the first instance's application and faults.
            let node = &state.validators[idx];
            let application = FaultyProposer::<P, _>::new(
                PrimaryApp::<P>::new(NodeRole::Compromised, self.input.handoff, None)
                    .with_block_contexts(state.block_contexts.clone()),
                self.selection.proposal_fault,
                self.input.fault_scope,
                self.input.term_length,
                state.block_contexts.clone(),
            );
            let application = self.workload.primary(
                idx,
                SplitOrigin::Secondary,
                state.genesis_digest,
                &state.block_contexts,
                application,
            );
            let marshaled = coding_marshaled::<P, _>(
                &context,
                ConstantProvider::new(scheme.clone()),
                application,
                node.mailbox.clone(),
                node.shards.clone(),
            );
            let engine = start_engine_coding_with_partition::<P, _, _, _, _>(
                context,
                oracle.control(validator.clone()),
                format!("engine-{validator}-secondary"),
                scheme,
                topology.elector.clone(),
                marshaled.clone(),
                marshaled.clone(),
                marshaled,
                Floor::Genesis(state.genesis_commitment),
                self.input.forwarding,
                &KnobPlan::DEFAULT,
                vote,
                certificate,
                resolver,
            );
            if !state.taps.is_empty() {
                state.actors.push((Role::Secondary, engine));
            }
            return;
        }
        // The core marks the vote receiver it hands the secondary.
        let voter = coding_disrupter::start::<P>(
            context,
            scheme,
            self.input.strategy,
            self.input.rounds.into(),
            vote,
            certificate,
            resolver,
            CodingFaults::none(),
            self.view_offset,
            None,
        );
        if !state.taps.is_empty() {
            state.actors.push((Role::Secondary, voter));
        }
    }

    fn spawn_honest(
        &mut self,
        context: deterministic::Context,
        state: &mut Self::State,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        _participants: &Arc<[PublicKeyOf<P>]>,
        scheme: SchemeOf<P>,
        validator: PublicKeyOf<P>,
        idx: usize,
        topology: &TwinsTopology<P, Self::Case>,
        channels: NetworkChannels<PublicKeyOf<P>>,
    ) {
        let slot = state.honest.len() + usize::from(state.pending_floor.is_some());
        if let Some(height) = self.holds_back(slot) {
            state.pending_floor = Some(PendingFloorNode {
                context,
                scheme,
                validator,
                idx,
                // Coding honest nodes verify without a delay.
                verification_delay: None,
                elector: topology.elector.clone(),
                channels,
                height,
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
            Floor::Genesis(state.genesis_commitment),
            channels,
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
        let liveness = Liveness::sampled(
            self.input.handoff,
            self.input.optimistic_views,
            self.input.term_length,
        );
        self.progress_checked = liveness == Liveness::Checked;
        wait_for_liveness(
            context,
            &state.honest,
            prefix_end,
            self.input.trailing_blocks.into(),
            self.stack_label.clone(),
            liveness,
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
        self.honest = state.honest.iter().map(|(idx, _)| *idx).collect();
        // The compromised primary's application accepts everything.
        for (idx, application) in &state.primaries {
            invariants::check_local_blocks(
                *idx,
                application,
                state.genesis_digest,
                Height::zero(),
                &[],
                &|_| false,
                &self.stack_label,
            );
        }
        // Coding verifies the context a block embeds, so every delivery answers
        // for the application's verdict on it.
        let rejects = |context: &CodingCtx<P>| {
            HonestApp::<P>::rejects(self.selection.application, self.app_config, context)
        };
        for (idx, application) in &state.honest {
            let floor = match state.floor_node {
                Some((node, height)) if node == *idx => {
                    #[cfg(test)]
                    let height = invariants::plant::floor(height);
                    height
                }
                _ => Height::zero(),
            };
            invariants::check_local_blocks(
                *idx,
                application,
                state.genesis_digest,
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

    fn set_view_offset(&mut self, offset: u64) {
        self.view_offset = offset;
    }
}

/// Decodes the stack selector byte: bit 0 application, bits 1-2 acknowledgement
/// depth, bits 3-4 ancestry depth, bit 5 digest lookups, bits 6-7 the
/// compromised proposer's fault. The remaining bytes stay scenario/runtime
/// entropy.
fn select_coding_stack(raw_bytes: &[u8]) -> (CodingStackSelection, Vec<u8>) {
    let Some((&selector, entropy)) = raw_bytes.split_last() else {
        return (
            CodingStackSelection {
                application: ApplicationChoice::AlwaysAccept,
                max_pending_acks: NZUsize!(2),
                ancestry_depth: 0,
                digest_lookups: false,
                proposal_fault: None,
            },
            vec![0],
        );
    };
    let max_pending_acks = match (selector >> 1) & 0b11 {
        0 => NZUsize!(1),
        1 => NZUsize!(2),
        2 => DEEP_PENDING_ACKS,
        _ => DEFAULT_MAX_PENDING_ACKS,
    };
    let entropy = if entropy.is_empty() {
        vec![0]
    } else {
        entropy.to_vec()
    };
    (
        CodingStackSelection {
            application: ApplicationChoice::from_selector(selector),
            max_pending_acks,
            ancestry_depth: (selector >> 3) & 0b11,
            digest_lookups: (selector >> 5) & 1 == 1,
            proposal_fault: ProposalFault::from_selector(selector),
        },
        entropy,
    )
}

/// Crypto: `P`. Marshal: coding. Cluster: `N4F1C3` Twins, general campaign.
/// Liveness: as the standard general campaign (see
/// [`fuzz_marshal_standard_twins`](super::fuzz_marshal_standard_twins)). App:
/// selected by fuzz input.
///
/// Coding's consensus payload is a [`CommitmentOf`]. The secondary signs both an
/// observed proposal and a conflicting coding commitment with the compromised
/// identity's key, producing real double votes across the Twins partition.
pub fn fuzz_marshal_coding_twins<P>(mut input: MarshalTwinsInput)
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    input.marshal = MarshalMode::Coding;
    let _ = run_coding_twins::<P>(input, None);
}

/// Runs one coding Twins case, as a trusted continuation with `hook` (see
/// [run_twins_with_backend_and_hook]); returns the node that started from a
/// floor with its anchor height, the runtime's auditor state and the simulated
/// time at its end. The input's `marshal` field must be [MarshalMode::Coding].
pub(crate) fn run_coding_twins<P>(input: MarshalTwinsInput, hook: Option<Hook<P>>) -> TwinsRun
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    run_coding_twins_workload::<P, _>(input, hook, NoWorkload, SecondInstance::Disrupter)
}

/// [run_coding_twins] that runs `workload`; with [NoWorkload] it is
/// [run_coding_twins].
pub(crate) fn run_coding_twins_workload<P, W>(
    input: MarshalTwinsInput,
    hook: Option<Hook<P>>,
    workload: W,
    second: SecondInstance,
) -> TwinsRun
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
    W: CodingTwinsWorkload<P> + Send + Sync + 'static,
{
    assert_eq!(
        input.marshal,
        MarshalMode::Coding,
        "harness bug: coding Twins run given another marshal mode",
    );
    let (selection, entropy) = select_coding_stack(&input.raw_bytes);
    let stack_label: Arc<str> = format!(
        "application={} marshal={} max_pending_acks={}",
        selection.application, input.marshal, selection.max_pending_acks
    )
    .into();
    #[cfg(test)]
    super::stack::labels::record(&stack_label);
    let probe_input: Arc<str> = format!(
        "{:?} selection={selection:?}",
        MarshalTwinsInputDebug(&input)
    )
    .into();
    // With the fuzz log on, the run prints the counts it reached.
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    let rng = FuzzRng::new(entropy.clone());
    let cfg = deterministic::Config::new().with_rng(rng);
    // Every run without a continuation takes a size plan.
    let _sizes = hook
        .is_none()
        .then(|| commonware_consensus_fuzz_core::sizes::arm(&input.raw_bytes));
    // A Twins run splits one compromised identity in two, and stays in epoch
    // zero.
    let trace_profile = TraceProfile {
        all_honest: false,
        single_epoch: true,
    };
    let executor = deterministic::Runner::new(cfg);

    trace_oracle::start(trace_profile, executor, |mut context| async move {
        let scenario_entropy = entropy.clone();
        let mut backend = CodingTwinsBackend::<P, W>::new(
            input,
            selection,
            probe_input,
            stack_label,
            entropy,
            workload,
            second,
        );
        run_twins_with_backend_and_hook::<P, _>(&mut context, &mut backend, scenario_entropy, hook)
            .await;
        // A metrics read is an auditor event, so RD-2, RD-1 and RB-1 run after
        // the state is read. A run that selected no case judges no node.
        let state = context.auditor().state();
        if !backend.honest.is_empty() {
            // RD-1 and RD-2 keep the precondition of
            // `coding_disrupter::check_no_dropped_shards`: each honest engine
            // consumes its mailboxes without waiting on the network, every
            // sender goes through the network's quota, the clog layer releases
            // one message per poll and each receiver paces each origin to the
            // quota. A run that waited for honest progress under checked
            // liveness, and was not excused, finalized blocks whose shards the
            // honest engines decoded, so both checks need a sample; a
            // continuation, a safety-only or an excused run may end before any.
            let progress = backend.progress_checked
                && !backend
                    .workload
                    .excused()
                    .is_some_and(|excused| excused.load(Ordering::Relaxed));
            let (sample, no_dropped_shards): (Sample, fn(&str)) = if progress {
                (Sample::Required, coding_disrupter::check_no_dropped_shards)
            } else {
                (
                    Sample::Optional,
                    coding_disrupter::check_no_dropped_shards_so_far,
                )
            };
            super::super::runner::check_ingress(&context, "index", &backend.honest, sample);
            // The compromised identity's engines carry its index, so RD-1 and
            // RB-1 judge the honest indexes only. RB-2 judges the forged blocks
            // a coding Disrupter logs with the shard holds it probes; a Twins
            // run has no coding Disrupter, so it has neither and runs no RB-2.
            super::super::runner::check_labelled_shard_engines(
                &context,
                "index",
                &backend.honest,
                no_dropped_shards,
                super::super::runner::ShardSite::End,
            );
        }
        (backend.floor_node, state, context.current().epoch())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::end_to_end::{coding_stack::FaultScope, seed_gen::TARGETS};
    use commonware_consensus::{Handoff, simplex::ForwardPolicy};
    use commonware_consensus_fuzz_core::{
        SimplexCertificateMock, reach::decode_input, seed_gen::DEFAULT_COUNT,
        strategy::StrategyChoice,
    };

    /// The pinned extensions: single-view terms, no lookahead, `Wait`.
    fn pinned() -> MarshalTwinsInput {
        MarshalTwinsInput {
            marshal: MarshalMode::Coding,
            raw_bytes: Vec::new(),
            rounds: 1,
            case_selector: 0,
            sustained: false,
            strategy: StrategyChoice::AnyScope,
            trailing_blocks: 1,
            forwarding: ForwardPolicy::Disabled,
            floor: None,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            handoff: Handoff::Wait,
            fault_table: FaultTable::Sampled,
            fault_scope: FaultScope::Term,
        }
    }

    /// The input of the standard floor-join test: the honest node in slot 1
    /// waits for the others to finalize height 3.
    fn floor_input() -> MarshalTwinsInput {
        MarshalTwinsInput {
            raw_bytes: vec![0, 0],
            strategy: StrategyChoice::SmallScope {
                fault_rounds: 1,
                fault_rounds_bound: 1,
            },
            trailing_blocks: 2,
            floor: Some(FloorStart { slot: 1, height: 3 }),
            ..pinned()
        }
    }

    /// The backend a coding Twins run of `input` builds.
    fn backend(input: MarshalTwinsInput) -> CodingTwinsBackend<SimplexCertificateMock> {
        let (selection, entropy) = select_coding_stack(&input.raw_bytes);
        CodingTwinsBackend::new(
            input,
            selection,
            Arc::from("input"),
            Arc::from("stack"),
            entropy,
            NoWorkload,
            SecondInstance::Disrupter,
        )
    }

    /// The generator's coding Twins batch holds inputs with a floor, and the
    /// backend of each holds back exactly one of the honest nodes: the one
    /// spawned in its floor slot, for its floor height.
    #[test]
    fn generated_floor_inputs_hold_one_honest_node_back() {
        let target = TARGETS
            .iter()
            .find(|target| target.name == "exp_marshal_e2e_coding_app_cert_mock_twins")
            .expect("the coding Twins target");
        let mut floors = 0;
        for seed in (target.generate)(DEFAULT_COUNT) {
            let input: MarshalTwinsInput = decode_input(&seed).expect("a generated seed decodes");
            let Some(floor) = input.floor else {
                continue;
            };
            floors += 1;
            let backend = backend(input);
            let held: Vec<_> = (0..NUM_VALIDATORS as usize - 1)
                .filter_map(|slot| backend.holds_back(slot).map(|height| (slot, height)))
                .collect();
            assert_eq!(
                held,
                [(usize::from(floor.slot), Height::new(floor.height.into()))]
            );
        }
        assert!(floors > 0, "no generated coding Twins input has a floor");
    }

    /// A coding Twins run with a floor starts its floor node from
    /// `Start::Floor` once the cluster has finalized the anchor, and passes
    /// every check: the floor node's deliveries from its anchor height and
    /// the finalizations it waited on against every honest delivery.
    #[test]
    fn coding_twins_floor_start_passes_every_check() {
        reach::reset();
        let (floor, _, _) = run_coding_twins::<SimplexCertificateMock>(floor_input(), None);
        assert_eq!(floor.map(|(_, height)| height), Some(Height::new(3)));
        assert_eq!(reach::count(FLOOR_START), 1);
        reach::reset();
    }

    /// A live control of RD-1 on the floor node's genesis-started shard
    /// engine, whose metrics go with its tasks when the floor node starts: a
    /// decoded shard it dropped at a full mailbox, planted into the check
    /// before the floor start only, fails the run.
    #[test]
    #[should_panic(expected = "RD-1 violated")]
    fn a_planted_shard_drop_before_the_floor_start_fails_the_coding_twins_run() {
        use super::super::super::runner::{
            ShardSite,
            seams::{ShardPlant, plant_shard_fault},
        };
        let _plant = plant_shard_fault(ShardPlant::Dropped, ShardSite::FloorStart);
        let _ = run_coding_twins::<SimplexCertificateMock>(floor_input(), None);
    }

    /// Planted control of the floor read: the finalization the floor node
    /// starts from is recorded as another block, so the deliveries at its
    /// height no longer match it at the end of the run.
    #[test]
    #[should_panic(expected = "Invariant violation: finalization_matches_delivery:")]
    fn coding_twins_misrecorded_floor_read_fails() {
        let _planted = invariants::plant::other_read();
        let _ = run_coding_twins::<SimplexCertificateMock>(floor_input(), None);
    }

    /// Planted control of the floor node's delivery check: checked from the
    /// height above its anchor, the floor node's first delivery, its anchor
    /// block, is out of place.
    #[test]
    #[should_panic(expected = "is neither genesis (0) nor the floor anchor")]
    fn coding_twins_floor_node_checked_above_its_anchor_fails() {
        let _planted = invariants::plant::shifted_floor();
        let _ = run_coding_twins::<SimplexCertificateMock>(floor_input(), None);
    }

    #[test]
    fn coding_stack_selects_application_ack_depth_and_preserves_entropy() {
        let (selection, entropy) = select_coding_stack(&[1, 2, 5]);
        assert_eq!(selection.application, ApplicationChoice::Faulty);
        assert_eq!(selection.max_pending_acks, DEEP_PENDING_ACKS);
        assert_eq!(selection.ancestry_depth, 0);
        assert!(!selection.digest_lookups);
        assert_eq!(selection.proposal_fault, None);
        assert_eq!(entropy, vec![1, 2]);

        let (selection, entropy) = select_coding_stack(&[]);
        assert_eq!(selection.application, ApplicationChoice::AlwaysAccept);
        assert_eq!(selection.max_pending_acks, NZUsize!(2));
        assert_eq!(entropy, vec![0]);

        let (selection, _) = select_coding_stack(&[0, 0b1011_1000]);
        assert_eq!(selection.ancestry_depth, 3);
        assert!(selection.digest_lookups);
        assert_eq!(selection.proposal_fault, Some(ProposalFault::WrongParent));
    }

    #[test]
    #[should_panic(expected = "harness bug")]
    fn coding_twins_refuse_a_standard_mode() {
        run_coding_twins::<commonware_consensus_fuzz_core::SimplexCertificateMock>(
            MarshalTwinsInput {
                marshal: MarshalMode::StandardDeferred,
                ..pinned()
            },
            None,
        );
    }
}
